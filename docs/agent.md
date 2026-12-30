# Running mimid-agent

`mimid-agent` runs on one device, for one user or for several users of the same provider ([Several users](#several-users)). It holds their MLS keys, talks to their mimid server, and serves their rooms in plaintext: as a JMAP Chat endpoint (on by default, loopback for plain HTTP and any address with `listen_tls`) and as an IRC server (off by default, loopback by default but any address if you say so). A standard JMAP Chat client or a stock IRC client connects to it.

This is the user's guide: starting the agent, connecting clients, app passwords, rooms and the agent's configuration. [installing.md](installing.md) builds the binaries and sets up the server account and token; [operating.md](operating.md) is the provider's operator guide; [development.md](development.md) is for work on mimid itself.

## Before the first start

The user needs an account and a bearer token on their mimid server. [installing.md](installing.md#1-start-the-provider) shows the server operator's commands. The agent's `token_file` must hold the bare token, without the JSON around it; whitespace around it is ignored.

## Starting and stopping

```sh
mimid-agent <config.toml>
```

On start the agent opens or creates its state directory, publishes KeyPackages, binds its listeners and then serves.

The log goes to standard output. Environment variables:

| Variable | Values | Default | Meaning |
|---|---|---|---|
| `RUST_LOG` | a `tracing` filter, such as `info` or `mimid_agent=debug,info` | `info` | Which log events are written. The WebSocket layer is always capped at `debug`: its TRACE frames carry the live stream's bearer token, so `trace` does not write them. |
| `MIMID_LOG_FORMAT` | `text` or `json` | `text` (also when unset or empty) | The format of the log on standard output. `json` writes one JSON object per line, with the event's stable name in `event`, and `level`, `target`, `message`, `fields` and `spans`. Any other value stops the agent at startup. |

These are the server's variables and mean the same thing. The text format does not show event names; use `json` if you need them, for example to alert on `agent_sync_failed` or `agent_certificate_expiring`.

Twenty events are rate limited, because they fire once per item on a path whose volume the sender, the server or a local client decides: `agent_message_discarded`, `agent_sync_problem` (WARN: a problem a sync reported, such as a message the agent refused or could not read; any room's, under one window), `agent_jmap_push_too_large`, `live_stream_frame_refused`, `did_webvh_log_rewritten` (a contact's `did_webvh` log differs in an earlier entry from one already verified for its SCID), `agent_config_reload_refused`, which an IRC client can provoke as fast as it can send REHASH, `agent_connection_cap_reached` (WARN: a user's client was refused because that user has the most connections open; see [Several users](#several-users)), the accept failures of the agent's own listeners: `agent_https_accept_failed` (`[jmap] listen_tls`, `[frontend] listen_tls` and `websocket`), `frontend_net_accept_failed` (`[frontend] listen`), `frontend_socket_accept_failed` (the front-end Unix socket) and `agent_irc_accept_failed` (`[irc]`, in `mimid-irc` too), `frontend_socket_refused` (INFO: a front-end connection was refused before or at its hello; on a TLS listener anyone who can reach it can drive it), `room_gap_found` (INFO: a message for a later epoch than the group's), `x509_certificate_unverified` (WARN: a member's certificate does not validate and the member stays), `agent_jmap_push_refused` and `agent_jmap_push_unreachable` (WARN: a JMAP push service refused a push or could not be reached), `agent_irc_push_failed` (WARN or INFO by failure), `agent_irc_push_gone` and `agent_irc_push_refused` (INFO: an IRC push service's subscription is gone or its push was refused), and `frontend_record_too_large` (WARN: a record is left out of a front-end answer, or sent as its stub, because it fits no frame). An accept failure is one not caused by the connection being accepted, most often the process being out of file descriptors; the listener waits a second, or until one of its connections ends, before accepting again, and a connection that ended before it was accepted is a DEBUG line (bead mimid-hehk.338). Each keeps its level and its name, but at most one line per minute per event is written, and that line carries `suppressed`, how many of that event were left out of the log since the previous line. With `[telemetry]` configured, every one is counted in `mimid.refusals` by `event` whether or not it was logged. A discarded message, like every sync problem, is reported to the user's client as a problem of that room either way, so the window does not hide it from the person it happened to.

With a `[telemetry]` table the spans, the log events that `RUST_LOG` keeps and the metrics also go to an OpenTelemetry collector (see [`[telemetry]`](#telemetry)).

The agent times its operations in two halves that are never added together: its own MLS work (`mimid.agent.mls.encrypt`, `handle`, `create_group`, `commit`, `external_join`, `welcome`) and the round trips to its provider (`mimid.agent.round_trip.submit`, `update`, `fetch`, `finish_outbox`, and the whole `send` and `receive`). A slow MLS number is a room that has become expensive; a slow round trip is the network, the provider or a hub. With no collector, IRC's `STATS a` gives each one's count and p50, p95 and p99 over the last 1, 5 and 15 minutes, like a load average. The windows slide in steps of 5 seconds, so each reaches back between 5 seconds less than its length and its full length (the 1-minute window between 55 and 60 seconds) and does not empty when a minute turns. The percentiles are within about 15% (buckets from 100 µs to 60 s, a ratio of 2^(1/5) apart). With `[telemetry] metrics` on, each is also an OpenTelemetry histogram, in seconds, with the same bucket bounds.

SIGINT and SIGTERM both stop it. The stop ends the sync loop, the HTTP server, every EventSource stream and every IRC connection. Unix only.

Three more signals are handled, from the start of the process: until then (while the binary is still being loaded) each would end it.

| Signal | What the agent does |
|---|---|
| SIGHUP | Reads the configuration file again, as `REHASH` does (below), and logs what changed: `agent_config_reloaded` (INFO) or `agent_config_reload_refused` (WARN), naming settings and never their values. Both carry `asked_by`, `SIGHUP` here and `REHASH` there, because the reload writes its one line where the whole outcome is known and a `REHASH` logs the same pair (decision mimid-1wgh.404); a reload that found the file unchanged writes nothing. A daemon with `[jmap]` only has no other way to reload. |
| SIGUSR1 | Logs its state as one INFO event, `state_dump`: `uptime_secs`; the record counts IRC's `STATS a` reports (`rooms_active`, `rooms_leaving`, `rooms_left`, `messages`, `people`, `invites_pending`, `change_feed_at`), absent with `serving` false while the agent is still starting; and one field per latency instrument, named as the instrument, holding its count and p50, p95 and p99 over 1, 5 and 15 minutes as `STATS a` prints them. Counts and durations only: no token, no user content. It does not include the outbox's depth or which groups are out of sync, which the service command `status` and `STATS a` report, nor the channels and nicks of an IRC connection. |
| SIGUSR2 | Switches the log to `debug`, and back to `RUST_LOG`'s filter on the next SIGUSR2, logging `log_level_changed` (INFO) with `level` (`debug` or `configured`) and `filter`, the filter now in effect. The WebSocket layer stays capped at `debug` either way, and the OpenTelemetry export keeps the filters it started with. A restart goes back to `RUST_LOG`. |

`mimid` handles SIGUSR1 and SIGUSR2 the same way, with the same event names.

With `[irc]` on, an IRC client also reloads the configuration file with `REHASH`:

```
/quote REHASH
```

The agent reads the file again and answers one notice per setting that changed, saying whether it is in use now or needs a restart, and then `382 Rehashing`. A file it cannot read or parse gets a notice and no `382`, and every setting in use stays as it was. The notices name settings and never their values.

Only `invites` can change under a running agent. Everything else in the file was taken when the agent started -- into a listening socket, the open database, the MLS identity, a running loop, the HTTP routes or the log's own setup -- and a change to it is reported as needing a restart, on every `REHASH` until the agent is started again. That list is `server_url`, `user_uri`, `token_file`, `state_dir`, `allow_world_access_to_state`, `listen`, `sync_interval_ms`, `key_packages`, `creating_expiry_secs`, `allowed_origins`, `full_tree_hubs`, `unfranked_from`, `blob_quota_bytes`, `blob_quota_count`, `connections_per_user` and the tables `[server_tls]`, `[franking]`, `[did_webvh]`, `[x509]`, `[jmap]`, `[irc]`, `[tls]`, `[self_room]`, `[frontend]` and `[telemetry]`, each named as a whole.

`REHASH` reads the configuration file and nothing else: not the TLS certificate at a `[tls]` path, which the agent re-reads on its own schedule, and not a `[did_webvh]` log file, which it re-reads whenever the file changes. A setting it names did change, and one it does not name did not, with one exception: `[provider]` is read only by the `users` commands, so it is not compared and a change to it is not reported.

`RESTART` is refused with `481`. Restarting the agent is the job of whatever starts it.

## Driving it from the command line

`mimid-agent <config.toml> do <command>` asks the running daemon to act as its user, and prints its answer as one line of JSON; with no command it prints the list. A command the daemon refuses prints its status and its reason, for example `answered 422 Unprocessable Entity: mimi://a.example/u/bob is already a participant`. With several users, `--user <name>` says whose rooms it drives: `mimid-agent <config.toml> do rooms --user alice`; it is needed, and the command asks the operator's loopback endpoint with the agent token, which is no user's on a user route. With one user it may be left out. `--at <address>` names the loopback address to ask when the configuration's `listen` is port 0 or has changed since the daemon started.

Two commands take people out of a room. `do kick <room> <user...>` removes their devices and leaves them participants (protocol-07 §7.5), so they can come back by themselves and `do invite` refuses them. `do remove <room> <user...>` takes them off the participant list as well (room-policy-04 §8.1.2 `canRemoveParticipant`), so `do invite` can add them again, each as a Commit of its own.

Two commands replace a person's own client. `do devices` lists the account's devices as the server holds them, each with its `id`, its `signatureKey` in hex and whether it is `thisDevice`; no secret is shown. `do forget-device <id>` destroys another device's Client record and removes its leaves from the rooms this device shares with it, answering the `id`, `removedFrom` (room URIs) and `failed` (room and reason pairs); it refuses this device's own id, so a client cannot forget itself out of its account.

## The token for local clients

On first start the agent writes a token of its own to `<state_dir>/agent-token` (32 random octets as unpadded base64url, mode 0600), and reads it on later starts. This is not the server token:

- A JMAP Chat client sends it as `Authorization: Bearer <token>` to the agent's `listen` address.
- An IRC client sends it as the server password (`PASS`).

A client running as the same user reads it from that file.

The agent token is one credential among the agent's app passwords (see [App passwords](#app-passwords)); every front end takes either.

## App passwords

An app password is a credential the agent makes for one user's device or client: the user's name, a dot, and 16 lowercase letters shown in four groups of four, `alice.kqzv-trwm-hpaf-dnye`. It is shown once and the agent keeps no copy. Give the whole form, `<name>.<secret>`, wherever a front end takes a credential: a value with no dot is read as the agent token and refused as an app password. Every front end takes it wherever it takes the agent token. In the secret part, case, spaces and hyphens do not matter (`alice.KQZV TRWM HPAF DNYE` works), except with SCRAM, which needs the form shown, hyphens included; the name must match exactly.

Manage them with:

```sh
mimid-agent <config.toml> app-password list            # names, kinds, made, last used; never a secret
mimid-agent <config.toml> app-password add <name>      # name: 1 to 32 of a-z, 0-9 and -
mimid-agent <config.toml> app-password revoke <name>
mimid-agent <config.toml> app-password rotate-token    # a new agent-token file
```

From an IRC client, `/msg *mimid passwords` lists them, `/msg *mimid password add <name>` makes one and `/msg *mimid password revoke <name>` revokes one. The new password arrives in a NOTICE, and IRC clients usually write every line to a log on disk: delete it there, or make passwords with the command line instead.

From a JMAP client, the agent's own capability `tag:reviewcommit.com,2026:mimid:app-passwords` has `AppPassword/get` (every credential: name, kind, when made, last used, and whether revoked — never a secret) and `AppPassword/set` (`create` with a `name`, whose answer carries the new secret once; `destroy` to revoke). No property is writable, and the agent token cannot be destroyed, only replaced with `rotate-token`.

These commands open `mimid.sqlite` themselves, so they work whether or not the agent runs. A running agent reads the table again every 2 seconds and before each login: revoking a credential, or replacing the agent token, closes every IRC connection, JMAP EventSource stream and JMAP WebSocket that logged in with it within that time (a WebSocket opened with a ticket counts as the credential that minted the ticket, and closes with 1008 Policy Violation), and its next request gets `401`. It also ends the Web Push subscriptions registered with it, over IRC or JMAP: nothing more is pushed to that device, and its subscriptions are dropped, a revocation made while the agent was down included (see [Push](#push-what-the-push-service-sees)). After `rotate-token`, attachment links made before keep working until the agent restarts.

The agent stores each credential, the agent token included, as a SCRAM-SHA-256 verifier (4,096 iterations) in the `credentials` table of `mimid.sqlite`. At most 64 are unrevoked at once. A revoked one is listed for 30 days, then deleted. Design: docs/design/frontend-auth.md §3.

## Several users

One agent can hold the keys of several users of the same provider, each a row of the `users` table in `mimid.sqlite` rather than a state directory of its own (design: docs/design/multi-user-agent.md). Leave `user_uri` and `token_file` out of the configuration and the agent runs every enabled user of that table: each with its own live-stream connection (the token is in the user's row), sync loop, expiry and KeyPackage top-up, all under the one `lock`. The users are read at start, and the `users` commands change them while the agent runs ([Enrolling users](#enrolling-users)): a user added or enabled is started at once, and one disabled is stopped and its connections closed. A database with no enabled user is refused at start. With `user_uri` and `token_file` set, the agent runs that one user exactly as before.

The listeners are shared, and the login picks the user:

- An app password is `<name>.<secret>`, the name being the user's. A JMAP client's Session lists that user's account and nothing else, and a request naming another user's account is answered `accountNotFound`. An IRC client's nick with `PASS` must be that name.
- Every connection of one user, IRC or JMAP, is served by that user's one store, so a message sent from one client appears on the user's others at once, as with a bouncer.
- The agent token in `agent-token` is the operator's. While the database has exactly one enabled user it is that user's login too, as before; with several it is no user's, and JMAP and IRC refuse it. `/msg *mimid` and JMAP's system Chat speak for the user who logged in.
- The front-end socket (`[frontend]`) serves an agent of one user: with several (or none, after the last is disabled), it refuses every hello, saying how many users the agent runs (bead mimid-g7qi). A connection admitted while one user ran stays that user's until the user is stopped.
- The Web Push subscriptions are each user's; the VAPID key is one for the agent, in the global table `push_server_keys`.
- `app-password` needs `user_uri`: with several users, each manages their own app passwords from their client (`*mimid` or the system Chat), and the operator gives a user a new one with `users password` ([Enrolling users](#enrolling-users)). `rotate-token` works either way.
- `do`, `dump live`, `dump sync`, `dump state`, `dump <table>` and `danger out-of-sync` take `--user <name>`. With several users `do`, `dump live`, `dump sync`, `dump state` and `danger out-of-sync` need it; `dump <table> --user <name>` writes only that user's rows of a table keyed by user. `dump users` lists the users without their live-stream tokens or salts. The first three ask the running daemon's operator endpoint with the agent token (the operator's, and no user's with several), on the loopback listener; an app password is not accepted there, and with one user `--user` may be left out.

The users' writes go to the one SQLite file, which takes one writer at a time. They wait for each other in one queue, in the order they came (the write gate, [multi-user-agent.md §5.1](design/multi-user-agent.md#51-the-write-gate)): a user catching up a backlog applies it in batches and lets a waiting user's write go after the message under way, so one user's burst cannot hold the others behind it.

Each user may have at most `connections_per_user` (16 unless set) long-lived connections open at once, across IRC and JMAP: IRC connections, JMAP WebSockets and EventSource streams count; ordinary JMAP requests, uploads and downloads do not, nor do the front-end socket's connections or `mimid-irc`'s clients. One more is refused: an IRC client gets `ERROR :Closing Link: <ip> (Too many user connections (<max>))` and is disconnected, a JMAP client gets `429 Too Many Requests` with `Retry-After: 30`. A place frees as soon as one of that user's connections ends, however it ends. Each refusal is logged as `agent_connection_cap_reached` (WARN, rate limited, naming the user URI and the front end). The other users are not affected (design: docs/design/multi-user-agent.md §7).

### Enrolling users

The operator enrols, disables and lists the users from the command line, with the agent running or stopped (design: docs/design/multi-user-agent.md §6):

```sh
mimid-agent <config.toml> users add <name>       # account on the hub, MLS identity, KeyPackages; prints an app password once
mimid-agent <config.toml> users list             # name, enabled, disabled or not-running, messages, rooms, blob octets
mimid-agent <config.toml> users disable <name>   # logins refused, not run; rows kept
mimid-agent <config.toml> users enable <name>
mimid-agent <config.toml> users password <name>  # a new app password; the one before is revoked
mimid-agent <config.toml> users remove <name>    # leave every room, then delete the hub's account and every row
mimid-agent <config.toml> users remove <name> --abandon   # delete without leaving
```

- `users add <name>` needs `[provider] admin`, the hub's loopback admin API (its `local_listen`), and `admin_token_file` if the hub sets `local_token`. It asks the hub for its domain, makes the account `mimi://<domain>/u/<name>` and a live-stream token named `mimid-agent` there, writes the user's row with that token, opens the user's agent once to make its MLS identity and publish `key_packages` KeyPackages, and prints an app password `<name>.<secret>`, named `enrolment` in the user's `app-password list`. It is shown once. A name already in the table is refused before the hub is asked; one the hub has an account for already is refused by the hub (`account-exists`). A name is 1 to 64 octets, with no control character and no `/`.
- If the row cannot be written after the hub made the account, the command says so and the account is left on the hub: `mimid admin <hub config> delete-user <uri>` removes it before the name is added again. Once the row is written the user is enrolled; if the identity or the KeyPackages fail, the daemon makes them at its next start, and `users password <name>` makes the login.
- `users list` counts, for each user, the rows of `messages`, the rooms not left, and the octets of the blob files the user's records name, as of the user's last save. A blob two users name counts for each, so the column does not add up to the size of `blobs/`; an upload no message names yet is in the user's `uploads` rows, but not in this count. With an address in `listen` it asks the running agent there which enabled users it does not run (`GET /mimid/users/status`, with the agent token), and shows each as `not-running`: the agent could not start it, at its start or at a later `users enable` or `users add` (its log says why, as `agent_user_not_started` at ERROR), or stopped it because the hub said its live-stream token is another user's (`agent_user_stopping_wrong_user` at ERROR; its connections are closed as by `disable`, and the other users keep running), and `users enable <name>` tries again. With no agent answering there it shows each row as enabled or disabled.
- `users disable` keeps every row of the user's and refuses every credential of theirs; the daemon does not run a disabled user. `users enable` undoes it.
- `users password` replaces the user's `enrolment` app password with a new one, shown once, in one step: the old one stops working as the new one is made, and a failure changes nothing. The app passwords the user made from a client are kept.
- With the agent stopped, every command but `list` takes the state directory's `lock` and writes the database itself.
- With the agent running, the command asks it, at the configuration's `listen` address (`POST /mimid/users/<command>` on the loopback listener, with the agent token from `agent-token`), and the agent makes the change and answers once it has taken effect: `add` (the hub's account is still made by the command, which reads `[provider]`; the agent writes the row, makes the MLS identity and KeyPackages and the app password) and `enable` start the user's live stream, sync, expiry and KeyPackage top-up and let it log in over IRC and JMAP at once; `disable` refuses its logins, closes its open IRC connections, JMAP WebSockets and EventSource streams (IRC clients get `ERROR :Closing Link: ... (the operator stopped this user)`), waits for its requests in flight, stops its loops and live stream, and saves its records. When `disable` returns, nothing of the agent's touches the user's rows. The other users are not affected. A `listen` with port 0, or none, gives no address to ask, and the command is refused while the agent runs. An `enable` whose start fails leaves the row as it was: a user that was disabled stays disabled, and one that was enabled (one the agent could not start) stays enabled and not running. `list` only reads, and runs beside the agent.
- `users remove` cannot be undone. It disables the user (through the agent if that runs), then, from its own process, signs in as the user and takes them out of every room, waiting for each room's hub: it leaves a room with other members, removes the user's devices from a one-to-one room, which nobody can leave, joins and leaves one the user was only invited to, and closes a room of this provider's that nobody is left in. Then it deletes the hub's account with its tokens, the user's attachments that no other user's records name, and every row of the user's on the hub: its follower memberships, Chats and privateMetadata, Consent records and received consent entries, accepted requests, and KeyPackage and Client change state (bead mimid-hehk.57). The hosted rooms and the followed rooms' log stay, and a new account with the same name inherits none of those rows. It needs `[provider] admin`.
  - If a step fails (the hub is down, a room's policy refuses), it stops and names the room and why. The user stays disabled with every row kept. Run the same command again to go on from there.
  - If the user was the last member of a room on another provider's hub, the command leaves it and stops once, naming the room: that hub's operator can close it, with `mimid admin <config> close-room <room>` there, and a `mimid` hub closes it by itself once it has been idle for its message retention. Run the command again to go on.
  - While it runs, `users enable`, another `users remove` and `danger` are refused; the agent and its other users are not affected.
  - With the agent running, attachment files less than an hour old are kept, and the command says how many. They go when an upload needs the room.
- `users remove <name> --abandon` skips the rooms, for when the hub is gone or the user's state is past leaving, and needs neither the hub nor `[provider] admin`. It prints what it leaves behind: rooms where the user's device stays a member that never updates its keys, which weakens forward secrecy for the others until they remove it; rooms the hub still holds with nobody left in them; and the hub's account if it could not be deleted.
- The agent's endpoint takes the agent token only: an app password is refused, even its own user's, and the endpoint is not served on `[jmap] listen_tls`.
- The same endpoint serves `do`, `dump live` and `dump sync` for a user its `user` query names (`GET /mimid/users/state`, `POST /mimid/users/sync`, `POST /mimid/users/do`), behind the same operator check: the agent token, loopback only, no app password and not on `[jmap] listen_tls`. With one user the query may be left out.
- The commands are for an agent of its users table: with `user_uri` set they are refused.

## Setting up a client

```sh
mimid-agent <config.toml> setup ca                     # with source = "local-ca": the fingerprint to compare
mimid-agent <config.toml> setup <client> <device>
```

makes an app password named `<device>` and prints what the IRC client `<client>` needs: `goguma`, `weechat`, `irssi`, `hexchat`, `halloy`, `thelounge`, or `generic`. It uses the TLS listener (`[irc] listen_tls`) and the first of `[tls] names`; without a TLS listener it prints the loopback address and says so. For Goguma it also prints a QR code of `ircs://<nick>@<name>:<port>`, which a phone's camera opens in Goguma with the server and nickname filled in; the password is never in the QR code, so type it.

## The configuration file

The file is TOML. Parsing is strict: an unknown key in any table is an error, and so is a missing required key. Put every top-level key before the first `[table]` line; in TOML a key written after `[irc]` belongs to `[irc]`.

### Top-level keys

| Key | Type | Default | Meaning |
|---|---|---|---|
| `server_url` | string | required | The base URL of the user's mimid server, starting with `http://` or `https://`. The agent reaches the server over its live stream at `<server_url>/mimid/live` (`ws://` or `wss://`), the only protocol between them. A quiet stream is sent a WebSocket Ping every 32 to 48 seconds, and one that answers nothing for two minutes is dropped at the next Ping due, between 120 and 168 seconds after the server was last heard, and opened again (after the delay described below the table), so a carrier a NAT has reaped costs a reconnect rather than a lost delivery (decision mimid-1wgh.133). The agent probes on the keepalive pair the server states, and states the same pair in its own hello for the server to probe it on: `minIntervalSeconds` 30 and `maxIdleSeconds` 120. The rules are in [binary-live-stream.md §13](design/binary-live-stream.md#13-keepalive). There is no setting for the pair. |
| `user_uri` | string | none | The user's URI, `mimi://<domain>/u/<id>`. Set it with `token_file` to run that one user; leave both out to run every user of the database (see [Several users](#several-users)). One without the other is refused. |
| `token_file` | path | none | The file holding the user's bearer token at `server_url`, as `mimid admin ... token` issued it, without the JSON around it. Goes with `user_uri`. It is read at any mode; one its group or others can access is read with a warning, `agent_token_group_access` or `agent_token_world_access`. |
| `state_dir` | path | required | The agent's state directory. See [Files](#files). |
| `allow_world_access_to_state` | boolean | `false` | Start with a state directory or file that every user of the machine can reach. Without it such a one is refused. See [Files](#files). |
| `listen` | socket address, loopback | none; required while JMAP is on | Where the HTTP endpoint listens: JMAP Chat and the did:webvh log endpoint. It must be `127.0.0.1:<port>` or `[::1]:<port>`, the loopback names the endpoint's Host check accepts; any other address, including another loopback address such as `127.0.0.2`, is refused. With `[jmap] enabled = false` it may be left out, and then there is no HTTP listener. |
| `sync_interval_ms` | integer, milliseconds, at least 50 | `30000` | The fallback poll. The agent syncs as soon as the server's live stream delivers something, and also syncs after this long without a sync. This is how messages arrive after the stream was down. |
| `key_packages` | integer, 0 to 64 | `10` | How many one-time KeyPackages the agent keeps published. After each sync it publishes more if it is short. It learns that one was handed out from the server's list of its KeyPackages, which it reads when the server's live stream says they changed. |
| `creating_expiry_secs` | integer, seconds, at most 18446744073709551 | `86400` | How long a legacy room whose Room/create outbox entry is gone is kept when a Chat list fetched in the same pass has no bound Chat for it and it has no messages or other outbox entries. After that the agent forgets the room's group and its record. A Room/create whose outbox entry still exists is retried until it is taken up or refused and is never removed by this timer. `0` gives such a legacy room up at the first pass with a fresh list after its first observation starts the clock. A room with any other activity is kept. |
| `invites` | `"from-allowed"`, `"any"` or `"never"` | `"from-allowed"` | Which room invites the agent joins: those from users this user has allowed for that room, all of them, or none. An any-room grant covers every room; a grant for one room covers only it. A call's own room is joined whatever this says, when its parent is a room this user is in: see below. Any other room under a parent (a sub-room another client made) is an ordinary room and waits on this like any invite. |
| `allowed_origins` | list of strings | `[]` | Web origins allowed to call the HTTP endpoint from a browser (CORS), such as `http://localhost:5173`: lowercase `http` or `https`, a host, an optional port, no path. Compared exactly with the request's `Origin`. `*` and `null` are refused. With none, the endpoint sends no CORS headers. They are also the pages that may open the JMAP WebSocket with a ticket (see `[jmap] vtc` below). |
| `full_tree_hubs` | list of domains | `[]` | Provider domains of hubs whose rooms get the full ratchet tree with every Commit, for a hub that does not rebuild the tree from the Commits it sees. Other hubs get `distributionService`. The full tree grows with the room and is sent on every Commit. Compared without regard to case. |
| `blob_quota_bytes` | integer, octets | `268435456` (256 MiB) | The most octets of uploads that no stored message refers to yet. An upload past the quota first deletes the oldest such uploads older than an hour, or is refused. |
| `blob_quota_count` | integer | `256` | The most such uploads. Same rule. |
| `connections_per_user` | integer | `16` | The most long-lived connections (IRC connections, JMAP WebSockets and EventSource streams together) one user may have open at once; the same for every user. Times the users running, it is also how many connections not yet logged in each kind of address may hold ([frontend-auth.md §7.1](design/frontend-auth.md#71-no-lockout)). Not 0. See [Several users](#several-users). |

There is no separate push setting: the live stream delivers as it goes. A stream that ends, or that the server refuses, is opened again by a sync the agent runs 1 second after the loss, then after 2, 4 and so on up to 60 seconds while it stays down (each delay drawn between half and all of that, so the agents of a restarted server do not all come back at once); the delay goes back to 1 second once a connection the server spoke on is lost. A connection refused at its hello (a revoked token: `unauthorized`) or closed before the server said anything more does not reset the delay, so such a stream settles at one try a minute. Any other sync, a fallback poll or one a client's write starts, also opens the stream, and `sync_interval_ms` keeps polling meanwhile. Attachments, sent or received, go over a second connection to the same endpoint, opened at the first transfer and closed after 30 seconds unused, so a large file does not hold up the answers on the first; if it cannot be opened, transfers fail until a delay that grows the same way, from 1 to 60 seconds, has run out. A received attachment that could not be fetched for a reason that may pass (the server down or busy, or the token refused) is tried again at later syncs, after a delay doubling from 30 seconds to an hour, at most 12 times. None of these delays is a setting. There is no `binding` key any more (decision mimid-1wgh.177): a file that still has one is refused at start as having an unknown key, so remove it.

The connections to the server, and every connection the agent's listeners accept (`listen`, `[jmap] listen_tls`, `[irc]`, `[frontend]`), have Nagle's algorithm off (`TCP_NODELAY`): with it on, a small write that follows another not yet acknowledged waits for the peer's delayed ACK, about 40 ms on Linux (bead mimid-6z9i).

### `[franking]`

How the agent treats an unfranked message in a room that requires franking (one whose `app_components` lists `frank_aad`), by the domain of its sender ([peer-posture.md](design/peer-posture.md) §4; decision mimid-1wgh.371). The same shape as the server's:

```toml
[franking]
default = "learn"            # require | learn | allow

[franking.peers."peer.example"]
mode = "allow"
```

`require` discards such a message; `learn`, the default, shows it, unverified, until a message from that domain has carried a frank that verifies, and discards it after; `allow` shows it. Every one is logged as `peer_deviation` (WARN, class `wrong`, or `downgrade` when the domain was seen franking), at most once a minute per domain with the count of those not logged, and counted as `mimid.peer_deviations` by kind and class. A message with half a frank is discarded in every mode. The domains seen franking are kept in the agent's database and survive a restart; `do peers` lists them with what each domain was seen doing, and `do peers forget <domain> [<kind>]` clears that (kind `franks` is the pin alone). The table holds at most 1024 domains; past that the least recently seen one without a pin is dropped.

`unfranked_from`, the list that did this before, is read for one release as `mode = "allow"` for each listed domain that `[franking.peers]` does not name, and the agent logs `franking_legacy_key` at start; move the domains to `[franking.peers]`. Both need a restart to change.

### `[provider]`

How `users add` and `users remove` reach this provider's hub (see [Enrolling users](#enrolling-users)). The agent and the hub share a host in this mode. The daemon reads neither key.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `admin` | loopback address | none | The hub's loopback admin API, its `local_listen`, e.g. `127.0.0.1:8081`. Any other address is refused: the API is plain HTTP and may carry the hub's `local_token`. Without it `users add` and `users remove` are refused; `users remove --abandon` needs neither. |
| `admin_token_file` | path | none | A file holding the hub's `local_token`, sent as a bearer token, for a hub that sets one. Surrounding whitespace is ignored. It is read at any mode; one its group or others can access is read with a warning, `agent_token_group_access` or `agent_token_world_access`. Needs `admin`. |

### `[server_tls]`

How the agent checks the certificate of an `https` `server_url`. Without the table it accepts a certificate that leads to one of the Web PKI roots compiled into it (the `webpki-roots` bundle), not the operating system's store.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `roots` | list of paths | `[]` | PEM files of CA certificates trusted for the server's certificate, in addition to the Web PKI roots: for a server whose certificate a private CA issued. Each file holds one or more `CERTIFICATE` blocks. The server's `[peer_tls] roots` is the same for its peers. |

The files are read when the configuration is read, at start and at each `REHASH`: one that cannot be read, is larger than 4 MiB, holds no certificate or holds one that is not a usable CA certificate refuses the configuration, and the error names the file. A change needs a restart. Every connection the agent makes to its server, the live stream and the second connection for attachments, uses it.

### `[jmap]`

The JMAP Chat front end. On by default.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | boolean | `true` | Serve JMAP Chat at `listen`. With `false`, the HTTP listener, if `listen` is set, still serves the did:webvh log endpoint and answers `404` on the JMAP paths after the Host and credential checks. |
| `listen_tls` | socket address | none | Where the endpoint also listens with HTTPS, on any address: a private address is the safe choice. Needs `[tls]` and `enabled = true`. Off by default. An address that may be reachable from the internet is allowed, with a WARN at start. |
| `webpush` | boolean | `true` | Whether a JMAP client may register for Web Push (`chatPush`). See [Push](#push-what-the-push-service-sees). |
| `vtc` | boolean | `false` | Whether the agent offers calls: `VTCCall` and its signalling, and `VTCCall/exportMediaSecret`. Off by default, unlike everything else here. See below. |

`listen` itself stays loopback only, because it is plaintext; `listen_tls` is how a client on another device reaches the endpoint. Its Session is its own: `apiUrl`, `uploadUrl`, `downloadUrl`, `eventSourceUrl` and the WebSocket URL all name the first `[tls] names` entry over `https:` (`wss:` for the socket), so a client is given URLs it can reach and whose certificate matches. With no configured name the address itself is used. One certificate serves every front end, each on its own port; there is no HTTP/2.

With `[jmap] enabled = false`, no `[irc]` and no `[frontend]` transport, the agent would serve nothing, and the configuration is refused.

#### `[jmap] vtc`: calls, and why it is off

With `vtc = true` the Session advertises `urn:ietf:params:jmap:vtc` and a JMAP client can start a call in a chat, learn that one is running, exchange SDP offers, answers and ICE candidates, and fetch the call's media secret. The agent hosts the call's own MIMI room under the chat's room and carries the signalling as messages in it, so the signalling is authenticated and end-to-end encrypted like any other message. mimid ships no media stack: the client does the audio and video itself.

`VTCCall/exportMediaSecret` hands the client the call room's MLS exporter secret for the epoch the group is in. That is input keying material for the client's own media key schedule, never a media key: the client derives afresh for each epoch, and a membership change rekeys the call because it rekeys the room. Ask with the epoch you believe the call is in and you get `stateMismatch` with the current one rather than a secret nobody else is using.

It is off by default because it is the one capability here that hands out key material, and because nothing implements the extension yet. While it is off the capability is absent from the Session and a request naming it in `using` gets `unknownCapability` (HTTP 400), so a client can tell "no calls here" from "calls refused".

**Nothing announces a call outside its own room.** The only signal a call exists is the MLS invite into its own room, which a client with no VTC surface cannot interpret as a call. There is no message in the parent chat and no marker for a call having ended. The `mediaTypes` and `subject` a client sets on `VTCCall/set` go no further than its own object, because the call room carries neither, so a client that joins a call it did not start learns neither; the SDP is what says which media a call carries.

**A call room is marked as one.** The agent puts a private-use component (0xF022, mimid's own, not from any spec) in the call room when it creates it, and only a room carrying it is treated as a call. A room under a chat without it is shown as an ordinary chat or channel. A client of another MIMI implementation cannot be added to a mimid call room, because MLS requires every member to support that component.

Receiving signals needs the JMAP WebSocket at `/jmap/ws`, which the Session advertises: a call signal is an ephemeral event and the EventSource carries only "these types changed, re-fetch", which a signal is not. A client sends `VTCStreamEnable` on the socket and the agent pushes each `VTCCallSignal` as it arrives.

The socket takes the same `Authorization` header as every other route. A browser cannot set headers on a WebSocket, so a page first asks `POST /mimid/ws-ticket` with its credential and gets `{"ticket": "...", "expiresInSeconds": 30}`, then opens `/jmap/ws?ticket=<ticket>` with the subprotocol `jmap`. A ticket works once, within 30 seconds, and stops working when the credential that minted it is revoked. The page's origin must be in `allowed_origins`: a ticket upgrade from any other origin, or with no `Origin`, is refused with `403`, so with `allowed_origins` empty no browser can open the socket. At most 64 tickets are outstanding; past that, minting answers `429`. See [frontend-auth.md §4.2](design/frontend-auth.md#42-jmap-chat).

### `[irc]`

The IRC front end. Absent means no IRC. An empty `[irc]` table turns it on with the defaults.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `listen` | socket address | `127.0.0.1:6667` | Where the IRC server listens, without TLS. Any address, not only loopback (decision mimid-1wgh.92). Off loopback the traffic is cleartext: message bodies, and the credential itself with `PASS` or SASL PLAIN, though not with SASL SCRAM-SHA-256. Keeping it off the wrong network is yours to do, with a firewall or a proxy. A credential is required on every listener. Browsers refuse to connect to port 6667, which blocks web pages from sending HTTP to it. |
| `listen_tls` | socket address | none | Where the IRC server also listens with TLS, on any address: a private address is the safe choice. Needs `[tls]`. Off by default. An address that may be reachable from the internet is allowed, with a WARN at start. |
| `server_name` | string | `"mimid.invalid"` | The name the IRC server gives itself: at most 63 characters, letters, digits, `-` and `.`, with at least one dot and no empty label. |
| `webpush` | boolean | `true` | Whether IRC clients may register for Web Push (the `soju.im/webpush` capability). See [Push](#push-what-the-push-service-sees). |

**Calls on IRC.** A stock IRC client has no media stack, so it cannot show a call's audio or video, and a call's own MIMI room gets no channel: there is nothing to join by mistake. The service verbs drive one anyway (bead mimid-1wgh.138.13), for a media stack the user runs elsewhere: `start-call #channel [<nick>[,<nick>...]]` starts a real-time call in a room of its own and answers with that room's URI; `call-signal <call room URI> <offer|answer|candidate> <sdp>` sends one SDP signal in it; `rekey <call room URI>` moves it to a new epoch, so every member derives a fresh media secret; and `media-secret <call room URI>` shows the current epoch's secret as standard base64, the input keying material for the media layer's key schedule. The secret is shown only over IRC's service, whose answer goes to the connection and warns that the client may log it; `/msg *mimid` keeps it in the service query window. It is never put in the JMAP system Chat, whose answers are stored notices (decision mimid-1wgh.221). `call <url> [<description>]` is the separate link kind of call: a link to a call hosted elsewhere. All four verbs work as `/msg *mimid`, `MIMID`, `SQUERY` and a CTCP query.

The client logs in with a credential (the token in `<state_dir>/agent-token`, or an app password) by SASL PLAIN, SASL SCRAM-SHA-256 or as its server password (`PASS`). If both SASL and PASS come, SASL decides. A client that turned on the `sasl` capability and sent no credential gets `FAIL * ACCOUNT_REQUIRED`; others get 464.

Failed logins are never locked out, but after 5 failures from one address in 10 minutes (20 from loopback; IPv6 counted per /64) each further failure is answered after a delay, 1 second doubling to 30, until a login from that address succeeds. Connections that have not logged in are capped at 8 per address (IPv6 counted per /56), and each must log in within 30 seconds. In all, each of three kinds of address may hold as many as the users running times `connections_per_user` (16 for one user): loopback, addresses a login has succeeded from since the agent started, and every other address. So a flood from addresses never seen before cannot keep out a client on loopback or one that has logged in from its address before ([frontend-auth.md §7.1](design/frontend-auth.md#71-no-lockout)).

**The service.** What IRC has no command for is a command to the service nick `*mimid`: `/msg *mimid <command>`, or, from a client that will not open a query with that nick or from a script, the raw verb `/quote MIMID <command>` (some clients spell it `/raw`). Both reach the same commands and get the same answers, as NOTICEs from `*mimid`; a client may show those in its status window rather than in the query. `/msg *mimid help` lists the commands. Use the `/msg` form for `password add`, whose answer is a secret shown once.

**The operator's admin commands.** A user whose row carries the operator flag ([Several users](#several-users)) can run the hub's admin commands from a client: `/msg *mimid admin <command> [argument ...]`, `/quote MIMID admin <command> ...`, `SQUERY *mimid :admin <command> ...`, or `admin <command> ...` in the JMAP system Chat. The words after `admin` are exactly those of `mimid admin <config.toml>` ([operating.md](operating.md#the-admin-commands)), and the agent runs them through `[provider] admin` with the same `mimid-admin` handler as the CLI. `admin` is a separate word because the service's `rooms`, `users`, `remove`, `ban` and `consent` already mean something local. A user without the operator flag is refused, and the refusal is audited. The answer is the command's JSON, or `written to <path>` for a `dump ... --to`; a long answer is split over as many IRC NOTICEs as the 512-octet line needs. The system Chat takes every command that `Command::allowed_in_system_chat` allows (INVENTED, NOT FROM SPEC, decision mimid-1wgh.386): `token`, `provider-key --private` and a `dump` of a key-material table are refused there before they run because their answer is secret, and `danger sql` because its arbitrary SQL can change or destroy the hub's database with no undo, so nothing is issued, read, written or executed. On IRC, and over the front-end socket, secret answers are shown once, to the operator's connection only, and `danger sql` runs with the operator warning that the client may log the line. The `danger sql` statement is never logged.

**Client packs.** [The client packs](../clients/irc/README.md) add the MIMI verb layer on top of `mimid-agent <config> setup <client> <device>`. WeeChat's Python script, irssi's Perl script and HexChat's Python addon provide `/mimi <verb> [args]`, send it as `MIMID`, and route `*mimid` NOTICEs to one predictable place, which for HexChat is the network's server tab whichever tab is in front; HexChat's pack also takes `/mimi squery <verb>` and `/mimi privmsg <verb>` for the trailing-parameter forms; The Lounge's is a server-side plugin the instance operator installs, which adds `/mimi` for everyone on the instance and handles no incoming message, so service answers take The Lounge's own route to a `*mimid` query or the lobby; Goguma has no extension API, so its pack is a configuration and a generated command card for `/quote MIMID <usage>` and `/quote PRIVMSG *mimid :<usage>`. Halloy has no scripting API either: its pack is generated `mimi-<verb>` aliases to merge, each sending `/raw MIMID`, with Halloy's own `reroute.notice` putting service answers in the server buffer. Those aliases are global, not per-server, so one typed in another server's buffer is sent there; its README says so. Exact bytes on the wire are not exact free text at the service, because mimid rejoins a `MIMID` line's separate parameters with one space each: a command whose text tail must arrive as typed goes as a trailing parameter, `/msg *mimid <command>` or `/raw PRIVMSG *mimid :<command>`. The generated common tables exclude secret, media, operator and transport-only commands; the README gives the layout, the regeneration command and the installation model, and each pack's README records the real-client verification, or says that it is still outstanding.

**From a line to its message.** `/msg *mimid msgid <id>` (or `/quote MIMID msgid <id>`) takes the `msgid` your client shows for a line, or the message ID a trace carries as 64 hex digits (see `[telemetry]`), and answers with both ids, the room, the sender and when the hub accepted the message. It answers only from what the agent keeps: for a message that expired or was deleted here, or never arrived, it says what the msgid itself holds (the acceptance time and octets 1 to 10 of the message ID) and nothing more. The JMAP system Chat takes `msgid <id>` too, with a `senderMsgId`.

**When a message has not arrived.** `/msg *mimid status` (or `/quote MIMID status`, or `status` in the JMAP system Chat) says what waits in the agent's outbox and which groups this device holds out of sync. The outbox is listed room by room: how many messages, Commits, sets of proposals and external Commits wait, how often the oldest has been sent again since the agent started (the outbox keeps no time, so its age is not known), and, where the provider answered `rateLimited` with a `retryAfter`, how long until the room's entries go again. Then each group marked out of sync, with its epoch and the reason (the agent marks a group it cannot follow and waits, rather than deleting it), and each room behind a gap, whose Commits were missed and which waits to be rejoined. With nothing waiting it says so, part by part. It reads the agent's database on a connection of its own, so it answers while a sync runs, as the agent last committed it. `STATS a` ends with the same lines.

**Two ways out of a room.** MIMI has two and PART has one meaning, so the service names both. `/msg *mimid leave <room>` (or `/quote MIMID leave <room>`) stops you being a participant: every device of yours leaves, and only a new invite brings you back. It is what PART of a channel does, and it is refused in a one-to-one room or any other fixed-membership room, which room-policy-04 §5 says no one can leave. `/msg *mimid unplug <room>` takes every device of yours out of the room and leaves you a participant: you receive nothing from it until `/msg *mimid plug <room>`, typed on the device that unplugged it, brings that device back by an external Commit; while you are out the room has no channel, so name it by the URI the unplug answer gives, or a one-to-one room by the other person's nick. Nothing else does by itself: not an invite, since you are still listed, and not another device of yours, since a user whose devices another member kicked is listed the same way and must not slip back in by itself. `join <room>` on a device brings that device back, as it does after a kick (below). After the plug a new device of yours joins the room too, but your other devices that unplug took out stay out. Unplug is the only way out of a one-to-one room, which you name by the other person's nick. None of the three is private: the other members receive a Commit that removes you, removes your devices or adds one back. A `<room>` is a `#channel`, a room URI or a number `catalogue` printed. The JMAP system Chat takes all three.

**Coming back after a kick.** A member's `kick` takes your devices out and leaves you a participant, and room-policy-04 §2.1 lets a kicked user "re-enter the room at any time". mimid's agent never does that by itself: no sync, gap recovery or restart brings a kicked device back. You do, by asking: `/msg *mimid join <room>` (name it by its URI, since while you are out the room has no channel) or `join` in the JMAP system Chat adds the device you ask on by an external Commit, and the other members see your device come back. Each of your devices the kick took out comes back only when you ask on it. A user removed from the room (off its participant list) or banned in it (role 1) is refused: the room's hub will not give either the room's state, unless the room is open and the user was removed rather than banned. A removed user needs a new invite, a banned one an unban.

**Bans with terms, and any role.** `MODE #channel +b nick` bans and `MODE #channel +o nick` makes an admin, but neither can say more. `/msg *mimid ban <room> <user> [<expiry>] [<reason>]` (or `/quote MIMID ban ...`) bans with a reason and an expiry: for example `ban #chat bob 7d spamming links`. The expiry is a duration as `expire` takes one, but its unit is required: `90s`, `30m`, `12h`, `7d` or `2w`, at most `365d`; a third word that is not one starts the reason, so `ban #chat bob 3 strikes` has no expiry. A ban gives the user the room's "banned" role and removes every device of theirs; the other members receive that Commit. The reason and the expiry are not part of it: room-policy-04 gives a ban neither, so they stay in this agent, and this agent lifts the ban at its first sync after the expiry, if your role may still unban. Banning someone banned already changes only the terms you give and sends nothing. `unban <room> <user>` gives them the room's "member" role again, in a Commit the others see, and adds none of their devices. `role <room>` lists the room's roles by number and name with who holds each; `role <room> <user>` says one person's; `role <room> <user> <role>` gives someone any role the room defines, by number or name, other than 0 (not a participant: use `remove`) and 1 (use `ban`). The others see that Commit too. The agent does not check your own role first: the room's hub decides each change by the room's policy, and if it refuses, the answer says so and nothing changes. A `<room>` here is a `#channel`, a room URI or a `catalogue` number. The JMAP system Chat takes all three.

**Declining an invite.** An invite has already added you: the inviter's Commit put you in the participant list and your devices in the group, which is why the inviter's IRC client shows you JOIN at once. `/msg *mimid decline <invite>` (or `/quote MIMID decline ...`) turns it down by leaving the room, as `leave` does: the other members see a Commit take you off the participant list and your devices out of the group, and the inviter's client shows you PART. In a one-to-one or other fixed-membership room, which you cannot leave, your devices leave it as `unplug` does, and the participant list still names you. If another device of yours already accepted the room, you stay in it there: only this device leaves the group, the other members see one device of yours go, and `plug` does not bring it back (use `leave` on the other device to leave the room). Nothing of the room is kept here, except that the catalogue lists it as declined. If your provider cannot be reached the leave is queued and sent at the next sync. Nothing is sent, and the answer says your device stays in the group, if the invite's Welcome cannot be joined, or if the room's policy refuses the leave or the removal of this device. Name the invite by the number `invites` printed, by `&invite-<number>`, by the `#channel` its INVITE named, or by its room URI. `deny <user>` refuses someone's invites at each outstanding request's scope, or for every room when none is outstanding; `deny <user> <room URI>` refuses them for one room. The JMAP system Chat takes `decline` too, and destroying an invited Chat in a JMAP client declines the same way.

**Housekeeping on this device.** Two commands change only what this agent keeps; neither sends anything, so no other member and none of your other devices sees them. `/msg *mimid delete-local <room>` deletes the room from this agent: its record, its messages, its bans, its read positions and the files of its attachments. It is not leaving, and it is not `forget-room`, which deletes the catalogue's entry for a room. If you are still in the room, the next sync makes a new, empty record for it and new messages arrive there; `leave` or `unplug` first to be out of it. A room you are out of stays gone. `/msg *mimid forget-read <room>` deletes where you read up to in a room, so a client shows no read marker (`MARKREAD` answers `*`) until one is set again; messages already read stay read. A `<room>` is a `#channel`, a room URI, a `catalogue` number, or for a one-to-one room the other person's nick. The JMAP system Chat takes both.

**Consent and contacts.** Consent lives at your provider; contacts live in this agent. `/msg *mimid consents` (or `/quote MIMID consents`) lists the consent records your provider holds, asked of it afresh: who asked you and what you decided, whom you asked and what they answered, each with its room scope when it has one. It also shows your keyMaterial policy and any automatic reciprocal grant still pending; a grant that ends in failure is a warning. `consent policy` shows the policy, and `consent policy explicit` or `consent policy implicit` sets it for your account only. New accounts start `explicit`: only people you allow may fetch your KeyPackages. `implicit` keeps the old allow-unless-denied behaviour. Migration 0040 put existing accounts on `explicit`; the policy is yours, and no request or service command names another user. `consent request <user>` asks someone for consent to fetch their KeyPackages, which inviting them needs; your provider passes the request to theirs (protocol-07 §5.7), they are shown it, and they answer with `allow` or `deny`. When both accounts are on the same provider, the request is delivered locally with the same semantics, not sent through a peer endpoint. `consent cancel <user>` withdraws the request; an answer they already gave stays. An invite also asks by itself when the invitee has not allowed it: it makes a room-scoped request, then asks for KeyPackages once. If the invitee's provider refuses for consent, the invite is reported as waiting for consent, and no KeyPackage is used; retry it after they answer, because it is not replayed automatically. A refusal of `noConsentForThisRoom` means they may have allowed another room, while `noConsent` is the catch-all; an explicit revoke sends no request and no KeyPackages fetch. The provider's dynamic contact rule is room-scoped too: when it hosts the invite's room and both users are current participants, it lets the fetch through without writing a grant. A room it does not host, or one either user has left, needs an explicit grant. `allow <user> [<room URI>]` and `deny <user> [<room URI>]` answer for that room only when one is named; with no room they answer each outstanding request at its own scope, or for any room when there is none. Incoming requests, grants and refusals are pull-only: read them with `consents`; there is no incoming-request change-feed event. Accepted invites also leave a room-scoped reciprocal grant so the invitee may fetch your KeyPackages for that room only. A pending reciprocal grant is listed by `consents`, retried with backoff, and a terminal failure is a warning; leaving or being removed from the room does not revoke a grant already made. `contacts` lists the people this agent keeps, with the names you gave them and who is blocked. `contact add <user> [<name>]` adds someone (or names someone already met), `contact rename <user> [<name>]` sets or clears your name for them, `contact block <user>` and `contact unblock <user>` mute and unmute them, and `contact forget <user>` forgets them. None of these is sent to the person, a room or your provider; with the self room on (below), your other devices get the change. **A block is not a deny.** A block drops here what the person sends, and nobody is told; they can still fetch your KeyPackages and invite you. `deny <user>` refuses that at your provider at each outstanding request's scope, or for every room when none is outstanding; naming a room refuses only that room. Forgetting a blocked person keeps the block, so their messages are still dropped until `contact unblock`. A `<user>` is a nick, a user URI or `name@domain`. The JMAP system Chat takes all of these.

**Looking under the hood, and repairing.** Four commands reach the agent's MLS state. `/msg *mimid key-packages` (or `/quote MIMID key-packages`) asks your provider now how many of this device's KeyPackages it still holds; each invite of this device takes one, and the agent tops them up to `key_packages` after each sync. `key-packages publish <n>` publishes `n` more at once, 1 to 64, whatever the stock; your provider refuses past its own limit. `status` ends with the stock as last counted, without asking. `/msg *mimid did-webvh refresh` reads `[did_webvh] log_file` (and `witness_file`) now and takes the log, exactly as a change to the file does: a newer log is committed to every room you are in, the log the agent holds is left as it is, and a log the agent refuses (one naming another user, or not extending the current one) changes nothing and the answer gives the reason. Without a `log_file` it says so. `/msg *mimid epoch <room>` says the room's MLS epoch at this device and its epoch authenticator (RFC 9420 §8.7) in groups of eight hex digits. Read both to another member over a channel you trust: at the same epoch the authenticators match only if your devices hold the same group. `/msg *mimid resync <room>` rejoins a room this device holds out of sync, or that is behind a gap, by an external Commit that replaces this device's leaf; `status` lists both kinds. The agent never deletes a group it cannot follow: it marks it and waits, and for a gap it tries this rejoin itself at each sync. A group marked out of sync because the hub accepted this device's Commit but the device could not apply it is rejoined automatically too, after one minute and then with a backoff that doubles to a day; the user gets a problem notice only when a try fails, once for the run of failures. The mark that the room is one of these is in the agent's state, so a restart starts the one-minute wait again; the failure count and the next try are in memory. Marks made by an earlier version, and marks for an external Commit's entry, wait for you like any other out-of-sync group. The other members see the Commit, and what was sent while the group was stuck is not read here. A room in sync, or with entries still in the outbox, is refused with the reason. A `<room>` is a `#channel`, a room URI, a `catalogue` number, or for a one-to-one room the other person's nick. The JMAP system Chat takes all four.

**Verifying contacts on IRC.** Your provider says which device belongs to whom; verifying checks that yourself, with the contact, in person or on a call you trust (docs/design/identity-trust.md). All of it is through the service nick:

- `/msg *mimid identity <nick>` shows what can be compared. If you both have did:webvh, a 60-digit comparison code in three rows; if only they do, their 30 digits, labelled *"Verifies bob only. bob can't verify you until you set up did:webvh."*; if they have none, that there is nothing per-user to verify. Then each of their devices: its 30-digit fingerprint, credential and trust. `identity` on yourself shows your own half, which is what a contact compares.
- Once the code matches what they read from their own agent, type the line `identity` printed: `/msg *mimid verify <nick> code <check>`. The check is five digits of that code, so a `verify` can only confirm a code you were shown: if their identity changed after you looked, the check no longer matches and nothing is verified. `verify <nick>` alone only tells you to compare first.
- `/msg *mimid verify <nick> <digits>` verifies one device: the first five or more digits of its fingerprint, as `devices <nick>` shows it. If several of their devices start the same, give more.
- `/msg *mimid unverify <nick>` and `/msg *mimid unverify <nick> <digits>` take a verification back.
- When a contact's did:webvh identity changes, a notice says so and names the line to accept it unverified: `/msg *mimid accept <nick> <scid>`. Verifying the new code accepts it too. `/msg *mimid accept <nick> basic` accepts a contact who now has no did:webvh at all: it warns first, because that is exactly what a provider impersonating them would look like, and acts only as `accept <nick> basic confirm`.
- `/msg *mimid devices` lists your own devices with their fingerprints, for a contact to compare.

A message from a device that contradicts something starts with a mark: `[changed identity] ` (it breaks the identity pinned for its sender), `[certificate unverified] ` (its x509 chain does not validate) or `[unverified device] ` (you verified this person, and not this device). A client with `message-tags` also gets every received message's trust as the tag `reviewcommit.com/trust` (`changed`, `certificateUnverified`, `verified`, `unverified`, `pinned`, `certified` or `provider`). Both are what the message arrived with: verifying later does not change lines already shown, or history fetched again.

### `[frontend]`

The front-end protocol between the agent and a front end that runs as its own program, such as [`mimid-irc`](#irc-out-of-the-agents-process-mimid-irc) (docs/design/agent-frontend-protocol.md), over a Unix socket, plain TCP, TLS or a WebSocket. **Every transport is off by default.**

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | boolean | `false` | Serve the protocol on a Unix socket. |
| `path` | absolute path | `<state_dir>/frontend.sock` | Where the Unix socket is. Needs `enabled`. |
| `listen` | loopback address | none | Serve it over plain TCP, e.g. `127.0.0.1:8486`. Any other address is refused: the frames, the credential included, are plaintext. |
| `listen_tls` | address | none | Serve it over TLS on any address, with the `[tls]` certificate, which it needs. A public address gets a warning at start. |
| `websocket` | address | none | Serve it as a WebSocket at `/mimid/frontend` over TLS on a listener of its own, on any address, e.g. `192.168.1.2:8488`, with the `[tls]` certificate, which it needs. That listener serves nothing else, and works with `[jmap]` off. With `[jmap] listen_tls` the path is served there too. The plain HTTP listener (`listen`) never serves it. A public address gets a warning at start. `websocket = true` is refused: it is an address now. |

Over every transport the front end's hello carries a credential, the agent token or an app password, checked and slowed on failure as every other login is (failures count against the peer's address; on the Unix socket against 127.0.0.1). Over TCP, TLS and the WebSocket there is no peer-uid check, so that credential is the only credential gate. At most 8 front-end connections past their hello are held in each of two pools, the Unix socket's and the network transports' together; each must say its hello within 10 seconds, and each names an `instance`: a second connection with an instance already connected, over any transport, is refused.

The Unix socket is mode 0600, in a directory the agent requires to be 0700 and its own user's, and a connection is let in only from a process of the agent's own uid. A socket left at the path by a killed agent is replaced at start; a socket another process still listens on, or any other kind of file there, stops the agent. The socket is first made under a temporary name beside it, the path's file stem with `.tmp` (`frontend.tmp` for the default), so `path` may not itself end in `.tmp`. The path must fit in 107 octets (103 on macOS), and so must the temporary name.

The WebSocket carries one frame body (without the frame's length) in each binary message, at most 1 MiB. Its upgrade passes the Host check of `[jmap] listen_tls`, on either listener (a loopback name, a `[tls] names` entry or the listener's address, at its port), and must carry an `Origin` header naming one in `allowed_origins`, or it is refused with `403`; one with no `Origin` is refused too, so a front end that is a program sends one that is listed (`mimid-frontend-client` takes it in its WebSocket transport). No `Authorization` header is read on this path: the credential is in the hello.

The front end gets the records without anything another front end keeps in them, never sees the user's self room, and sends every write and every credential check to the agent.

### `[tls]`

Where the certificate of the TLS listeners comes from (docs/design/frontend-auth.md §5). Needed by any `listen_tls`; absent by default.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `source` | `"files"`, `"acme"` or `"local-ca"` | required | `files`: a PEM certificate chain and key you already have. `acme`: a publicly trusted certificate from an ACME authority over DNS-01, if you have a domain. `local-ca`: an authority the agent makes itself, which you install on each device (see below). |
| `names` | list of DNS names | `[]` | The names the certificate covers. The first is the name setup prints. |

`[tls.files]` has `cert` and `key`, PEM paths. The agent reads them at start, and again within a minute of either changing; open connections keep the certificate they started with.

A renewal that works logs `agent_certificate_renewed` at INFO with the new `not_after`; one that fails logs `agent_certificate_renewal_failed` at WARN, or at ERROR once the certificate in use is within 3 days of expiry, and the old certificate stays in use either way.

**The agent warns before the certificate expires.** Whatever `source` it came from, the agent reads the certificate's own `notAfter` and logs `agent_certificate_expiring` at WARN from 14 days before, at ERROR from 3 days before, and `agent_certificate_expired` at ERROR every hour once it has expired. Each carries `names`, `source`, `not_after` (RFC 3339) and `days_left`. An expired certificate keeps being served rather than closing the listener: clients will refuse it, and the log says why. With `source = "files"` this is the only sign you get that your own certbot timer has stopped working. A certificate the agent cannot parse is served with no expiry check, which it says once at DEBUG.

#### `source = "acme"`

A publicly trusted certificate from an ACME authority, renewed without you, for a user who has a domain. Nothing is installed on any device. `[tls] names` are the names it is ordered for, all in one certificate, and they have to be names you control the DNS for.

**DNS-01 only.** HTTP-01 and TLS-ALPN-01 need the agent reachable on port 80 or 443 from the internet, which a personal agent usually is not. DNS-01 needs no inbound connection, so it works for a name pointing at a private address — but something has to write a TXT record at `_acme-challenge.<name>`, which `dns` picks.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `directory` | https URL | required | The authority's directory, e.g. `https://acme-v02.api.letsencrypt.org/directory`. |
| `contact` | string | none | A contact URI for the account, e.g. `mailto:you@example.org`. |
| `dns` | `"hook"` or `"acme-dns"` | `"hook"` | How the TXT record is written. |
| `hook` | path | required with `dns = "hook"` | A command called with the record's name and value. |
| `root` | path | none | A PEM root to trust for the directory and the acme-dns instance instead of the public roots, for a private authority (Boulder, Pebble, step-ca). |

`[tls.acme.acme-dns]`, with `dns = "acme-dns"`: `url`, `username`, `password` and `subdomain`, all from the one-time registration at that instance.

The hook is your command, the way lego's, acme.sh's and certbot's manual hooks work: the agent runs it with two arguments, the record's name and its value, and takes a zero exit as "the record is live". It does not look the record up to confirm, so a hook that returns before its provider has published leaves the authority to fail the challenge, and the order starts over. Give it up to two minutes.

```sh
#!/bin/sh
# $1 is _acme-challenge.chat.example.org, $2 is the value
your-dns-tool txt set "$1" "$2" && sleep 10
```

**The agent never removes a DNS-01 TXT record.** The hook is only ever called to write one: there is no remove call after the challenge, and the hook is not called again once the authority has validated it. With `dns = "hook"`, old `_acme-challenge` values therefore stay in your zone unless you clean them up yourself at the DNS provider, or arrange for your hook to do so after validation; do not remove a value while its order is still being checked. With `dns = "acme-dns"`, an update replaces the value on that instance's subdomain, but there is no delete call and the CNAME in your zone stays until you remove it.

In the state directory: `acme-account.json` (0600), the account, so the same one is used at every start; `acme-cert.pem` (0644), the certificate; `acme-key.pem` (0600), its key; and `acme-cert.json` (0644), the names and `directory` the certificate was ordered for. An account is bound to its exact directory URL: instant-acme's credentials record that URL, and it is the URL `from_credentials` uses, so a directory change (Let's Encrypt staging to production, for instance) makes the agent use the account for that authority, registering one if there is none, instead of sending the old account there. The first account stays in `acme-account.json`; an account for another directory is kept in `acme-account-<sha256 of directory>.json` (0600), and switching back reuses it. Nothing deletes these account files, so trying several authorities leaves one 0600 file per directory. Changing the URL's spelling, even a trailing slash, counts as another directory. The pair is written through temporary siblings and renamed key first, so an interruption cannot leave a new certificate with the old key. The sidecar is removed before the pair is replaced and written only after both new files are durable, so an interrupted renewal leaves no sidecar and orders once more rather than trusting the new certificate under the old names. At start the agent loads the pair together: a mismatch, a malformed file or a missing file is ordered again even when the certificate is not due, which is how an interrupted renewal repairs itself. The temporary files are left on failure; the next attempt replaces them, and the key's may be the only copy of the issued key. A new certificate is ordered once two thirds of the certificate's own lifetime has passed, which is Let's Encrypt's advice, and at once whenever `[tls] names` or `directory` differs from the sidecar. A state directory made by an older agent has no sidecar, so its first start after the upgrade orders once, even when neither setting changed; that is the migration. The lifetime is read from the certificate, so a short-lived profile (Let's Encrypt's six-day one, for instance) renews on its own schedule; a certificate the agent cannot parse falls back to the file's age against an assumed 90 days. A failed order is tried again an hour later; each further failure in a row doubles the wait, up to a day, and a success starts it over at an hour. If the order fails when the agent starts (the network is not up yet, the hook is broken, the authority is down or rate limiting) and the stored certificate has not expired and still matches its key, the agent starts on it, logs `agent_acme_start_on_stored_certificate` at WARN, and retries on that schedule; with no stored certificate, or an expired one, it refuses to start. When the order was needed because the names or directory changed, that fallback can still be the old certificate until a retry succeeds.

##### `dns = "acme-dns"`

[acme-dns](https://github.com/joohoi/acme-dns) is a DNS server for this one job: it serves the `_acme-challenge` records for a subdomain you CNAME to it, so your own provider needs no API. Register once at an instance (your own, or the public `auth.acme-dns.io`), which gives you a username, a password and a subdomain; then put a CNAME in your zone, by hand, once:

```
_acme-challenge.chat.example.org.  CNAME  <subdomain>.auth.acme-dns.io.
```

From then on the agent posts each challenge value to that instance and it serves the record. **The agent never touches your real zone**, and the credentials it holds can write nothing but that one subdomain, unlike a hook with full DNS access. The password is a secret: it is redacted wherever the configuration is printed and never logged.

As with the hook, a 2xx is taken as proof the record is live; the CNAME is not checked, so a missing one shows up only as the authority failing the challenge.

**Not built, and not planned:** the third way §5.2 names, an RFC 2136 dynamic update with a TSIG key. A hook calling `nsupdate` drives the same protocol with a tool you already have.

#### `source = "local-ca"`

For a user with no domain of their own. The agent makes its own certificate authority, signs a certificate for the `[tls] names` with it, and you install the authority on each device; after that your clients trust it with no warning. This is the most work of the three. The alternative is a self-signed certificate, which many clients refuse outright and the rest warn about on every connection.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `bootstrap` | socket address | none | A plain-HTTP address serving the install page and nothing else. Off by default. |

In the state directory: `local-ca.key` (0600) and `local-ca.pem`, the authority; `local-ca-leaf.key` (0600) and `local-ca-leaf.pem`, the listener's; `local-ca.names`, what they were made for.

- **The authority is name-constrained** to exactly the `[tls] names`, as DNS-name and IP-address permitted subtrees with a path length of 0, and the name forms the names lack are excluded whole: with only addresses it can sign for no DNS name, and with only DNS names for no address. A device that trusts it trusts nothing else it could sign for a server — not another name, and not another authority under it. Its extended key usage is server authentication alone, so a system that applies an authority's purposes to what it signs will not take it for signed mail or code either. An authority made before the exclusions were added lacks them (and the key usage), and is remade only when `[tls] names` changes: the agent warns about it in its log at each start, and does not remake it by itself, since every device would have to install it again. Delete `local-ca.names` and restart to remake it, then install the new one.
- **The certificate lasts 90 days** and is made again once it is 60 days into that life, judged by its own `notAfter` so that a certificate copied in with a fresh timestamp is still renewed when it is due. The authority lasts 10 years and is not renewed: once its own `notAfter` has passed, the agent makes a new authority and a new certificate, and you install the new authority on each device. The setup page is built at startup, so if a running agent replaces an expired authority, restart it before using the page to install the replacement.
- **The certificate is kept** across restarts, not made fresh each time, because Goguma and Conversations remember the one they first saw and would ask again otherwise.
- **Changing `[tls] names` remakes both**, since neither the constraint nor the certificate would cover the new names, and you install the new authority.

To install it, run `mimid-agent <config.toml> setup ca`, which prints the authority's SHA-256 fingerprint and the address to open. The page at `/mimid/ca` offers the certificate as `.crt` and as an Apple configuration profile, and shows the same fingerprint: compare the two before trusting it. The page needs no credential — its content is the authority certificate, which the TLS listener already sends in every handshake.

A device that does not trust the authority yet cannot open that page over TLS, which is what `bootstrap` is for: it serves the same page in the clear, on an address you name, and answers 404 on every other path. It is off by default; the other way is to copy `local-ca.pem` across by hand.

Per-device steps are on the page: on iOS, install the profile and then turn it on in Certificate Trust Settings (it is not trusted until that second step); on Android, install the `.crt` and accept the warning, though Goguma and Conversations do not need it; on a computer, add the `.crt` to the system store or point the client at it.

There is no revocation: a certificate expires rather than being revoked.

### `[self_room]`

Shares what you set about people across your own devices: whom you block, and the names you give your contacts (docs/design/self-room.md). **On by default** (decision mimid-1wgh.237): with no `[self_room]` table, a device makes or joins the self room at its first sync, and migrates what it holds (below). Set `enabled = false` to keep blocks and names on each device alone. Each device that has it on makes or joins one private room on your server whose only members are your own devices, and tells the others in it, end-to-end encrypted, what you changed. A block set on the laptop then reaches the phone, which drops that person's messages from when the block arrives there; a contact renamed on one device is renamed on all. Your server sees that you have such a room, which of your devices are in it, and when each change is sent and how large it is, not what it says. Both keys are read at start; a change needs a restart.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | boolean | `true` | Whether this device makes, joins and reads the self room. |
| `share_reads` | boolean | `false` | Whether this device also sends what you have read, and takes what you read on your other devices. Needs `enabled`. |

**The self room is hidden.** Neither JMAP Chat nor IRC shows it: it is not a conversation. A block or a name that arrives from another device shows in both front ends as if you had made it here (a JMAP `ChatContact`'s `blocked` and `displayName`; on IRC, the nick's `display-name` metadata, and the blocked person's messages not arriving). Another vendor's client on the same account may list it as an empty conversation.

**What `enabled = true` does the first time.** The device sends, as ordinary changes, the blocks and named contacts it already holds: every blocked user (a user you blocked and then forgot included), every contact with a name you gave, and with `share_reads` how far you have read in each room. It never sends an unblock or a forget, so turning it on cannot undo a block made on another device. The result is the union of every device's blocks, and for a contact named differently on two devices, the name of the device switched on last. The device whose name was replaced says so once in the system Chat (the `*mimid` service on IRC). It happens once per device (decisions mimid-1wgh.238, mimid-1wgh.255, mimid-1wgh.256).

**A new device** starts with nothing and is sent the current state by one of your other devices within about 30 seconds of seeing it join, or when that device next comes online. With no other device online it waits; the state is in no other place (no backup). Each of your devices says once when it first sees a new device of yours, in the room where it saw it, with how many devices you have, so a device you did not add stands out.

**`share_reads` and what it costs.** It is off by default because every shared read is a message your server sees, and its timing tells the server you have just read something, and which room if it was busy (decision mimid-1wgh.226). On, reads wait until two minutes after the last one, or ten minutes after the first one still waiting if you keep reading (decision mimid-1wgh.254), and go together, padded to one size, so the server learns only that you read something in about the last two minutes, or, from messages ten minutes apart, that you kept reading. Off, a message that deletes itself when read (view-once, or delete some time after reading) is read on each device separately: read on the phone, it stays on the laptop until you read it there too (decision mimid-1wgh.225 applies only between devices that both share reads). Blocks and names are shared whatever it says.

**Turning it off again** stops this device sending and taking changes; the self room stays hidden and what arrives in it is dropped. Turned on again after it dropped something, the device asks the others for the current state (decisions mimid-1wgh.245, mimid-1wgh.250).

### `[telemetry]`

OpenTelemetry export over OTLP/HTTP, with the same keys and defaults as the server's `[telemetry]` table (see [operating.md](operating.md#telemetry)). Off when the table is absent, which is the default: the agent runs on the user's machine, so it exports nothing until the user names a collector.

```toml
[telemetry]
endpoint = "http://127.0.0.1:4318"
```

Differences from the server:

- `service.instance.id` is `user_uri` (the state directory when the agent runs several users), so a collector that holds several agents, or an agent and its provider, can tell them apart. It also tells the collector which user this agent is; leave the table out if you do not want that.
- The spans follow a message, not a user action: `store_open_direct`, `store_host_room`, `store_send`, `store_sync` and `store_received` in the store, `agent_send_content` and `agent_receive` in the agent, and under those `mls_encrypt_and_stage`, `provider_submit`, `agent_host_room`, `agent_invite`, `finish_outbox`, `provider_fetch` and `handle_message`. They are at DEBUG, which `[telemetry] span_level` exports without the log printing them. `store_send`, `agent_send_content` and `store_received` carry `msgid`, the message ID as lowercase hex, which is the rendering a record keeps, so one message's path can be followed across both binaries. An IRC `msgid` tag and a JMAP `senderMsgId` are not that string: both carry the ULID built from the hub's acceptance time and octets 1 to 10 of the message ID, so the service command `msgid <id>` joins the two: given either, it answers with the other, while the agent still keeps the message (see [`[irc]`](#irc)). A front end's own work has no span, so a trace starts at the store. One INFO span named `user`, with `user` the user's URI, wraps each user's sync, expiry and stream-follower loops, so an event in them names its user at the default level (bead mimid-hehk.203).

`service_name` defaults to `mimid` in both binaries. Set it to `mimid-agent` if one collector takes the agent's export and a server's, so the two are not one service.

If telemetry cannot be flushed at shutdown, the agent logs `agent_telemetry_flush_failed`.

### `[did_webvh]`

draft-atwood-mls-didwebvh-credential-01. The table is optional, and so is each key in it.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `support` | boolean | `true` | Whether a BasicCredential agent shares rooms with `did_webvh` users. |
| `credential_type` | integer, 16 bits | `0xf013` | The `did_webvh` credential type, -01's interim private-use value. An agent or server built before this default changed uses -00's 0x0008, which -01 says never to use; the two do not recognise each other's `did_webvh` credentials unless one side sets `credential_type` to the other's value. 0x0000 to 0x0002 and GREASE values are refused. |
| `heads_component` | integer, 16 bits | `0xf013` | The `app_data_dictionary` component that carries the `did_webvh_heads` record; 0xF013 is a private-use value, -01's interim one. 0x0000 to 0x0005 and GREASE values below 0x8000 are refused. |
| `log_file` | path | none | The `did.jsonl` log from the user's controller for this device. Without it the agent uses a BasicCredential. With it, at every start the agent takes the log as its credential if it is newer than the one it holds and offers it to its rooms, and while it runs it takes the file again whenever it changes. The log must list this device's signature key and the user's URI in `alsoKnownAs`. |
| `witness_file` | path | none | The `did-witness.json` that goes with `log_file`. |

`credential_type` and `heads_component` must match the server's `[did_webvh]` values and those of every other member of the user's rooms. The key `heads_extension_type` of earlier versions is refused as unknown.

**Setting up a device.** The log has to list this device's signature key, and a device can take its first `did_webvh` credential only before it has published a KeyPackage or joined a room, which the daemon does as soon as it first starts. So get the key first, with the daemon not yet started:

```
mimid-agent <config.toml> device-key     # this device's signature key, hex; publishes nothing
```

It makes the device's identity in `state_dir` if there is none and prints its key, the same each time. Give it to the controller, write the log to `log_file`, then start the daemon. A device that has already run with a BasicCredential cannot switch: give that user a new device (a new `state_dir`) instead.

The HTTP endpoint also accepts a newer log at `POST /mimid/did-webvh/log`, with the same Host and token checks as JMAP, and `/msg *mimid did-webvh refresh` (or the same in the JMAP system Chat) reads `log_file` again at once.

### `[x509]`

The `x509` credential of RFC 9420 §5.3: members whose identity a CA vouches for. The table is optional, and so is each key in it. Without anchors the agent neither lists `x509` in its leaves nor checks anyone's certificate, so it cannot share a room with an `x509` member.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `anchors` | list of paths | none | PEM files of the CA certificates that other members' certificate chains must lead to. Each file holds one or more `CERTIFICATE` blocks. |
| `intermediates` | list of paths | none | PEM files of intermediate CA certificates. A member may leave these out of its chain, as RFC 9420 §5.3 allows, and the agent fills the gap from here. Refused without `anchors`. |

With anchors the agent:

- lists `x509` in every leaf it builds, so the daemon must be started with the table before it publishes KeyPackages that should carry it;
- refuses to invite a user whose `x509` KeyPackage does not validate now, or whose certificate does not name that user;
- reports a member of one of its rooms whose certificate does not validate, because it has expired since it was seen or because it never led to these anchors, as a notice in that room. The member stays in the room (decisions mimid-1wgh.189 and mimid-1wgh.190). The check runs when the agent joins a room, after every change to the room, and at least hourly while the agent runs, so an expiry in a quiet room is noticed too. The agent logs `x509_certificate_unverified`, rate limited like the other events above.

A certificate names its user in the one URI subjectAltName that is a MIMI user URI (`mimi://<domain>/u/<id>`). Other URI subjectAltNames, such as a client URI `mimi://<domain>/d/...` beside the user's (draft-mahy-mimi-identity-05 §6.1), are allowed and ignored; a certificate with no user URI, or two different ones, names no user (decision mimid-1wgh.187). Certificates are signed with RSA (at least 2048 bits) or ECDSA P-256 or P-384, and the member's own key is Ed25519. Revocation is not checked: a stolen device's certificate is good until it expires (decision mimid-1wgh.188). Use `did_webvh` where revocation matters.

The files are read at start; the agent logs `agent_x509_anchors` with how many it read. A file that cannot be read or holds no certificate stops the start.

## Example

```toml
server_url = "https://mimi.a.example"
user_uri = "mimi://a.example/u/alice"
token_file = "/home/alice/.config/mimid-agent/server-token"
state_dir = "/home/alice/.local/state/mimid-agent"
listen = "127.0.0.1:8484"

[irc]
listen = "127.0.0.1:6667"
```

For the two loopback providers in [operating.md](operating.md#example-two-federated-providers-on-loopback), an agent for alice on `a.example` sets `server_url = "http://127.0.0.1:18401"`.

## How clients connect

- **JMAP Chat**: the Session is at `http://127.0.0.1:<port>/.well-known/jmap`, with `Authorization: Bearer <credential>` or `Authorization: Basic <base64(username:credential)>`, where the credential is the agent token or an app password. With Basic and an app password, the username must be empty or the password's user name (`alice` for `alice.kqzv-trwm-hpaf-dnye`); any other username is refused as a wrong password. Only the agent token ignores the username, since it names no user. That is what a "username and password" client (Pidgin-shaped, purple-mimi) needs: give the user's name and the full app password. A `401` offers `Basic` back only to a request that used it, so a browser that sent a bearer token is not given its own login box. The request's `Host` must be `127.0.0.1:<port>`, `[::1]:<port>` or `localhost:<port>`; any other gets `421`. This blocks DNS rebinding.
- **JMAP Chat over TLS**, with `[jmap] listen_tls`: the Session is at `https://<name>:<port>/.well-known/jmap`, where `<name>` is a `[tls] names` entry. The Host check takes those names and the listener's own address at that port, and the loopback names too; anything else is `421`. Failed credentials are slowed per source address exactly as IRC's are (see `[irc]` below).
- **JMAP Chat identity and trust**: the Session advertises `urn:ietf:params:jmap:chat:trust`, whose account capability carries `ownIdentity`. A client sees a ChatContact's `comparisonCode`, `comparisonCodeCovers`, `trust`, `verified` and `devices`, and a Message's `senderDeviceId` and `senderTrust`, and each Reaction's `senderDeviceId` and `senderTrust` (the reacting device's own snapshot, decision mimid-islt), only in a request whose `using` names that capability; without it they are left out, and a `ChatContact/set` that names one is refused.
- **JMAP Chat abuse reports**: `Message/reportAbuse` (draft-atwood-jmap-chat-00, bound to MIMI by draft-atwood-jmap-chat-mimi-00 §Reporting Abuse) takes `messageIds` (received Messages of one Chat and one sender, at most 16), `reason` (`spam`, `abuse`, or `base:detail`), an optional `note` and an optional `reasonCode` (0 to 255). The hub receives one AbuseReport whose note is the `reason`, a line feed and the `note`. The answer's `status` is `accepted`, `refused:notAllowed`, `refused:unverifiedMessage` or `refused`, the last with `hubStatus`, the HTTP status of the hub's answer, when the server gave it. Before this version the method took `reasonCode` alone and answered `responseCode`.
- **IRC**: connect to the `[irc]` `listen` address, or with TLS to `listen_tls`, and send a credential with SASL or `PASS`. The same holds for a `mimid-irc` program's listeners (below).

## Rooms you are not in: the catalogue

MIMI has no way to search for rooms. The agent instead remembers every room you have met, in `mimid.sqlite`, as its room catalogue (docs/design/room-catalogue.md). A room is met when:

- a message you receive or send contains its room URI, `mimi://<domain>/r/<id>`, in its text or in a `text/uri-list` part (at most 4 rooms per message; no other link form is recognised);
- you decline an invite to it, or accepting one fails because the invite cannot be joined from;
- you are in it and it is discoverable;
- you look it up or join it by its URI.

Each meeting is kept with when it happened and who showed you the room. Nothing is ever edited: the catalogue holds at most 1024 rooms and 16 meetings per room (the first always kept), and past that the oldest are dropped, never a room you are in. **A message being deleted does not remove what it told the catalogue.** When a message is retracted, expires or is burned after reading, the catalogue still says that this room was linked, by whom and when, though never the message's text. Only `forget-room` (below) removes it. Each device keeps its own catalogue from what it received; they are not synchronised.

**Nothing is fetched by itself.** Receiving a link, listing the catalogue, and IRC's `LIST` (even `LIST #one-channel`) send nothing anywhere: they show only what is stored. The agent asks about a room only when you name that one room in `lookup` or `join`.

**What a look-up reveals.** A look-up asks the room's hub for the room's GroupInfo, through your own provider, under your own user URI; there is no anonymous look-up. Your provider and the room's hub both learn that you asked about that room, and when, whether or not the room lets you in. The room's members are not told by the protocol, but whoever runs the hub is often the room's owner, or the provider of whoever showed you the link, and can tell them that you looked: it is the tracking-pixel problem. Your provider cannot read the answer, which is encrypted to the agent. What comes back is the room's name, subject, description, number of users and devices, and whether it is discoverable and open, as of that moment; the agent keeps the counts, not the member list. Before the first look-up the agent says so: *"a look-up asks the room's hub about the room: your provider and the hub learn that you asked, and whoever runs the hub can tell the room's owner, or whoever showed you the room, that you looked"*. On IRC this comes once per connection; in the JMAP system Chat once per system Chat each time the agent starts; through `mimid-irc` before every look-up.

**What a join reveals.** Joining adds you to the room's participant list: its members see you arrive, its hub records it, and your provider adds the room to your account. A join is not confirmed first; the answer says what it revealed.

**A room that said no.** A room whose look-up was refused, or whose last details say it is not open, is not asked again unless you add `again`. A look-up of a room URI the catalogue does not hold keeps nothing unless the room answers with its details, so a mistyped URI leaves no trace. A join always asks the hub, whatever the catalogue says.

**Commands**, the same in IRC's `*mimid` and the JMAP system Chat:

| Command | Does |
|---|---|
| `catalogue [<text>]` | Lists every room in the catalogue, newest first and numbered: how and when it was last met, and what its details say (`no details`, `closed when looked up on <date>`, or its name, users, discoverable or private, open or invite only). `<text>` keeps only rooms whose URI, name, subject or description contains it. Sends nothing. |
| `lookup <room> [again]` | Looks one room up, as above. |
| `join <room>` | Joins one room from outside, at once, or brings this device back into a room you were kicked from. The join first asks the hub for the room as a look-up does, so it reveals the same, and then more (above). A room whose policy does not let outsiders in is refused before you are added. |
| `forget-room <room>` | Deletes the room and everything kept about it from the catalogue. It comes back if it is shown to you again. Forgetting a room you are in does not leave it. |
| `create <name> [discoverable] [open] [public]` | Hosts a new room that may be found (`discoverable`), joined by anyone with its URI (`open`), or both (`public`). |
| `access <room> [discoverable or private] [open or invite] [public]` | With no flag, shows a room's access and who last changed it; with flags, changes it in one Commit. Only for a room you are in. |

A `<room>` is a room URI or the number the last `catalogue` printed. On IRC it may also be a `#channel`, and `create` takes `#name`; in the system Chat it may be the id of the room's Chat, and `create`'s name is every word before the flags, as typed. Numbers are kept per IRC connection, and per system Chat until the agent stops; `mimid-irc` refuses them, so give the channel or URI there.

**Discoverable and open** are two separate flags of the room's policy (room-policy-04): a discoverable room says it may be found, and an open room lets anyone who is not a participant add themselves as a member. A room made with IRC's plain `JOIN #name`, or by a JMAP client, is neither. Changing `discoverable` needs the role capability `canChangeRoomMembershipStyle` and changing open join `canChangeRoleDefinitions`; in rooms mimid made, both belong to the admin role, which the creator has. A room whose roles do not say which role an open joiner gets cannot be made open. Closing a room does not remove the people who joined while it was open.

**On IRC:**

- `LIST` shows your channels, then up to 200 catalogue rooms you are not in, newest first. Each catalogue room holds a channel name of its own, and its topic starts `[not joined; <how> <date>]`, where `<how>` is `link from <nick>`, `invite from <nick> declined`, `invite lapsed`, `was in it` or `asked about`, with `; private` added when its details say it is not discoverable. Then its subject or description, `(closed as of <date>)` for a room that refused a look-up, or `(no details; /msg *mimid lookup <channel>)`. The user count is 0 when unknown.
- `JOIN` of a catalogue room's channel joins the room at once; the channel follows when the room arrives. A refusal by the hub or by the room's policy is 473, any other failure 403. `JOIN` of a name no room holds still hosts a new room.
- `MODE #channel` answers with `+s` for a room that is not discoverable and `+i` for one that is not open (`CHANMODES=b,,,inst`). `MODE #channel -s` makes it discoverable and `-i` open, `+s` and `+i` the reverse; one MODE line is one Commit. A role without the capability gets 482. Every member's IRC clients see the MODE line, from whoever made the change.
- `/msg *mimid rooms` ends with the number of catalogue rooms you are not in, if there are any.

**On JMAP**, the system Chat's commands are the only way: there is no JMAP Chat property for discoverable or open yet (it waits for a jmap-chat draft to name one, bead mimid-1wgh.302), so a change made on IRC or in the system Chat does not show on the Chat object. Use `access <room>` to see it.

Not supported: join codes, and rooms whose GroupInfo is too large for the hub to send in one answer, which can be neither looked up nor joined.

## IRC out of the agent's process: `mimid-irc`

`mimid-irc` is the IRC front end as a program of its own. It serves IRC exactly as `[irc]` does, every line the same, but it reaches the agent over the front-end socket instead of running inside it. The agent's in-process `[irc]` stays the default; run `mimid-irc` when you want IRC restarted, upgraded or supervised apart from the agent, or a second IRC server with names of its own.

```sh
mimid-irc <mimid-irc.toml>
```

The agent needs `[frontend] enabled = true`, and must be running when `mimid-irc` starts. After that the agent may stop and start again: IRC clients stay connected, are told `mimid: the agent is not running ...` and then `mimid: the agent is back`, read what the server last had, and have every write refused, not queued, in between. `mimid-irc` connects again after 1 second, doubling the wait to 30.

Its configuration file is its own, TOML, with unknown keys refused:

```toml
state_dir = "/home/alice/.local/state/mimid-irc"
allow_world_access_to_state = false
socket = "/home/alice/.local/state/mimid-agent/frontend.sock"
credential_file = "/home/alice/.local/state/mimid-agent/agent-token"
instance = "mimid-irc"

[irc]
listen = "127.0.0.1:6667"
listen_tls = "192.168.1.2:6697"
server_name = "mimid.invalid"
webpush = true

[tls]
cert = "/etc/ssl/chat/fullchain.pem"
key = "/etc/ssl/chat/key.pem"
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `state_dir` | path | required | Its own state directory, made 0700. It holds `lock` and `irc.sqlite`, which are held to the agent's rule (see [Files](#files)): a directory or file that others can reach (0o007) is refused, with the path, its mode and the fix, `chmod o-rwx <path>`; one only its group can reach (0o070) opens with a warning, `irc_state_group_access` (`agent_state_group_access` for `lock`), naming the path, its mode and `chmod g-rwx <path>`. |
| `allow_world_access_to_state` | boolean | `false` | Start with a state directory or `irc.sqlite` (or `lock`) that every user of the machine can reach, with a warning, `irc_state_world_access` (`agent_state_world_access` for `lock`). Without it such a one is refused. `irc.sqlite` holds the Web Push subscriptions, whose endpoints are capabilities, and their VAPID signing key, unencrypted. |
| `socket` | path | required | The agent's front-end socket, `<agent state_dir>/frontend.sock` or the agent's `[frontend] path`. `mimid-irc` speaks the Unix socket only; the TCP, TLS and WebSocket transports are for other front ends (and `mimid-frontend-client`). |
| `credential_file` | path | required | A file holding the credential `mimid-irc` presents to the agent: the agent token (the agent's own `agent-token` file, as above) or an app password. It is read at any mode; one its group or others can access is read with a warning, `irc_credential_group_access` or `irc_credential_world_access`. It is read once, at start: after a token rotation or a revoked password, start `mimid-irc` again. |
| `instance` | string, 1 to 64 octets | `"mimid-irc"` | The name `mimid-irc` gives the agent. The agent lets one connection of each instance in; a second `mimid-irc` with the same instance is refused (`busy`) after trying again for 7 seconds, which also covers a restart that reaches the agent before it has seen the old connection go. |
| `[irc]` | table | the defaults | The keys and defaults of the agent's own [`[irc]`](#irc), so the table can be moved from one file to the other as it is. With `webpush`, the subscriptions and the VAPID key are kept in `irc.sqlite`, not in the agent's database: a phone registered with one IRC server is pushed by that one. |
| `[tls]` | table | none | `cert` and `key`, PEM files: the certificate of `listen_tls`, needed by it. The agent's own `[tls]` (ACME or local CA) is not shared. |
Clients log in with the agent token or an app password, exactly as with `[irc]`: `mimid-irc` holds no credential table and asks the agent to check each one, so failed logins are slowed per source by the agent.

`REHASH` (and SIGHUP) reads `mimid-irc`'s own file, never the agent's. Every setting in it was taken at start, so a change to any is named as needing a restart; what is put in use is the TLS certificate, read again from the `[tls]` files. A certificate and key that are not a pair (a wrong path, or a renewal that has replaced one file and not yet the other) are refused: at start the program stops with an error naming the key file, and at `REHASH` the certificate in use stays and `irc_certificate_reload_refused` (WARN) is logged. A file that does not parse is `irc_config_reload_refused` (WARN), rate limited like the agent's own; one that is read and changed something is `irc_config_reloaded` (INFO). Both carry `asked_by`, and a reload that found the file unchanged writes nothing. SIGINT and SIGTERM stop it. The log is as the agent's (`RUST_LOG`, `MIMID_LOG_FORMAT`); there is no `[telemetry]`.

`irc.sqlite` holds the nicks and their history, the channel names, closed queries, which system notices each login was shown, and the Web Push subscriptions with their VAPID key. Back it up with `mimid-irc` stopped. A second `mimid-irc` on the same `state_dir` refuses to start ("the state directory is in use by another mimid-irc"), as a second agent does on the agent's.

**Running several.** The agent's in-process `[irc]` and up to 8 `mimid-irc` programs may run against one agent at once, each with its own `state_dir` and `instance`, since the Unix socket has 8 connection places. They name people and rooms independently, each in its own name store: the same room can be `#lobby` on one and `#lobby-x7q2` on another if their names were given in a different order, a query closed on one stays open on the other, and each shows the system notices its own logins have not seen. Give each its own `listen` port.

What `mimid-irc` cannot do that `[irc]` can: show the user's own DID in `WHOIS` (`/msg *mimid identity <your nick>` asks the agent). The room catalogue's commands work there, but a number from `catalogue` is refused (give the channel or the room URI), and a change of `MODE ±s±i` or a catalogue `JOIN` that the room's policy refuses is answered with a NOTICE or 403 instead of 482 or 473 (bead mimid-ltf0).

## Goguma

Goguma (Android and iOS) is the phone client the IRC front end is built for. Run `setup goguma <device>` (above) and add the server in Goguma from the QR code, with the app password it printed. It needs the TLS listener: Goguma offers no password field without TLS and SASL PLAIN. A self-signed or private-CA certificate is fine; Goguma asks once and pins it.

What works:

- **Channels and private queries.** Each room is a channel. A one-to-one room is a private query with the other user's nick; to write to someone you have never seen, start the query with `bob@b.example` as the nick. Closing a query in Goguma only archives it on the phone; `/part` in a query hides it from the agent's list of conversations until the next message. Neither leaves the room.
- **History.** Goguma fetches what came while it was away (`draft/chathistory`), from the agent's store: channels and queries, 1000 messages a request. Messages deleted or expired here are not served.
- **Read markers.** What you read on the phone is read in every other client of this agent, JMAP Chat clients included, and the other way round (`draft/read-marker`).
- **Push.** On by default; see below.
- **Replies and reactions** show and can be sent. Edits show as a new line starting `(edited)`. Deleting your own message in Goguma retracts it for everyone (`REDACT`); a message someone retracted disappears in Goguma, and shows as a notice in clients without that feature.

Not there: attachments, sending edits, user presence (no `MONITOR` or away status: MIMI carries no presence), file upload (`soju.im/FILEHOST`), avatars and pinned or muted state on the server (`draft/metadata-2`; Goguma keeps them on the phone).

## Push: what the push service sees

With `[irc] webpush = true` (the default) an IRC client can register a Web Push subscription (`WEBPUSH REGISTER`). Goguma does this at every connection. The agent then pushes the client one IRC line for each private message from someone else, each channel message from someone else that names your nick or replies to you, each pending invite, and each read marker moved on another device (so the phone clears notifications you have read elsewhere). Goguma shows no notification of its own while it has a push subscription, so the agent pushes whether or not the phone is connected.

The push goes to the endpoint the client registered: for Goguma, its own relay (`pushgarden.emersion.fr`, which passes it to Google's or Apple's push service) or a UnifiedPush distributor you chose. Each push is encrypted to keys the phone made (RFC 8291) and signed with the agent's VAPID key (RFC 8292). What the relay and the push service see:

- that this agent sent a push to this endpoint, and when;
- a body of the same size every time (1024 bytes of padded plaintext): no text, sender, room or length;
- the `Urgency` (`high` for a message or invite, `normal` for a read marker), a `TTL` of 7 days, and the agent's VAPID public key, the same for every push of this agent;
- the agent's address, as any HTTP client shows it.

With `[jmap] webpush = true` (the default) the Session names `urn:ietf:params:jmap:chat:push`, and a JMAP client that names it in `using` can give a `PushSubscription` a `chatPush` (draft-atwood-jmap-chat-push-00). Each new message from someone else that its `chatPush` covers is then pushed as a `ChatMessagePush`, whose encrypted body carries the sender, the Chat and a snippet of the text; a message it leaves out (by `chatPush`, a mute, a block, or because it is your own), and one whose entry does not fit 4096 bytes, is pushed as a `StateChange` naming only the account's Message state. A message whose sender has no ChatContact to build an entry from is a `StateChange` the same way: your own from another of your devices, whose sender is the accountId, and one whose sender's contact was forgotten after it arrived. The relay and the push service see the same things as for IRC.

They can count your messages and see when they come. Set `webpush = false` to send nothing; the phone then only learns of messages when Goguma connects. An endpoint must be `https`, or `http` on loopback. A subscription belongs to the credential (app password or agent token) the client logged in with when it registered, and a JMAP client lists and changes only its own credential's. It is dropped when the client unregisters it, the push service answers 404 or 410, or that credential is revoked or replaced; nothing is pushed to it after that. With `mimid-irc`, which keeps its subscriptions in `irc.sqlite`, the agent is asked about each subscription's credential every time `mimid-irc` connects to it, so a credential revoked while `mimid-irc` was stopped or the agent was down has its subscriptions dropped before anything more is pushed. An agent older than `mimid-irc` (one that speaks only version 1 of the front-end protocol) cannot be asked: `mimid-irc` says so once in its log (`frontend_client_old_agent`), and such a revocation is then not noticed: its subscriptions go on being pushed to, as before. On upgrading to this version every subscription is dropped once, because the ones stored before name no credential; clients register again when they next connect (Goguma does at every connection). To see your subscriptions, `/msg *mimid push` (or `push` in the JMAP system Chat) lists them, oldest first, each with a short stable id, the front end that took it, the app password (or token) that registered it, when, and the push service's host; never the rest of the endpoint, which is what lets anyone push to the device. The id is eight or more hexadecimal digits, derived from the subscription's stored id (its endpoint, which its row is keyed by) and lengthened only when another subscription listed with it shares its beginning, so it stays the same when a client registers again or the list changes order. `push drop <id>` stops pushing to the subscription that id names and names the one it dropped, without revoking the password; an id that matches no subscription, or more than one, is refused rather than guessed, so a registration between the two commands cannot make it drop the wrong device. A client that registers again (Goguma does at every connection) comes back. With `mimid-irc` these list and drop the subscriptions it keeps, naming each password by number. Design: docs/design/agent-frontends.md §7.35.

## Attachment links

With `listen` set, the agent can hand a front end's client a link to one attachment: `http://<listen>/attachment/<blobId>/<expires>/<mac>/<name>`. With `[jmap] listen_tls` the links are its `https://<name>:<port>/attachment/...` instead, since a client on another device can reach only that listener. The link needs no credential: whoever holds it can fetch that file until it expires, and while a message the agent keeps names the file. Treat a link like the file itself.

The `link` service command makes one valid for 15 minutes (`LINK_LIFETIME` in `mimid-agent-store`). A front end on the [front-end protocol](#frontend) names its own lifetime in its `AttachmentLink` request, capped at one day (`MAX_LINK_LIFETIME`). The store's `DEFAULT_LINK_LIFETIME` is one hour for a library caller that chooses it; no agent command uses it today. A new `agent-token` file (delete it and restart) revokes every link. Design: docs/design/agent-frontends.md §7.30.

## Files

Everything is under `state_dir`:

- The directory is created with mode 0700 and its files with mode 0600. An existing directory, database, `lock` or `blobs/` that others can reach (any of the mode bits 0o007) is refused, with the path, its mode and the command that fixes it, `chmod o-rwx <path>`; set `allow_world_access_to_state = true` to start anyway. One that only its group can reach (0o070), as a umask of 022 or 002 or a restored backup leaves it, is opened with a warning, `agent_state_group_access`, naming the path and its mode. The mode keeps out other users of the machine and nothing else: the keys in the database are not encrypted, so malware running as you, a sync or backup client, or a stolen disk reads them whatever the mode. Encrypt the disk.
- `mimid.sqlite` (mode 0600): the user's MLS private keys, KeyPackage private keys and groups, the delivery journal, the outbox of messages being sent, the plaintext message, room and contact records, the credentials, and the Web Push subscriptions with the agent's VAPID key.
- `mimid.sqlite-wal` and `mimid.sqlite-shm` (mode 0600, SQLite's own): the database runs in a write-ahead log, so these sit beside it. A commit is written to the log first and copied into the database at a checkpoint SQLite schedules, which is also why a deleted message's text can stay on disk for a while after it is gone from the chat: it leaves the files at that checkpoint, and at the latest when the agent stops cleanly. Copy or back up the three together, with the agent stopped. A log left behind by a killed agent is recovered at the next start.
- `agent-token` (mode 0600): the token for local clients. An existing one its group or others can reach is read with a warning, `agent_token_group_access` or `agent_token_world_access`.
- `blobs/`: attachments, in plaintext.
- `frontend.sock` (mode 0600), with `[frontend] enabled` and no `path`: the front-end socket, removed when the agent stops.
- `lock` (mode 0600, never deleted): while the agent runs it holds an exclusive lock on this file, so a second agent on the same directory (another `mimid-agent`, or purple-mimi pointed at it) refuses to start with "the state directory is in use by another agent" instead of corrupting the MLS state. Do not delete it while the agent runs.
- `lock.remove` (mode 0600, never deleted): held the same way while `users remove` or `users enable` is under way, so that only one of them has a user's MLS state.

The agent also refuses to start when `token_file` holds another user's token: the live stream's `ProviderHello` names the token's user in `userUri`, and it must be `user_uri` (decision mimid-1wgh.177). There is no server Session any more.

A directory that holds files of an older layout (`state.json`, `mls.sqlite`, `chat.sqlite` or `agent.sqlite`) is refused; nothing is converted. A database of another schema version is refused too: one of the single-user layout (before the `users` table) is refused with an error naming the version it holds and the one the agent reads, and is left as it was; the agent needs a fresh state directory (docs/design/multi-user-agent.md §2.2).

With `user_uri` set, `mimid.sqlite` has one user, made from `user_uri` and `token_file` at the first start (or by the first `app-password` command). A database made for another `user_uri`, or holding more than one user, is refused; leave `user_uri` and `token_file` out to run them all (see [Several users](#several-users)).

Keep `token_file`, `admin_token_file` and `agent-token` readable only by the user. Both group and world access are warned about rather than refused, because a configured token may have been placed by a secret manager. The warning names the file and its mode, never the token.
