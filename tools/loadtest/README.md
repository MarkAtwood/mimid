# mimid-loadtest

A repeatable, fully offline load test for one multi-user `mimid-agent`
and its hub (bead `mimid-q13m`). It runs the real `mimid_agent::Daemon`
with every enabled user of its `users` table and the real
`mimid-server` stack in this process, exactly as
`crates/mimid-agent/tests/common/mod.rs` wires the hub. Every listener
is loopback; nothing leaves the machine. It is **not a CI test**: it is
slow, it is meant to be run by hand on a known machine, and its numbers
are only meaningful with the parameters and machine recorded beside
them.

## Build and run

The tool is a workspace of its own with a committed `Cargo.lock`, like
the interop tools. The `openmls` patch and the path dependencies point
at this checkout.

```sh
export CARGO_TARGET_DIR=/home/mark/Cache/mimid-target-loadtest
export RUSTC_WRAPPER=sccache          # optional but expected here
cargo build --release --locked --manifest-path tools/loadtest/Cargo.toml
./tools/loadtest/run.sh one-room --users 10 --group-size 10 \
  --messages 100 --rate 20 --senders 4
```

`run.sh` builds with `--release --locked` and runs the binary. Any
`CARGO_TARGET_DIR` works. The tool writes its JSON result to stdout and
to `--out FILE` when given. State goes under `--work-dir` (default: a
fresh 0700 directory in the temporary directory) and is removed unless
`--keep` is given. `--label` is copied into the JSON.

`LOADTEST_DEBUG=1` prints the setup stages and the observer waits; it
is for debugging the tool, not for measured runs.

## Scenarios

All rates are aggregate (messages per second over all rooms), and all
message bodies are unique. `--senders` is per room; senders rotate, so
the same user is not always the one writing. `--messages` is the
measured send phase. `--backlog` is the number of messages the load
generator leaves for the N-user daemon while it is stopped.

| Scenario | What it does | Main parameters |
|---|---|---|
| `one-room` | N local users, G of them in one room; the others stay idle in the same daemon and database | `--users N --group-size G --messages M --rate R --senders S` |
| `mixed-rooms` | M rooms of `room-size` members; membership overlaps when `M * room-size > N`; M sends per round-robin over the rooms | `--users N --rooms M --room-size G --messages M --rate R --senders S` |
| `commit-storm` | one room; `commits` self-updates from `storm-users` members concurrently in rounds, then that many leaves and re-joins | `--users N --group-size G --commits C --storm-users S` |
| `cold-start` | the N-user daemon is stopped; a separate one-user load-generator agent sends `--backlog` messages into the room they share; the N-user daemon starts and every user catches up | `--users N --backlog B` |
| `catch-up` | only user 0 shares a second room with the load generator, so only user 0 has a backlog; after restart the other users send in the shared room while user 0 catches up | `--users N --backlog B --messages M --rate R` |

A useful smoke test:

```sh
./tools/loadtest/run.sh one-room --users 3 --group-size 3 --messages 10 --rate 10
./tools/loadtest/run.sh mixed-rooms --users 6 --rooms 2 --room-size 3 \
  --messages 12 --rate 15
./tools/loadtest/run.sh commit-storm --users 5 --group-size 5 --commits 4 \
  --storm-users 3
./tools/loadtest/run.sh cold-start --users 3 --backlog 20
./tools/loadtest/run.sh catch-up --users 3 --backlog 30 --messages 10 --rate 10
```

## What is measured

- **Send-to-visible latency.** One `Instant` is taken immediately before
  `Store::send`, and one when each recipient's store publishes the
  message on its change feed. The result is over every delivered
  recipient copy, plus the median and worst per-recipient p50/p99.
  Senders are not counted as recipients of their own copy.
- **SQLite writer.** `write_gate::busy_waits()` deltas (SQLite's busy
  handler should never be reached by the daemon's own writers), the
  gate's commit count, and the `gate-metrics` counters:
  time waiting for a turn, and time holding an outermost turn. The
  latter is the file's writer occupancy (the transaction plus the work
  under the same turn), not a SQLite trace.
- **Bytes and state size.** The agent database's file plus WAL before
  and after, `/proc/self/io` `write_bytes`, and OpenMLS's group-scoped
  blobs (`LENGTH` of `group_data`, epoch key pairs, own leaf nodes,
  proposals and VC tables) per `(owner, group)`. `owner` is the user id
  as eight big-endian octets; the group id is shown as the first eight
  octets of its SHA-256 so the JSON stays readable.
- **CPU and memory.** `/proc/self/stat` user+system ticks over the
  phase, `/proc/self/status` RSS at the end and the process-lifetime
  high-water mark. The hub and the daemon share the process, so these
  include both.
- **Cold start.** Time from before `Daemon::start` until the last
  user's store has the last backlog message, per user and overall.
- **Agent operation latencies.** `mimid.agent.mls.*` and
  `mimid.agent.round_trip.*` from their one-minute sliding window.
  Their counts and percentiles include setup work, so they are
  context for the gate's exact per-phase numbers, not phase deltas.

## How the waits work

No scenario sleeps while waiting for a result. Observers wait on the
store's change feed (`Store::subscribe`), the send phase on a `watch`
that the sender closes, setup on the same feed, and the observers' start
line on a `Barrier`. The only clock is the send pacer
(`tokio::time::interval`), which schedules the requested rate; it does
not stand in for "the message has arrived". A 30-minute `STUCK` watchdog
wraps the whole scenario so a lost message fails instead of hanging
forever, and `LOADTEST_DEBUG=1` shows which wait is outstanding.

## Limitations

- One process on one machine, loopback, no TLS, no front-end transport.
  Latency ends when the recipient's store publishes the message, not
  when an IRC/JMAP client renders it. The hub uses its production
  `synchronous = FULL`; the agent uses its production settings.
- The hub listener is `mimid_server::net::serve`, as it is in
  production, so its accepted sockets have `TCP_NODELAY`. Runs recorded
  before bead mimid-5yke used a bare `axum::serve` listener without it:
  the write-gate counters are unaffected, but every latency/timing field
  could include the Nagle/delayed-ACK mode (about 40 ms on Linux,
  scheduling-dependent) and is not directly comparable with a new run.
- `/proc/self/io` write bytes and CPU include the hub; peak RSS
  includes setup. Database file+WAL deltas can move bytes between the
  two files at a checkpoint and include free pages.
- `mimid.agent.*` percentiles are one-minute-window values at the end
  of a phase, not exact phase deltas.
- OpenMLS bytes are blob lengths, not SQLite pages. The per-group
  summary includes every user's self room as well as the rooms the
  scenario made; a shared room's group id repeats once per local
  member, a self room's is unique.
- The Commit storm reports failures (for example `WrongEpoch` when
  concurrent updates are built at one epoch). A failure is an outcome
  of the storm, not a successful Commit.
- Cold-start `Daemon::start` time includes opening every user's agent.
  A backlog delivered during `Daemon::start` is counted by the
  observers' initial scan; the time is still the restart-to-visible
  time for the last message.
- The catch-up scenario gives only the target a backlog (the other
  local users are not in that room), then sends from every other user
  in the shared room. It is not a one-user-at-a-time disable/enable of
  a running daemon; a restart is what creates the backlog.
- `--shards N` is a prototype for bead mimid-vc8m.16, not a daemon
  feature. It starts N ordinary multi-user daemons, each over a
  disjoint subset of the users in its own state directory, and merges
  their stores. The per-shard agent/store writes, WALs and write gates
  are therefore the ones a sharded daemon would use. It also
  duplicates the shared auth/global tables and gives each shard its
  own blob directory, so it does not exercise cross-shard logins,
  shared credentials, shared blob references, migration, or the
  single-daemon roster. Read it as an upper-bound write-scaling
  measurement, not as the design being complete.

## Recorded runs

The numbers from the runs made for this bead are in
`docs/design/multi-user-agent.md` §5 ("Measured"), with the exact
parameters and the machine. They are not CI results and are not a
promise about another machine.