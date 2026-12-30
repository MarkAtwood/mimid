# IRC client packs

This directory holds the generated MIMI command layer for stock IRC
clients. It does not configure a connection: `mimid-agent <config> setup
<client> <device>` prints the TLS, SASL and server settings (and Goguma's
setup URL and QR code). A pack adds only the commands IRC has no verb for.

## Layout

```
clients/irc/
  verbs.json                 the common catalogue, for tooling
  weechat/mimi.py            WeeChat's /mimi loader
  weechat/mimi_commands.py   Python data it loads
  weechat/README.md          WeeChat installation and tests
  irssi/mimi.pl              irssi's /mimi loader
  irssi/mimi_commands.pl     Perl data it loads
  irssi/README.md            irssi installation and tests
  goguma/README.md           the config-only pack
  goguma/COMMANDS.md         its generated command card
  hexchat/mimi.py            HexChat's /mimi addon
  hexchat/README.md          HexChat installation and tests
  halloy/aliases.toml        Halloy's generated aliases, to merge
  halloy/COMMANDS.md         its generated command card
  halloy/reroute.toml        its notice rerouting, to merge
  halloy/README.md           Halloy installation and tests
  thelounge/index.js         The Lounge's /mimi plugin
  thelounge/package.json     its installable package
  thelounge/verbs.json       the catalogue again, for the packaged plugin
  thelounge/README.md        The Lounge installation and tests
  harness/sent_lines.py      exact sent-line assertions for Python tests
  harness/MIMI/Test/SentLines.pm
                             the same helper for Perl tests
  harness/sent_lines.js      the same helper for Node tests
```

`hexchat/`, `halloy/` and `thelounge/` belong to the second wave of
packs (epic mimid-b26j). HexChat's is a Python addon, like WeeChat's,
and needs no table of its own: it installs `verbs.json` as
`addons/mimi_verbs.json`, because HexChat autoloads every `.py` in that
directory and a Python table would be run as a second addon. Halloy's
is complete and config-only, like Goguma's. The Lounge's is a
server-side plugin the instance operator installs, so it is the one
pack a user cannot add for themselves, and the one whose commands
everyone on the instance gets.

No second-wave pack has been run against its real client yet. Each
README's "what still needs a real client run" list says what is
outstanding, and decision mimid-1wgh.403 keeps that run a delivery
step rather than something the offline tests may claim.

The client-specific loaders and their README files are the WeeChat, irssi
and Goguma packs, HexChat's addon, The Lounge's plugin and Halloy's
merged configuration. They install alongside the generated table they
read;
there is no build step for a user. WeeChat and irssi provide
`/mimi <verb>`; Goguma has no extension API and uses its command card
with `/quote MIMID` or `/quote PRIVMSG *mimid :<command>`.

## Real-client verification

All three packs were exercised with real client programs on 2026-12-19
against a loopback scripted IRC endpoint, alongside the offline suites:

| Pack | Real client | Result |
|---|---|---|
| WeeChat | 4.1.1 (Ubuntu 4.1.1-1build7) | Autoload, completion, exact MIMID lines, service NOTICE routing/suppression and ordinary IRC behavior verified. |
| irssi | 1.4.5 (Ubuntu 1.4.5-1ubuntu5) | Script load, all three exact service forms, local refusal, service NOTICE routing/suppression and ordinary NOTICE behavior verified. The run found and fixed the raw `event notice` target-prefix bug; the offline suite now models irssi's real signal arguments. |
| Goguma | 0.9.0 source build | `irc+insecure://` configuration, SASL PLAIN, command-card `/quote MIMID` and raw `/quote PRIVMSG` verified. The run found that Goguma 0.9.0 has no `/msg` command, so the card and README now use `/quote PRIVMSG *mimid :<usage>` instead. |

Environment and per-check results are in each pack's README. The
clients were scratch downloads/builds under `/data/tmp/opencode`; no
system packages were installed.

`verbs.json` is an object with a `verbs` array. Each entry has `name`,
`usage` and `summary`, sorted by name. The Python table is
`MIMI_COMMANDS`, a dict keyed by name; the Perl table is
`%MIMI::Commands::COMMANDS`. Both map a name to `usage` and `summary`.
Goguma's card is the same common set as a Markdown table.

The harness helpers build the three service forms (`mimid_line`,
`squery_line`, `privmsg_line`), compare the lines a client-API stub
captured exactly (`assert_sent_lines`), and extract the service's NOTICE
texts (`service_reply_texts`). Pack tests use them rather than re-parsing
IRC or accepting a line that is nearly right.

## Regeneration

The catalogue lives in `mimid-agent-irc/src/client_pack.rs`. From a
repository checkout, regenerate every artifact with:

```sh
cargo run -p mimid-agent-irc --example client_packs
```

Check that the committed files are current without writing anything:

```sh
cargo run -p mimid-agent-irc --example client_packs -- --check
```

The example finds this directory from `CARGO_MANIFEST_DIR`, never from
the caller's working directory, and Cargo does not run it during a build.
`mimid-agent-irc`'s `client_packs` conformance test reads the committed
files and fails if they differ from the generator.

## Installation model

Connection setup stays with `mimid-agent setup`. The pack is then loaded
into the client: WeeChat loads its Python script, irssi loads its Perl
script, and Goguma has no extension API, so its pack is configuration and
a command card. `/mimi <verb>` is the client-side alias where a script
exists. The underlying forms are:

- `MIMID <command>` for a script or `/quote`;
- `SQUERY *mimid :<command>` where the client permits the service target;
- `PRIVMSG *mimid :<command>` (normally `/msg *mimid <command>` on a
  client that has `/msg`; Goguma 0.9.0 does not, and uses
  `/quote PRIVMSG *mimid :<command>`), whose answers arrive in the
  service query window.

Packs do not remap ordinary IRC commands that already mean something
else. Secret, media, operator and transport-specific commands stay out of
the common tables.

## Excluded commands

The generated common tables deliberately contain none of these:

- **Secret:** `password`, `passwords` and `media-secret`. Their answers
  include app passwords, the agent token, or input keying material.
  Client command history and logs may retain both a command and its
  answer, so no common pack gives them an alias or completion. Never send
  one to a room; use the `*mimid` service query when it must be run, and
  treat the client log as sensitive afterwards.
- **Media:** `call`, `start-call`, `call-signal` and `rekey`. They drive a
  real-time media stack and call-room URIs that a generic IRC pack does
  not provide. `media-secret` is also secret, so it is in the list above.
- **Operator:** `users` and its subcommands manage the agent's users and
  require the operator flag; they are not ordinary chat commands.
- **Transport-only:** `dcc` and `xdcc` act on this IRC connection's file
  transfers, not on a MIMI room operation.

The full classification, including these entries, is in
`mimid-agent-irc/src/client_pack.rs`; a conformance test holds it to
`mimid_agent_store::service::VERBS` and the service help.
