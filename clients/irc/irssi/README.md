# irssi MIMI verb pack

This pack adds the MIMI service verbs that IRC has no command for to
irssi. It is a thin command layer only: the connection, TLS and SASL
setup come from

```sh
mimid-agent <config> setup irssi <device>
```

which prints the `/network add`, `/server add` and `/connect` commands.
Run those first, then install the two files:

```sh
mkdir -p ~/.irssi/scripts
cp -f clients/irc/irssi/mimi.pl clients/irc/irssi/mimi_commands.pl \
  ~/.irssi/scripts/
```

Start irssi and run `/script load mimi.pl` (or `/script load mimi`).
`mimi_commands.pl` is the generated common-verb table and must sit beside
`mimi.pl`; the script loads it from its own directory. Do not edit it.
Regenerate it in a repository checkout with
`cargo run -p mimid-agent-irc --example client_packs`.

## Commands

| Command | Bytes sent on the active server |
|---|---|
| `/mimi <verb> [args]` | `MIMID <verb> [args]` |
| `/mimi squery <verb> [args]` | `SQUERY *mimid :<verb> [args]` |
| `/mimi privmsg <verb> [args]` | `PRIVMSG *mimid :<verb> [args]` |
| `/mimi` | nothing; lists the common verbs locally |
| `/mimi help` | `MIMID help` (the service's own help) |
| `/mimi help <verb>` | nothing; shows that verb's usage and summary |

For example:

```
/mimi leave #room
/mimi unplug #room
/mimi verify alice code 123456
/mimi rooms
/mimi squery rooms
/mimi privmsg rooms
```

The `squery` form is the RFC service-query form and is equivalent to
`/quote SQUERY *mimid :rooms`; mimid accepts only the `*mimid` service.
The `privmsg` form is equivalent to `/msg *mimid rooms`. `MIMID` is
mimid's raw verb for scripts and `/quote MIMID ...`; it is not an IRC
standard command, so `/mimi` only works against mimid's IRC endpoint.
`/mimi` normalizes the verb to the lowercase name in the generated
table, sends it on the active server (the server of the window the
command was typed in, or the active server), and refuses a command
containing a newline.

Only common verbs are aliased. The script registers only the `/mimi`
command: it does not rebind or change `/leave`, `/part`, `/kick`, `/msg`,
`/quit`, `/join` or any other ordinary IRC command.

## Service replies

The mimid service answers from the `*mimid` nick (`*mimid!mimid@<server>`)
with NOTICEs. This pack handles that one source predictably:

* if a `*mimid` query window is open, the reply text is printed there;
* otherwise it is printed in the status window (window 1) as
  `*mimid: <text>`;
* the duplicate default rendering of those service NOTICEs is
  suppressed.

Every other NOTICE, from any other nick, is left to irssi's normal
handling and is not intercepted. `/mimi` does not create a query window;
use `/query *mimid` before running service commands if you want a
dedicated one. Replies to the `privmsg` form and to `/msg *mimid` are
the same NOTICEs and follow the same routing.

## Excluded and unknown verbs

`/mimi` looks the verb up in `%MIMI::Commands::COMMANDS`, which is
generated from the common class of `mimid-agent-irc`'s client-pack
catalogue. A verb that is not there is refused locally, with a message
in the status window, and **nothing is sent**. That includes:

* **Secret:** `password`, `passwords`, `media-secret`;
* **Media:** `call`, `start-call`, `call-signal`, `rekey`;
* **Operator:** `users`;
* **Transport-only:** `dcc`, `xdcc`;
* anything else the service does not list as a common verb.

There is no completion or alias for those names. Secret answers include
app passwords, the agent token or input keying material, and client
history and logs can retain both a command and its answer. Never send
one to a room. When one must be run, use the `*mimid` service query
(`/msg *mimid ...`), whose answers stay in the service window, and treat
the client log as sensitive afterwards. The media commands need a
real-time media stack this pack does not provide; operator commands
need the agent's operator flag.

## Raw fallback

`MIMID` is the raw fallback for anything the common table does not
alias. It is deliberately outside `/mimi`'s allowlist:

```
/quote MIMID <command>
```

`/mimi help` asks the service for its current help, as do
`/quote MIMID help`, `/mimi squery help` and `/mimi privmsg help`.
The raw form can also reach the excluded commands above, so it carries
the same warnings as the service query: never send a secret to a room,
and do not expect the pack to validate it.

## Tests

From a repository checkout, the offline test loads the real `mimi.pl`
with a stub `Irssi` package, checks that the generated table loads, the
exact `MIMID`/`SQUERY`/`PRIVMSG` bytes for representative verbs,
service-NOTICE extraction and routing, and that excluded verbs are not
sent:

```sh
perl clients/irc/irssi/t/mimi.t
cargo test -p mimid-agent-irc --test irssi_pack
```

The Perl test uses only core modules (`Test::More`, `FindBin`) and
`clients/irc/harness/MIMI/Test/SentLines.pm`; it needs no network and no
irssi installation. The Rust wrapper runs the same file with `perl`
(and fails clearly if Perl is absent).

## Real-client verification and limitations

The offline suite loads the real `mimi.pl` against the stub `Irssi`
package; it needs no irssi installation. On 2026-12-19 the pack was also
run under irssi 1.4.5 (Ubuntu 1.4.5-1ubuntu5, Perl 5.38.2) on x86-64
Pop!_OS 24.04. The `.deb` was extracted under `/data/tmp/opencode`; only
the scratch copy's compiled module path was redirected into that scratch
directory, so there were no system-wide changes. A loopback scripted IRC
endpoint logged the raw bytes and `tmux` drove the terminal UI.

The real run found one difference the stub had not modelled: irssi's
low-level `event notice` signal passes `"target :text"`, not just the
message text. The first version printed `alice :rooms: #one`. The script
now strips the target and optional trailing colon before routing, and
`t/mimi.t` uses the raw form the real client passes. The run then showed:

- `/script load mimi.pl` loaded the generated table beside the script.
  `/mimi help rooms` printed `rooms - List your rooms and their state.`;
  `/mimi password add laptop` printed the local refusal and sent nothing.
- The service forms produced exactly these wire lines, including CRLF:
  `MIMID rooms`, `MIMID leave #mimi`, `SQUERY *mimid :rooms` and
  `PRIVMSG *mimid :verify alice code 123456`.
- In the status window each `*mimid` NOTICE appeared once as
  `*mimid: rooms: #one` (and the matching answers for the other forms).
  With `/query *mimid` open, the answer appeared once in that query
  without a service prefix; the normal duplicate rendering was
  suppressed. An ordinary `bob` NOTICE stayed on irssi's normal
  `-bob(u@scripted)-` path, and a CTCP service reply was not printed as
  service text.

The offline suite now covers the raw-notice parsing as well as the
routing and suppression. It is still the deterministic check for future
changes; the irssi run is a dated environment check.

* This is an IRC-client-side alias for one service on one server. It
  does not implement MLS, MIMI, media, or any command itself.
* It does not provide command completion, a status bar, or a media
  stack, and it does not validate arguments before sending: the
  service's usage answer is the authority.
