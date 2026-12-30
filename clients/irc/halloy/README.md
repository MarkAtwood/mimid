# Halloy

Halloy is a **config-only** MIMI client. It has no documented plugin or
scripting API, so this pack is configuration you merge: a set of
generated aliases in [aliases.toml](aliases.toml), Halloy's own notice
rerouting in [reroute.toml](reroute.toml), and
[COMMANDS.md](COMMANDS.md), a generated card of the aliases. There is no
script, no `/exec`, and nothing to build.

Tested against Halloy 2026.10.1. The API this pack relies on is alias
expansion and `reroute.notice`; both are documented, and neither is
promised to be stable across releases.

## Connect

On the machine running the agent, with `[irc]` enabled, run:

```sh
mimid-agent <config> setup halloy <device>
```

`<device>` is the name of the app password to make. The command prints a
`[servers.mimid]` block to paste into your Halloy configuration, with
the server, nickname, SASL and TLS settings and the new app password,
shown once. Use the `[irc] listen_tls` listener for anything beyond the
same machine: the plain IRC listener is cleartext.

## Install

Halloy's configuration is one `config.toml`; find it under
`~/.config/halloy/` on Linux, `~/Library/Application Support/halloy/` on
macOS, and `%AppData%\halloy\` on Windows. Halloy's own documentation
has the current list.

Merge, do not copy whole files:

1. If you have no `[buffer.commands.aliases]` table, paste the whole of
   `aliases.toml` after your server blocks. If you already have one,
   paste only the lines between `# BEGIN MIMID PACK` and
   `# END MIMID PACK` into it, keeping your own aliases.
2. Do the same with `reroute.toml` into `[servers.mimid.reroute]`. If
   you already have a `notice` array there, append this pack's entry to
   it rather than replacing it.
3. Reload the configuration, or restart Halloy, and check that the
   command picker offers `/mimi-rooms`.

Keep the `BEGIN`/`END` markers. Updating means replacing the lines
between them; uninstalling means deleting them and reloading. Both leave
your own aliases and reroute rules alone.

## Aliases are global

Halloy aliases are global configuration, not per-server, and an alias
has no conditional logic. **An alias typed in another server's buffer is
sent to that server.** Installing this pack does not scope it to mimid.
Type `/mimi-*` in the mimid buffer.

## What to send

Every alias is named `mimi-<verb>`, so ordinary `/leave`, `/join`,
`/kick` and the rest keep their IRC meaning. [COMMANDS.md](COMMANDS.md)
lists all of them with their usage.

`catalogue` and `devices` take an argument or no argument, and a Halloy
alias cannot do both: each has two forms. `/mimi-catalogue-all` and
`/mimi-devices-all` send the bare verb; `/mimi-catalogue <text>` and
`/mimi-devices <user>` send it with an argument. An alias with no
placeholder silently drops whatever you type after it, so do not use an
`-all` form with arguments.

An alias that requires an argument sends nothing when given none;
Halloy reports the argument count.

### Exact bytes are not exact free text

`/raw MIMID <command>` puts those bytes on the wire, but mimid parses
`MIMID`'s parameters separately and rejoins them with one space each, so

```
/mimi-burn #chan hello  world
```

reaches the service as `burn #chan hello world`, with one space. Halloy
normalises ASCII whitespace in alias expansion as well, and its built-in
`/msg` combines its arguments, so neither is the exact-free-text path.

For a command whose text must arrive exactly as typed, send a raw
trailing parameter:

```
/raw PRIVMSG *mimid :burn #chan hello  world
```

`burn` and `edit` are the commands this matters for. What each command
keeps of its tail is the service's decision; see the service's own
`help`.

## Replies

`reroute.toml` sends private notices from `*mimid` to the server buffer,
which is Halloy's own feature and not something this pack implements.
Ordinary notices from other nicks are untouched. Without the reroute
entry, service replies appear wherever your notice settings put them.

## Not in this pack

Secret, media, operator and IRC-transport commands are deliberately
absent from the aliases and the card: `password`, `passwords`,
`media-secret`, `call`, `start-call`, `call-signal`, `rekey`, `users`,
`dcc` and `xdcc`. `/raw MIMID <command>` will still send any of them,
which is a deliberate act and not an alias.

**Command history and logs keep what you type and what comes back.** If
you must run a command that returns key material, use the service query
in a window you control, never a room, and treat the log as sensitive.
Halloy's `servers.mimid.irc_protocol_log` writes plaintext protocol
logs; the official documentation warns about this. Turn it on only for a
disposable test credential.

## Tests

The offline suite parses the real committed files with Python 3.11's
`tomllib` and asserts the exact wire bytes each alias produces:

```sh
python3 clients/irc/halloy/tests/test_aliases.py
```

It also runs as the `halloy_pack` test of `mimid-agent-irc`.

## What still needs a real client run

Nothing here has been checked against a running Halloy. Still to verify
on 2026.10.1:

- that the merged aliases appear in the command picker and execute on
  the mimid server;
- the exact sent bytes, including no trailing space for the `-all`
  forms and single spaces for argument forms, read from
  `irc_protocol_log` with a disposable credential;
- that `reroute.notice` puts raw `MIMID` and `/msg *mimid` answers in
  the server buffer while ordinary notices and `/leave` are unchanged;
- that `/raw PRIVMSG *mimid :burn #chan hello  world` preserves the
  free text at the service and `/msg` does not;
- Halloy's behaviour when a fixed alias is given extra words;
- that replacing the marked entries and reloading changes the aliases,
  and that deleting them and reloading removes `/mimi-*` and the
  reroute while unrelated configuration survives. Check removal by
  looking at the command picker, not by invoking an old alias: an
  unknown slash command may be sent to the server.
