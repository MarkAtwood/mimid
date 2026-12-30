# HexChat

HexChat is a **scripted** MIMI client: this pack is a Python addon that
adds `/mimi` and routes service replies to the server tab. It installs
as two files and needs no build.

Tested against HexChat 2.16.2 with a Python 3 build. **Upstream HexChat
is final and unmaintained**; distribution builds differ in how Python is
packaged and sandboxed, so check your own build.

## Connect

On the machine running the agent, with `[irc]` enabled, run:

```sh
mimid-agent <config> setup hexchat <device>
```

`<device>` is the name of the app password to make. The command prints
the server, the nickname, the SASL and TLS settings and the new app
password, shown once. Use the `[irc] listen_tls` listener for anything
beyond the same machine: the plain IRC listener is cleartext.

## Install

Put **both** files in HexChat's addons directory:

- `mimi.py`
- `verbs.json`, renamed to `mimi_verbs.json`

The addons directory is `addons/` under HexChat's config directory:

| Platform | Config directory |
|---|---|
| Unix | `~/.config/hexchat` |
| Windows | `%APPDATA%\HexChat` |
| Flatpak | `~/.var/app/io.github.Hexchat/config/hexchat` |
| Snap | `~/snap/hexchat/current/.config/hexchat` |

HexChat's own documentation has the current list; `/py list` and the
addons window show where it is actually loading from.

Then either restart HexChat, which autoloads every `.py` in `addons/`,
or load it now:

```
/py load mimi.py
```

`/help mimi` should then describe the command.

The table is a `.json` file, and is named `mimi_verbs.json` rather than
anything ending `.py`, because HexChat autoloads every `.py` in that
directory: a Python table would be loaded as a second addon.

The script reads the table from HexChat's own `configdir`, not from
wherever the script happens to sit, so loading `mimi.py` from a
checkout is not a supported install. Put both files in `addons/`.

### Update and uninstall

Update by replacing both files and running `/py reload mimi.py`, or
restarting. Whether a live reload also re-reads the JSON is one of the
things still to verify; restart if in doubt.

Uninstall with `/py unload mimi.py`, delete `mimi.py` and
`mimi_verbs.json`, and restart. Confirm with `/py list` and `/help mimi`
that the command and the NOTICE hook are gone. Do not test removal by
typing `/mimi`: an unknown slash command may be sent to the server.

## What to send

- `/mimi <verb> [args]` sends `MIMID <verb> [args]` on the current
  context's server.
- `/mimi squery <verb> [args]` sends `SQUERY *mimid :<verb> [args]`.
- `/mimi privmsg <verb> [args]` sends `PRIVMSG *mimid :<verb> [args]`,
  which is what `/msg *mimid <command>` sends.
- `/mimi` on its own lists the common verbs; `/mimi help <verb>` shows
  one verb's usage without sending anything; `/mimi help` asks the
  service for its own help.

A verb outside the common table is refused locally and nothing is sent.
An upper-case verb is lowered; everything after the verb is sent
unchanged.

### Exact bytes are not exact free text

`/mimi` passes the text after the verb through byte for byte, so
`/mimi burn #chan hello  world` puts both spaces on the wire. mimid
still parses a `MIMID` line's parameters separately and rejoins them
with one space each, so the service receives `burn #chan hello world`.

For text that must reach the service as typed, use the trailing-
parameter form:

```
/mimi privmsg burn #chan hello  world
/msg *mimid burn #chan hello  world
```

`burn` and `edit` are the commands this matters for. What each keeps of
its tail is the service's decision; see the service's own `help`.

## Replies

Service NOTICEs from `*mimid` are printed in **this network's server
tab**, whichever tab is in front, so every answer is in one place
whether it came from `/mimi`, `/msg *mimid`, `SQUERY` or a raw `MIMID`
line. The original line's own display is suppressed and nothing else
is: other nicks' NOTICEs, CTCP replies and every ordinary command are
untouched, and a second network sees only its own.

## Not in this pack

Secret, media, operator and IRC-transport commands are deliberately
absent: `password`, `passwords`, `media-secret`, `call`, `start-call`,
`call-signal`, `rekey`, `users`, `dcc` and `xdcc`. `/quote MIMID
<command>` will still send any of them, which is a deliberate act and
not an alias.

**Command history and logs keep what you type and what comes back.** If
you must run a command that returns key material, use the service query
in a window you control, never a room, and treat the log as sensitive.

## Tests

The offline suite copies `mimi.py` and the table into a temporary fake
addons directory, loads the real script against a stub `hexchat`
module, and asserts the exact lines it sends and where it prints:

```sh
python3 clients/irc/hexchat/tests/test_mimi.py
```

It also runs as the `hexchat_pack` test of `mimid-agent-irc`.

## What still needs a real client run

Nothing here has been checked against a running HexChat. Still to
verify on 2.16.2 with a Python 3 build:

- that `/py load mimi.py` and the autoload both work from the real
  `configdir`, and `/help mimi` describes the command;
- the exact bytes of each common command, read from a loopback capture
  proxy with a disposable credential;
- that raw `MIMID` answers appear **once** in the real server tab,
  including while a channel or query tab is frontmost, and that
  `/msg *mimid` answers take the same route;
- that `/mimi privmsg burn #chan hello  world` preserves the free text
  at the service while the `MIMID` form does not;
- that ordinary `/kick` and another nick's NOTICE are unchanged, and
  that a second network gets only its own commands;
- whether `/py reload mimi.py` re-reads `mimi_verbs.json`, or a restart
  is required;
- that after unload and deletion, `/py list` and `/help mimi` show the
  command and the hook are gone.

The hook indices, the type-1 server-tab selection and the
`EAT_HEXCHAT` display suppression come from HexChat's final source plus
its documentation, and are the three things a real run most needs to
confirm.
