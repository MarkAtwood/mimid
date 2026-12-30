# The Lounge

The Lounge is a **scripted** MIMI client: this pack is a server-side
plugin that adds `/mimi`. It is installed by the person who runs the
instance, not by each user, and it needs no build.

Written against The Lounge 4.5.2. **The plugin API is experimental**
and has changed between releases; check the version you run.

## Connect

On the machine running the agent, with `[irc]` enabled, run:

```sh
mimid-agent <config> setup thelounge <device>
```

`<device>` is the name of the app password to make. The command prints
the server, the nickname, the SASL and TLS settings and the new app
password, shown once. Use the `[irc] listen_tls` listener: The Lounge
is usually not on the same machine as the agent, and the plain IRC
listener is cleartext.

## Install

On the machine running The Lounge, as the user that runs it:

```sh
thelounge install thelounge-plugin-mimid
```

The plugin is not published to npm. Install it from a local copy of
this directory:

```sh
thelounge install /path/to/mimid/clients/irc/thelounge
```

Restart The Lounge. Plugins load at startup; there is no reload.

The package carries `verbs.json` beside `index.js`, and its `files`
list names it: the plugin reads the table from its own installed
directory, so a packaging change that drops the table breaks the
install rather than silently falling back.

### Who this affects

A plugin is **instance-wide**. Everyone on the instance gets `/mimi`,
and everyone's `/mimi` sends to whatever network that user's current
window belongs to. Only the MIMI agent's own network answers it.

### Update and uninstall

Update by reinstalling and restarting. Uninstall with:

```sh
thelounge uninstall thelounge-plugin-mimid
```

and restart. Confirm with `thelounge install --help`'s package list, or
by typing `/mimi` and seeing The Lounge report an unknown command. Do
not test removal by watching for a reply: an unknown slash command may
be sent to the server.

## What to send

- `/mimi <verb> [args]` sends `MIMID <verb> [args]` on the network of
  the window you typed it in.
- `/mimi` on its own lists the common verbs and sends nothing.
- `/mimi help` asks the service for its own help.

A verb outside the common table is refused locally and nothing is
sent. An upper-case verb is lowered; everything after the verb is sent
unchanged, repeated interior spaces included.

### When /mimi refuses the last word

The Lounge's `/raw` splits its line on spaces and hands the parts to
irc-framework, which prefixes a colon to the **last** part if that part
starts with `:` or contains whitespace. That would put different bytes
on the wire than you typed, so the plugin refuses instead and says so:

```
/mimi burn #chan :text        refused
/mimi burn #chan "a<TAB>b"    refused
```

Send those as a trailing parameter yourself:

```
/msg *mimid burn #chan :text
```

### Exact bytes are not exact free text

Even when `/mimi` sends what you typed, mimid parses a `MIMID` line's
parameters separately and rejoins them with one space each, so
`/mimi burn #chan hello  world` reaches the service as
`burn #chan hello world`.

For text that must arrive as typed, use `/msg *mimid <command>`, which
sends one trailing parameter. `burn` and `edit` are the commands this
matters for; what each keeps of its tail is the service's decision, so
see the service's own `help`.

## Replies

**This plugin does not touch incoming messages.** The Command and
PublicClient APIs expose no incoming-message event, and reaching into
the network's irc-framework instance would be reaching past the API
into The Lounge's internals, which the experimental plugin API gives no
promise about.

Service replies therefore take The Lounge's own route: NOTICEs from
`*mimid` appear in an open `*mimid` query window if you have one, and
in the network's lobby otherwise. Open the query with
`/query *mimid` and every answer lands in one place, however it was
asked.

## Not in this pack

Secret, media, operator and IRC-transport commands are deliberately
absent: `password`, `passwords`, `media-secret`, `call`,
`start-call`, `call-signal`, `rekey`, `users`, `dcc` and `xdcc`.
`/raw MIMID <command>` will still send any of them, which is a
deliberate act and not an alias.

**The Lounge stores message history server-side, and its logs keep
what you type and what comes back.** If you must run a command that
returns key material, use the service query, never a room, and treat
the instance's storage as sensitive.

## Tests

The offline suite copies the package as its `files` list names it into
a temporary directory, loads that copy, and asserts the exact lines the
plugin runs and what it refuses:

```sh
node --test clients/irc/thelounge/test/mimi.test.js
```

It also runs as the `thelounge_pack` test of `mimid-agent-irc`. Node 22
is enough; there is nothing to install.

## What still needs a real client run

Nothing here has been checked against a running The Lounge. Still to
verify on 4.5.2:

- that the package installs with `thelounge install` from a local path
  and `/mimi` appears after a restart;
- the exact bytes of each common command, read from a loopback capture
  proxy with a disposable credential;
- that `runAsUser` with the leading slash and the numeric channel id
  reaches the right network, including with two networks configured and
  two users signed in at once;
- that a refused last word really would have been rewritten, by
  sending the same text through `/raw` and comparing the capture;
- that `/msg *mimid burn #chan hello  world` preserves the free text
  where the `MIMID` form does not;
- where replies land with and without a `*mimid` query open;
- that uninstalling and restarting removes `/mimi`.

The `runAsUser` signature, the colon-prefix rule and the absence of an
incoming-message event come from the 4.5.2 source and its pinned
irc-framework, and are what a real run most needs to confirm.
