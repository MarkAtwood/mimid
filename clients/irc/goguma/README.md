# Goguma

Goguma (Android, iOS and Linux) is a **config-only** MIMI client. It has
no extension API, so there is no plugin, script, completion list or
`/mimi` alias to install. This pack is the connection instructions below
plus [COMMANDS.md](COMMANDS.md), a generated card of the common MIMI
verbs.

## Connect

On the machine running the agent, with `[irc]` enabled and (for a phone)
an `[irc] listen_tls` listener, run:

```sh
mimid-agent <config> setup goguma <device>
```

`<device>` is the name of the app password to make. The command prints:

- the server, the nickname and the new app password (shown once);
- with TLS, a terminal QR code and an `ircs://<nick>@<host>:<port>` URL.

Scan the QR code with the phone's camera, or open the `ircs://` URL on
the phone. Goguma fills in the server and nickname; then type the app
password into its password field. The QR code and URL deliberately do
**not** contain the password: a URL can end up in browser history and
screenshots. Goguma shows the password field because the agent offers
SASL PLAIN, and its SASL username is the nickname. Use the TLS listener
for anything beyond the same machine: the plain IRC listener is
cleartext.

If the agent uses its own local certificate authority, install that
authority on the phone before connecting (`mimid-agent <config> setup
ca`); a self-signed certificate can instead be accepted and pinned in
Goguma's certificate dialog.

## MIMI commands

IRC has no verbs for most MIMI operations, and Goguma has no extension
API with which to add them. Read [COMMANDS.md](COMMANDS.md) and send a
usage line exactly as shown there:

- `/quote MIMID <usage>`
- `/msg *mimid <usage>`

The protocol form is `SQUERY *mimid :<usage>`; a client that exposes raw
`SQUERY` can use that instead. Replies arrive as NOTICEs from the
`*mimid` service nick, so a service query window is the place to read
them. For example:

```text
/quote MIMID rooms
/quote MIMID create #garden open
/msg *mimid status
```

The card is generated from the common MIMI service-verb catalogue; it is
not a list of IRC commands, and the pack remaps no ordinary IRC command.

## What this pack does not do

Goguma cannot provide the client-side aliases, completion or reply
routing that a scriptable client can. The exclusions from the card are:

- **Secret:** `password`, `passwords` and `media-secret`. Their answers
  include app passwords, the agent token or input keying material. They
  have no alias in this pack.
- **Media:** `call`, `start-call`, `call-signal` and `rekey`. They drive a
  real-time media stack and call-room URIs that a config-only IRC pack
  does not provide.
- **Operator:** `users` and its subcommands manage the agent's users and
  need the operator flag; they are not ordinary chat commands.
- **Transport-only:** `dcc` and `xdcc` act on this IRC connection's file
  transfers, not on MIMI rooms.

**Client-log warning.** Client logs and command history may retain both
the command you type and the service's answer. A private service query
does not keep them out of the log. Never send a secret command to a
room; if one must be run, use the `*mimid` service query and treat the
client log as sensitive afterwards. The card deliberately gives these
commands neither a place nor an alias.