"""MIMI service verbs for HexChat.

The command table is the generated ``verbs.json``, installed beside this
script as ``mimi_verbs.json``; this script deliberately does not repeat
it.  A ``.json`` file is used rather than a Python module because
HexChat autoloads every ``.py`` in its addons directory, and a table
loaded as a second addon would be wrong.

``/mimi <verb> [args]`` sends the common verb as the raw IRC command
``MIMID <verb> [args]`` on the current context's server.  ``/mimi squery
<verb>`` and ``/mimi privmsg <verb>`` send the same command to the
``*mimid`` service nick instead.  Verbs outside the common table
(unknown, secret, media, operator and transport-only verbs) are refused
locally and nothing is sent.

Exact bytes on the wire are not exact free text at the service.  mimid
parses a ``MIMID`` line's parameters separately and rejoins them with
one space each, so ``MIMID burn #chan hello  world`` reaches the service
as ``burn #chan hello world``.  The ``privmsg`` and ``squery`` forms
send one trailing parameter and do preserve the text; so does typing
``/msg *mimid <command>`` yourself.

Service replies arrive as NOTICEs from ``*mimid``.  A server hook prints
them in the server tab, so every answer is in one predictable place
whether it was asked through ``/mimi``, ``/msg *mimid``, ``SQUERY`` or a
raw ``MIMID`` line.  Only the service's own NOTICE display is
suppressed; no ordinary command is re-bound and other nicks' NOTICEs are
untouched.
"""

import json
import os

import hexchat

__module_name__ = "mimi"
__module_version__ = "1.0"
__module_description__ = "MIMI service verbs over the raw MIMID IRC command"

SERVICE_NICK = "*mimid"

#: HexChat's `channels` list marks a server tab with type 1.
SERVER_TAB = 1

#: The forms `/mimi` understands before a verb.
FORMS = ("squery", "privmsg")


def _load_commands():
    """Load the generated table from HexChat's own addons directory.

    Not from ``__file__``: HexChat's loader runs a script with globals of
    its own, and a script loaded from a checkout would then read a table
    the user never installed.  ``configdir`` is where HexChat keeps
    addons, so that is where the pack's two files belong.
    """
    path = os.path.join(hexchat.get_info("configdir"), "addons", "mimi_verbs.json")
    with open(path, encoding="utf-8") as handle:
        table = json.load(handle)
    return {verb["name"]: verb for verb in table["verbs"]}


MIMI_COMMANDS = _load_commands()


def _notify(text):
    hexchat.prnt("mimi\t%s" % text)


def _usage():
    _notify("usage: /mimi <verb> [args] (raw MIMID on this server)")
    _notify("       /mimi squery <verb> [args], /mimi privmsg <verb> [args]")
    _notify("common verbs: %s" % " ".join(sorted(MIMI_COMMANDS)))
    _notify(
        "use /msg *mimid <command> or /quote MIMID <command> for anything "
        "outside the common table"
    )
    _notify(
        "MIMID's parameters are rejoined with single spaces; for text that "
        "must arrive as typed use /mimi privmsg <verb> ... or /msg *mimid ..."
    )


def _help(verb):
    entry = MIMI_COMMANDS.get(verb)
    if entry is None:
        _notify("%s is not a common MIMI verb" % verb)
        return
    _notify("%s -- %s" % (entry["usage"], entry["summary"]))


def _server_context():
    """The context of the current network's server tab, or None.

    ``hexchat.find_context(server=network)`` is not used: with a null
    channel HexChat returns the server's front session, which can be a
    channel or query tab, so an answer would land wherever the user was
    looking.  A type-1 item of ``get_list("channels")`` is the server tab
    itself.
    """
    network = hexchat.get_info("network")
    server = hexchat.get_info("server")
    for item in hexchat.get_list("channels"):
        if getattr(item, "type", None) != SERVER_TAB:
            continue
        if network is not None and getattr(item, "network", None) != network:
            continue
        if server is not None and getattr(item, "server", None) != server:
            continue
        return item.context
    return None


def _send(form, command):
    """Send one service command in the chosen form.

    ``quote`` rather than a bare ``MIMID``: HexChat would otherwise run a
    user command of that name if one exists, and ``cmd_quote`` sends the
    rest of the line raw.
    """
    if form == "squery":
        hexchat.command("quote SQUERY %s :%s" % (SERVICE_NICK, command))
    elif form == "privmsg":
        hexchat.command("quote PRIVMSG %s :%s" % (SERVICE_NICK, command))
    else:
        hexchat.command("quote MIMID %s" % command)


def mimi_cb(word, word_eol, userdata):
    """``/mimi``: validate locally, then send one line, or send nothing."""
    tail = word_eol[1] if len(word_eol) > 1 else ""
    if any(char in tail for char in ("\x00", "\r", "\n")):
        _notify("a MIMI command must be one non-NUL IRC line; nothing was sent")
        return hexchat.EAT_ALL
    line = tail.strip()
    if not line:
        _usage()
        return hexchat.EAT_ALL

    form = "mimid"
    first = line.split(" ", 1)[0].lower()
    if first in FORMS:
        form = first
        parts = line.split(" ", 1)
        line = parts[1].strip() if len(parts) > 1 else ""
        if not line:
            _usage()
            return hexchat.EAT_ALL

    # Only the verb is normalised: everything after the first space is
    # the user's bytes, so repeated spaces and other free text survive.
    parts = line.split(" ", 1)
    verb = parts[0].lower()
    remainder = parts[1] if len(parts) > 1 else ""

    # `/mimi help <verb>` shows one verb's usage from the installed
    # table without sending anything, and `/mimi help` asks the service
    # for its own. Only in the default form: naming `squery` or
    # `privmsg` says to send it, so those always reach the service.
    if form == "mimid" and verb == "help" and remainder.strip():
        _help(remainder.strip().split(" ", 1)[0].lower())
        return hexchat.EAT_ALL

    if verb not in MIMI_COMMANDS:
        _notify(
            "%s is not a common MIMI verb; nothing was sent. Secret, media, "
            "operator and transport-only verbs are not in this pack." % verb
        )
        return hexchat.EAT_ALL

    _send(form, verb if not remainder else "%s %s" % (verb, remainder))
    return hexchat.EAT_ALL


def notice_cb(word, word_eol, userdata):
    """Print a service NOTICE in the server tab, once.

    HexChat's Python wrapper drops the C dummy index, so ``word[0]`` is
    the prefix, ``word[1]`` the command, ``word[2]`` the target and
    ``word_eol[3]`` the text.  A short or malformed line is left alone
    rather than raising inside the hook.
    """
    if len(word) < 3 or len(word_eol) < 4:
        return hexchat.EAT_NONE
    source = word[0]
    if source.startswith(":"):
        source = source[1:]
    if source.split("!", 1)[0].lower() != SERVICE_NICK:
        return hexchat.EAT_NONE
    if word[1].upper() != "NOTICE":
        return hexchat.EAT_NONE
    text = word_eol[3]
    if text.startswith(":"):
        text = text[1:]
    # A CTCP reply is framed, not a service answer: leave its own
    # handling alone.
    if text.startswith("\x01"):
        return hexchat.EAT_NONE
    context = _server_context()
    if context is None:
        hexchat.prnt("%s\t%s" % (SERVICE_NICK, text))
    else:
        context.prnt("%s\t%s" % (SERVICE_NICK, text))
    # Only HexChat's own display of this line is suppressed; other
    # plugins still see it.
    return hexchat.EAT_HEXCHAT


hexchat.hook_command(
    "mimi",
    mimi_cb,
    help="/mimi <verb> [args] -- send a common MIMI service verb",
)
hexchat.hook_server("NOTICE", notice_cb)
