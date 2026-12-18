"""MIMI service verbs for WeeChat.

The command table is the generated ``mimi_commands.py`` that installs beside
this file; this script deliberately does not repeat it.  ``/mimi <verb>``
sends the common verb as the raw IRC command ``MIMID <verb>`` on the server
of the current buffer.  Verbs outside that table (unknown, secret, media,
operator and transport-only verbs) are refused locally and nothing is sent.

Service replies arrive as NOTICEs from ``*mimid``.  A modifier catches those
NOTICEs and prints them as ``*mimid`` lines in the server buffer, so every
answer from the service is in one predictable place, whether it was asked
through ``/mimi``, ``/msg *mimid``, ``SQUERY`` or a raw ``MIMID`` line.  The
modifier suppresses only the original service NOTICE's normal display; no
ordinary IRC command is re-bound and other nicks' NOTICEs are untouched.
"""

import importlib.util
import os

import weechat

SCRIPT_NAME = "mimi"
SCRIPT_AUTHOR = "mimid"
SCRIPT_VERSION = "1.0"
SCRIPT_LICENSE = "MIT"
SCRIPT_DESCRIPTION = "MIMI service verbs over the raw MIMID IRC command"


def _load_commands():
    """Load the generated table that lives beside this script.

    WeeChat gives every script its own interpreter and only puts its data
    directory on sys.path, so an ordinary ``import mimi_commands`` would miss
    a script loaded from a project checkout or another directory.  Loading
    by the path of this file keeps the generated table paired with it.  The
    plain import is the fallback for a loader that does not set __file__.
    """
    script_file = globals().get("__file__")
    if script_file:
        table_path = os.path.join(
            os.path.dirname(os.path.realpath(script_file)), "mimi_commands.py"
        )
        spec = importlib.util.spec_from_file_location(
            "_mimid_weechat_mimi_commands", table_path
        )
        if spec is None or spec.loader is None:
            raise ImportError("cannot load MIMI command table %s" % table_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.MIMI_COMMANDS
    from mimi_commands import MIMI_COMMANDS

    return MIMI_COMMANDS


MIMI_COMMANDS = _load_commands()


def _notify(buffer, text):
    weechat.prnt(buffer, "mimi\t%s" % text)


def _usage(buffer):
    _notify(buffer, "usage: /mimi <verb> [args] (raw MIMID on this server)")
    _notify(buffer, "common verbs: %s" % " ".join(sorted(MIMI_COMMANDS)))
    _notify(
        buffer,
        "use /msg *mimid <command>, /squery *mimid :<command>, or "
        "/quote MIMID <command> for anything outside the common table",
    )


def _send_common(buffer, line):
    verb = line.split(" ", 1)[0]
    if verb not in MIMI_COMMANDS:
        _notify(
            buffer,
            "%s is not a common MIMI verb; nothing was sent. "
            "Secret, media, operator and transport-only verbs are not in "
            "this pack." % verb,
        )
        return
    server = weechat.buffer_get_string(buffer, "localvar_server")
    if not server:
        _notify(buffer, "this buffer has no IRC server; nothing was sent")
        return
    weechat.command(buffer, "/quote -server %s MIMID %s" % (server, line))


def mimi_command_cb(data, buffer, args):
    if any(char in args for char in ("\x00", "\r", "\n")):
        _notify(buffer, "a MIMI command must be one non-NUL IRC line; nothing was sent")
        return weechat.WEECHAT_RC_OK
    line = args.strip()
    if not line:
        _usage(buffer)
        return weechat.WEECHAT_RC_OK
    _send_common(buffer, line)
    return weechat.WEECHAT_RC_OK


def mimi_completion_cb(data, completion_item, buffer, completion):
    for name in sorted(MIMI_COMMANDS):
        weechat.completion_list_add(completion, name, 0, "")
    return weechat.WEECHAT_RC_OK


def _command_span(line):
    """Return (source nick, command start, command end) for one IRC line.

    IRCv3 tags and the prefix are skipped without changing them.  A line
    with no complete prefix or command returns None.
    """
    index = 0
    length = len(line)
    if line.startswith("@"):
        space = line.find(" ")
        if space < 0:
            return None
        index = space + 1
    while index < length and line[index] == " ":
        index += 1
    source = ""
    if index < length and line[index] == ":":
        space = line.find(" ", index)
        if space < 0:
            return None
        source = line[index + 1 : space].split("!", 1)[0]
        index = space + 1
        while index < length and line[index] == " ":
            index += 1
    end = line.find(" ", index)
    if end < 0:
        end = length
    if index == end:
        return None
    return source, index, end


def _last_parameter(params):
    """The text after a NOTICE's target, with or without the trailing colon."""
    index = 0
    length = len(params)
    while index < length and params[index] == " ":
        index += 1
    target_end = params.find(" ", index)
    if target_end < 0:
        return None
    index = target_end
    while index < length and params[index] == " ":
        index += 1
    if index >= length:
        return None
    if params[index] == ":":
        return params[index + 1 :]
    return params[index:]


def _service_notice_text(line):
    """Return the text of a service NOTICE, or None to leave it alone.

    WeeChat otherwise chooses a NOTICE's buffer from irc.look.notice_as_pv
    and the msgbuffer settings, so a raw MIMID answer can land in a server
    or status buffer while a /msg answer lands elsewhere.  Extracting the
    text here lets the callback print every service answer in the server
    buffer.  CTCP replies are not ordinary service answers: they keep their
    own framed handling.  Other nicks' NOTICEs are never touched.
    """
    parsed = _command_span(line)
    if parsed is None:
        return None
    source, start, end = parsed
    if source.lower() != "*mimid" or line[start:end].upper() != "NOTICE":
        return None
    text = _last_parameter(line[end:])
    if text is None:
        return None
    if text.startswith("\x01"):
        return None
    return text


def _server_buffer(server):
    """The IRC plugin's buffer for `server`, or the core buffer as fallback."""
    if not server:
        return ""
    buffer = weechat.buffer_search("irc", "server." + server)
    if buffer:
        return buffer
    return weechat.buffer_search("irc", server) or ""


def mimi_notice_modifier_cb(data, modifier, modifier_data, string):
    if not isinstance(string, str):
        return string
    try:
        text = _service_notice_text(string)
        if text is None:
            return string
        weechat.prnt(_server_buffer(modifier_data), "*mimid\t%s" % text)
        # Empty means "drop" to WeeChat: the line was displayed above and
        # must not appear a second time in a configuration-dependent place.
        return ""
    except Exception:
        # A display modifier must never break the IRC connection.
        return string


weechat.register(
    SCRIPT_NAME,
    SCRIPT_AUTHOR,
    SCRIPT_VERSION,
    SCRIPT_LICENSE,
    SCRIPT_DESCRIPTION,
    "",
    "",
)
weechat.hook_completion(
    "mimi_verbs",
    "common MIMI service verbs",
    "mimi_completion_cb",
    "",
)
weechat.hook_command(
    "mimi",
    "send a common MIMI service verb as raw MIMID on the current IRC server",
    "<verb> [<args>]",
    "verb: a common MIMI service verb, completed from the generated table\n"
    "args: the verb's arguments, passed through unchanged\n"
    "With no argument, show local usage; no verb is sent.",
    "%(mimi_verbs)",
    "mimi_command_cb",
    "",
)
weechat.hook_modifier(
    "irc_in2_notice",
    "mimi_notice_modifier_cb",
    "",
)