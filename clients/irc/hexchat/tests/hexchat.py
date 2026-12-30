"""A stub of HexChat's Python API, enough to load and drive the pack.

Only what ``mimi.py`` uses is here, and each piece behaves as HexChat's
final 2.16.2 source does, not as the documentation summarises it: the
Python wrapper's word indices, a ``channels`` list whose server tab is
type 1, and ``find_context`` deliberately absent so the script cannot
quietly start using it.
"""

EAT_NONE = 0
EAT_HEXCHAT = 1
EAT_PLUGIN = 2
EAT_ALL = 3


class Context:
    """One HexChat tab's context: what ``prnt`` writes through."""

    def __init__(self, name):
        self.name = name
        self.printed = []

    def prnt(self, text):
        self.printed.append(text)


class ListItem:
    """An entry of ``get_list("channels")``."""

    def __init__(self, name, type, network, server):
        self.channel = name
        self.type = type
        self.network = network
        self.server = server
        self.context = Context(name)


#: What ``get_info`` answers, keyed as HexChat keys it.
info = {}

#: Every ``hexchat.command`` call, in order.
commands = []

#: Every ``hexchat.prnt`` call on no particular context, in order.
printed = []

#: The ``channels`` list ``get_list`` answers with.
channels = []

#: name -> callback, from ``hook_command``.
command_hooks = {}

#: name -> callback, from ``hook_server``.
server_hooks = {}


def reset(configdir, network="mimid", server="mimid.invalid"):
    """Put the stub back to a known state for one test."""
    info.clear()
    info.update(configdir=configdir, network=network, server=server)
    del commands[:]
    del printed[:]
    del channels[:]
    command_hooks.clear()
    server_hooks.clear()


def get_info(name):
    return info.get(name)


def get_list(name):
    if name != "channels":
        raise AssertionError("the pack asks only for channels, not %r" % name)
    return list(channels)


def command(text):
    commands.append(text)


def prnt(text):
    printed.append(text)


def hook_command(name, callback, userdata=None, priority=0, help=None):
    command_hooks[name] = callback
    return len(command_hooks)


def hook_server(name, callback, userdata=None, priority=0):
    server_hooks[name] = callback
    return len(server_hooks)
