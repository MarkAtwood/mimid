"""A tiny offline stand-in for WeeChat's Python module.

It records what a script would send and display, keeps the callbacks it
registers, and implements only the API the MIMI pack uses.  It is test
support, not something to install beside mimi.py.
"""

WEECHAT_RC_OK = 0
WEECHAT_RC_ERROR = -1

registrations = []
commands = {}
completions = {}
modifiers = {}
buffers = {}

command_calls = []
sent = []
sent_servers = []
printed = []
completion_words = []


def reset():
    """Forget calls and buffers, keeping the registered hooks."""
    del command_calls[:]
    del sent[:]
    del sent_servers[:]
    del printed[:]
    del completion_words[:]
    buffers.clear()


def register(name, author, version, license, description, shutdown_function, charset):
    registrations.append(
        {
            "name": name,
            "author": author,
            "version": version,
            "license": license,
            "description": description,
            "shutdown_function": shutdown_function,
            "charset": charset,
        }
    )
    return 1


def hook_command(
    command,
    description,
    args,
    args_description,
    completion,
    callback,
    callback_data,
):
    commands[command] = {
        "description": description,
        "args": args,
        "args_description": args_description,
        "completion": completion,
        "callback": callback,
        "callback_data": callback_data,
    }
    return "hook_command_%s" % command


def hook_completion(name, description, callback, callback_data):
    completions[name] = {
        "description": description,
        "callback": callback,
        "callback_data": callback_data,
    }
    return "hook_completion_%s" % name


def hook_modifier(modifier, callback, callback_data):
    modifiers[modifier] = {"callback": callback, "callback_data": callback_data}
    return "hook_modifier_%s" % modifier


def completion_list_add(completion, word, nick_completion, where):
    completion_words.append((completion, word, nick_completion, where))
    return WEECHAT_RC_OK


def buffer_get_string(buffer, prop):
    return buffers.get(buffer, {}).get(prop, "")


def buffer_search(plugin, name):
    if plugin == "irc":
        if name in buffers:
            return name
        if name.startswith("server."):
            return name
    return ""


def command(buffer, command):
    """Record the raw IRC line a /quote sends, without CR-LF."""
    command_calls.append((buffer, command))
    server = None
    line = command
    if command.startswith("/quote "):
        line = command[len("/quote ") :].lstrip()
        if line.startswith("-server "):
            server, separator, line = line[len("-server ") :].partition(" ")
            if not separator:
                line = ""
    sent.append(line)
    sent_servers.append(server)


def prnt(buffer, message):
    printed.append((buffer, message))


def prefix(name):
    return "%s: " % name