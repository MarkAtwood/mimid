"""Sent-line and service-reply assertions shared by the IRC pack tests.

A client-API stub records commands one per item. `assert_sent_lines`
compares them exactly, without CR-LF, so a wrong verb, target, parameter
or space fails. The three line builders cover the service forms every pack
can choose between. Bytes are accepted and decoded as UTF-8; nothing else
is normalised.
"""

SERVICE_NICK = "*mimid"


def _text(line):
    if isinstance(line, bytes):
        return line.decode("utf-8")
    if not isinstance(line, str):
        raise TypeError("sent lines must be str or bytes, got %r" % (line,))
    return line


def _command(command):
    command = _text(command)
    if not command:
        raise ValueError("a service command is not empty")
    if "\r" in command or "\n" in command:
        raise ValueError("a service command is one IRC line")
    return command


def mimid_line(command):
    """`MIMID <command>`, for scripts and /quote."""
    return "MIMID " + _command(command)


def squery_line(command):
    """`SQUERY *mimid :<command>`."""
    return "SQUERY %s :%s" % (SERVICE_NICK, _command(command))


def privmsg_line(command):
    """`PRIVMSG *mimid :<command>`, what /msg *mimid sends."""
    return "PRIVMSG %s :%s" % (SERVICE_NICK, _command(command))


def assert_sent_lines(actual, expected):
    """Assert that the captured command lines are exactly `expected`."""
    if isinstance(actual, (str, bytes)) or isinstance(expected, (str, bytes)):
        raise TypeError("pass iterables of lines, not one line")
    got = [_text(line) for line in actual]
    want = [_text(line) for line in expected]
    if got != want:
        raise AssertionError(
            "sent lines differ\nexpected: %r\nactual:   %r" % (want, got)
        )


def service_reply_texts(lines, service_nick=SERVICE_NICK):
    """The trailing text of each NOTICE from the service nick in `lines`.

    The source may be the bare nick or a full `nick!user@host` mask, with
    or without IRCv3 message tags. Lines not from that nick are ignored.
    """
    replies = []
    for raw in lines:
        line = _text(raw)
        if line.startswith("@"):
            _, separator, line = line.partition(" ")
            if not separator:
                continue
        if not line.startswith(":"):
            continue
        source, separator, rest = line[1:].partition(" ")
        if not separator or not (
            source == service_nick or source.startswith(service_nick + "!")
        ):
            continue
        command, separator, params = rest.partition(" ")
        if command != "NOTICE":
            continue
        _, separator, text = params.partition(" :")
        if separator:
            replies.append(text)
    return replies