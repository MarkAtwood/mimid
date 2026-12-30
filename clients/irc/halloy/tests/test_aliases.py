"""Offline tests for the real Halloy MIMI pack.

Run directly with ``python3 clients/irc/halloy/tests/test_aliases.py`` or
through the ``halloy_pack`` Rust test.  The committed ``aliases.toml``
and ``reroute.toml`` are parsed with Python 3.11's ``tomllib``; nothing
here needs a network, a Halloy binary, or a particular working
directory.

Halloy is config-only, so there is no script to load.  What these tests
prove is that the generated aliases say what the README says they say,
and that expanding one the way Halloy documents gives the exact bytes
``mimid`` is meant to receive.
"""

import json
import sys
import tomllib
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parent
HALLOY_DIR = TESTS_DIR.parent
CLIENTS_IRC = HALLOY_DIR.parent

sys.path.insert(0, str(CLIENTS_IRC / "harness"))

import sent_lines  # noqa: E402


EXCLUDED_VERBS = (
    "password",
    "passwords",
    "media-secret",
    "call",
    "start-call",
    "call-signal",
    "rekey",
    "users",
    "dcc",
    "xdcc",
)

PREFIX = "/raw MIMID "
REST = "$1-"


def aliases():
    """The committed alias table, alias name to body."""
    with open(HALLOY_DIR / "aliases.toml", "rb") as handle:
        return tomllib.load(handle)["buffer"]["commands"]["aliases"]


def marked_alias_names():
    """The alias names between the BEGIN and END markers, in file order.

    The markers are what a user merges and what an uninstall deletes, so
    an entry outside them would be installed by nobody.
    """
    names = []
    inside = False
    for line in (HALLOY_DIR / "aliases.toml").read_text(encoding="utf-8").splitlines():
        if line.strip() == "# BEGIN MIMID PACK":
            inside = True
            continue
        if line.strip() == "# END MIMID PACK":
            inside = False
            continue
        if inside and " = " in line:
            names.append(line.split(" = ", 1)[0])
    return names


def catalogue():
    """The common verbs, from the root table the generator also writes."""
    with open(CLIENTS_IRC / "verbs.json", encoding="utf-8") as handle:
        return json.load(handle)["verbs"]


class ArgumentCount(Exception):
    """Halloy refuses an alias that needs an argument and has none."""


def expand(body, typed):
    """Halloy's documented alias expansion, as the README describes it.

    ``$1-`` is the rest placeholder: it requires at least one word, and
    the words it takes are split on ASCII whitespace and rejoined with
    one space each.  A body with no placeholder ignores whatever was
    typed after the alias.
    """
    if REST in body:
        words = typed.split()
        if not words:
            raise ArgumentCount(body)
        return body.replace(REST, " ".join(words))
    return body


def wire(alias, typed=""):
    """The one line Halloy puts on the wire for ``/<alias> <typed>``."""
    expanded = expand(aliases()[alias], typed)
    assert expanded.startswith("/raw "), expanded
    return expanded[len("/raw ") :]


class AliasTable(unittest.TestCase):
    def test_every_common_verb_has_its_alias_and_no_others(self):
        expected = []
        for verb in catalogue():
            expected.append("mimi-" + verb["name"])
            if optional_first_argument(verb):
                expected.append("mimi-" + verb["name"] + "-all")
        self.assertEqual(marked_alias_names(), expected)
        self.assertEqual(sorted(aliases()), sorted(expected))

    def test_only_catalogue_and_devices_have_two_forms(self):
        self.assertEqual(
            [v["name"] for v in catalogue() if optional_first_argument(v)],
            ["catalogue", "devices"],
        )

    def test_every_body_is_a_raw_mimid_line_for_its_own_verb(self):
        for name, body in aliases().items():
            self.assertTrue(body.startswith(PREFIX), (name, body))
            verb = name[len("mimi-") :].removesuffix("-all")
            self.assertEqual(body[len(PREFIX) :].split(" ")[0], verb, name)
            self.assertNotIn("/exec", body)
            self.assertFalse(body.endswith(" "), name)
            self.assertNotIn("  ", body)

    def test_a_placeholder_appears_exactly_where_the_usage_line_wants_one(self):
        for verb in catalogue():
            name, usage = verb["name"], verb["usage"]
            rest = usage[len(name) :].strip()
            body = aliases()["mimi-" + name]
            if not rest:
                self.assertEqual(body, PREFIX + name, name)
            else:
                self.assertEqual(body, PREFIX + name + " " + REST, name)
            if optional_first_argument(verb):
                self.assertEqual(aliases()["mimi-" + name + "-all"], PREFIX + name)

    def test_no_excluded_command_is_an_alias_or_in_a_body(self):
        for name, body in aliases().items():
            verb = name[len("mimi-") :].removesuffix("-all")
            self.assertNotIn(verb, EXCLUDED_VERBS, name)
            for excluded in EXCLUDED_VERBS:
                self.assertNotEqual(body, PREFIX + excluded)


def optional_first_argument(verb):
    """Whether the verb's usage shows its first argument in brackets."""
    rest = verb["usage"][len(verb["name"]) :].strip()
    return rest.startswith("[")


class WireBytes(unittest.TestCase):
    def test_representative_commands(self):
        sent_lines.assert_sent_lines(
            [
                wire("mimi-rooms"),
                wire("mimi-leave", "#chat"),
                wire("mimi-ban", "#chat bob 7d spamming links"),
                wire("mimi-catalogue-all"),
                wire("mimi-catalogue", "foo bar"),
                wire("mimi-devices-all"),
                wire("mimi-devices", "alice"),
            ],
            [
                sent_lines.mimid_line("rooms"),
                sent_lines.mimid_line("leave #chat"),
                sent_lines.mimid_line("ban #chat bob 7d spamming links"),
                sent_lines.mimid_line("catalogue"),
                sent_lines.mimid_line("catalogue foo bar"),
                sent_lines.mimid_line("devices"),
                sent_lines.mimid_line("devices alice"),
            ],
        )

    def test_quotes_and_utf8_survive_a_single_space_join(self):
        sent_lines.assert_sent_lines(
            [
                wire("mimi-ban", '#chat bob 7d "said \u00ab\u00e7a suffit\u00bb"'),
                wire("mimi-contact", "add alice@a.example \u00c1gnes"),
            ],
            [
                sent_lines.mimid_line('ban #chat bob 7d "said \u00ab\u00e7a suffit\u00bb"'),
                sent_lines.mimid_line("contact add alice@a.example \u00c1gnes"),
            ],
        )

    def test_whitespace_is_normalised_and_the_readme_says_so(self):
        """Halloy's alias expansion is not the exact-free-text path.

        `clients/irc/README.md` and this pack's README point at
        `/raw PRIVMSG *mimid :<command>` for that, and
        `crates/mimid-agent-irc/tests/client_pack_wire_semantics.rs`
        holds the service to the same distinction.
        """
        self.assertEqual(
            wire("mimi-burn", "#chan hello  world"),
            sent_lines.mimid_line("burn #chan hello world"),
        )
        self.assertEqual(
            wire("mimi-burn", "#chan hello\tworld"),
            sent_lines.mimid_line("burn #chan hello world"),
        )
        self.assertEqual(
            sent_lines.privmsg_line("burn #chan hello  world"),
            "PRIVMSG *mimid :burn #chan hello  world",
        )

    def test_an_all_form_sends_no_trailing_space(self):
        for alias in ("mimi-catalogue-all", "mimi-devices-all", "mimi-rooms"):
            line = wire(alias)
            self.assertFalse(line.endswith(" "), line)
            self.assertEqual(line, line.strip())

    def test_a_required_argument_that_is_missing_sends_nothing(self):
        for alias in ("mimi-leave", "mimi-ban", "mimi-burn"):
            with self.assertRaises(ArgumentCount):
                wire(alias, "")
            with self.assertRaises(ArgumentCount):
                wire(alias, "   ")

    def test_a_fixed_alias_drops_what_follows_it(self):
        self.assertEqual(
            wire("mimi-catalogue-all", "ignored words"),
            sent_lines.mimid_line("catalogue"),
        )

    def test_every_common_verb_emits_a_line(self):
        """Not only the examples: a stale or malformed entry cannot hide."""
        for verb in catalogue():
            name = verb["name"]
            rest = verb["usage"][len(name) :].strip()
            typed = "" if not rest else "x y"
            line = wire("mimi-" + name, typed)
            expected = name if not rest else name + " x y"
            self.assertEqual(line, sent_lines.mimid_line(expected), name)
            if optional_first_argument(verb):
                self.assertEqual(
                    wire("mimi-" + name + "-all"), sent_lines.mimid_line(name)
                )


class Reroute(unittest.TestCase):
    def test_service_notices_are_rerouted_to_the_server_buffer(self):
        with open(HALLOY_DIR / "reroute.toml", "rb") as handle:
            config = tomllib.load(handle)
        self.assertEqual(
            config["servers"]["mimid"]["reroute"]["notice"],
            [{"user": "*mimid", "target": "server"}],
        )

    def test_the_markers_are_there_for_merging_and_removal(self):
        for name in ("aliases.toml", "reroute.toml"):
            text = (HALLOY_DIR / name).read_text(encoding="utf-8")
            self.assertIn("# BEGIN MIMID PACK", text, name)
            self.assertIn("# END MIMID PACK", text, name)


class Documentation(unittest.TestCase):
    def test_the_card_names_every_alias_and_no_excluded_command(self):
        card = (HALLOY_DIR / "COMMANDS.md").read_text(encoding="utf-8")
        for alias in aliases():
            self.assertIn("`/" + alias + "`", card, alias)
        for excluded in EXCLUDED_VERBS:
            self.assertNotIn("`/mimi-" + excluded + "`", card, excluded)
            self.assertNotIn("/raw MIMID " + excluded, card, excluded)

    def test_the_readme_offers_no_ready_made_excluded_command(self):
        readme = (HALLOY_DIR / "README.md").read_text(encoding="utf-8")
        for excluded in EXCLUDED_VERBS:
            self.assertNotIn("/mimi-" + excluded, readme, excluded)
            self.assertNotIn("/raw MIMID " + excluded, readme, excluded)
            self.assertNotIn("/msg *mimid " + excluded, readme, excluded)

    def test_the_readme_warns_that_aliases_are_global(self):
        readme = (HALLOY_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("global", readme)
        self.assertIn("/raw PRIVMSG *mimid :", readme)


if __name__ == "__main__":
    unittest.main(verbosity=2)
