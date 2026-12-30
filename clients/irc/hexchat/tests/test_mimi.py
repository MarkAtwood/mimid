"""Offline tests for the real HexChat MIMI pack.

Run directly with ``python3 clients/irc/hexchat/tests/test_mimi.py`` or
through the ``hexchat_pack`` Rust test.  ``mimi.py`` and the root
``verbs.json`` are copied into a temporary fake addons directory exactly
as a user installs them, and the script is loaded against the stub
``hexchat`` module in this directory.  Nothing here needs a network, a
HexChat binary, or a particular working directory.
"""

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parent
HEXCHAT_DIR = TESTS_DIR.parent
CLIENTS_IRC = HEXCHAT_DIR.parent

sys.path.insert(0, str(TESTS_DIR))
sys.path.insert(0, str(CLIENTS_IRC / "harness"))

import hexchat  # noqa: E402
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

NETWORK = "mimid"
SERVER = "mimid.invalid"


def install(configdir):
    """Copy the pack in as a user installs it, and load it."""
    addons = Path(configdir) / "addons"
    addons.mkdir(parents=True, exist_ok=True)
    shutil.copy(HEXCHAT_DIR / "mimi.py", addons / "mimi.py")
    shutil.copy(CLIENTS_IRC / "verbs.json", addons / "mimi_verbs.json")
    hexchat.reset(str(configdir), NETWORK, SERVER)
    spec = importlib.util.spec_from_file_location(
        "_mimid_hexchat_mimi", addons / "mimi.py"
    )
    module = importlib.util.module_from_spec(spec)
    # HexChat runs a script with globals of its own, so the pack must not
    # depend on __file__; clearing it here proves that it does not.
    module.__dict__.pop("__file__", None)
    spec.loader.exec_module(module)
    return module


class PackTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.mimi = install(self.tmp.name)
        self.command = hexchat.command_hooks["mimi"]
        self.notice = hexchat.server_hooks["NOTICE"]

    def typed(self, text):
        """Drive the /mimi hook as HexChat would for `/mimi <text>`."""
        words = ["mimi"] + (text.split(" ") if text else [])
        word_eol = [" ".join(words[index:]) for index in range(len(words))]
        return self.command(words, word_eol, None)

    def sent(self):
        """The command lines the pack asked HexChat to run."""
        return list(hexchat.commands)


class Registration(PackTestCase):
    def test_it_registers_one_command_and_one_server_hook(self):
        self.assertEqual(sorted(hexchat.command_hooks), ["mimi"])
        self.assertEqual(sorted(hexchat.server_hooks), ["NOTICE"])

    def test_it_declares_itself_to_hexchat(self):
        self.assertEqual(self.mimi.__module_name__, "mimi")
        self.assertTrue(self.mimi.__module_version__)
        self.assertTrue(self.mimi.__module_description__)

    def test_the_table_is_the_installed_json_and_the_common_set(self):
        import json

        with open(CLIENTS_IRC / "verbs.json", encoding="utf-8") as handle:
            expected = [verb["name"] for verb in json.load(handle)["verbs"]]
        self.assertEqual(sorted(self.mimi.MIMI_COMMANDS), sorted(expected))
        for excluded in EXCLUDED_VERBS:
            self.assertNotIn(excluded, self.mimi.MIMI_COMMANDS)


class SentLines(PackTestCase):
    def test_the_three_forms(self):
        self.typed("rooms")
        self.typed("squery rooms")
        self.typed("privmsg rooms")
        self.assertEqual(
            self.sent(),
            [
                "quote " + sent_lines.mimid_line("rooms"),
                "quote " + sent_lines.squery_line("rooms"),
                "quote " + sent_lines.privmsg_line("rooms"),
            ],
        )

    def test_arguments_quotes_and_utf8(self):
        self.typed("leave #chat")
        self.typed("verify alice@a.example code 123456")
        self.typed('ban #chat bob 7d "said \u00ab\u00e7a suffit\u00bb"')
        self.typed("contact add alice@a.example \u00c1gnes")
        sent_lines.assert_sent_lines(
            [line[len("quote ") :] for line in self.sent()],
            [
                sent_lines.mimid_line("leave #chat"),
                sent_lines.mimid_line("verify alice@a.example code 123456"),
                sent_lines.mimid_line('ban #chat bob 7d "said \u00ab\u00e7a suffit\u00bb"'),
                sent_lines.mimid_line("contact add alice@a.example \u00c1gnes"),
            ],
        )

    def test_the_tail_is_passed_through_byte_for_byte(self):
        """word_eol[1], not a rejoin of word: spacing and tabs survive."""
        self.typed("burn #chan hello  world")
        self.typed("burn #chan hello\tworld")
        self.assertEqual(
            self.sent(),
            [
                "quote MIMID burn #chan hello  world",
                "quote MIMID burn #chan hello\tworld",
            ],
        )

    def test_privmsg_is_the_free_text_form(self):
        self.typed("privmsg burn #chan hello  world")
        self.assertEqual(
            self.sent(),
            ["quote " + sent_lines.privmsg_line("burn #chan hello  world")],
        )

    def test_an_upper_case_verb_is_normalised_and_its_arguments_are_not(self):
        self.typed("ROOMS")
        self.typed("LEAVE #Chat")
        self.assertEqual(
            self.sent(), ["quote MIMID rooms", "quote MIMID leave #Chat"]
        )

    def test_every_common_verb_is_sent_in_every_form(self):
        """Not only the examples: a stale table entry cannot hide."""
        for name in sorted(self.mimi.MIMI_COMMANDS):
            for prefix, build in (
                ("", sent_lines.mimid_line),
                ("squery ", sent_lines.squery_line),
                ("privmsg ", sent_lines.privmsg_line),
            ):
                del hexchat.commands[:]
                self.typed(prefix + name + " x y")
                # `help` is both a service verb and the pack's own local
                # help, and in the default form the local one wins:
                # `/mimi help rooms` must not ask the service about a
                # verb the installed table already describes. Naming a
                # form says to send it, so those two still go out.
                if name == "help" and not prefix:
                    self.assertEqual(self.sent(), [], "local /mimi help <verb>")
                    continue
                self.assertEqual(
                    self.sent(), ["quote " + build(name + " x y")], name
                )


class RefusedLocally(PackTestCase):
    def test_bare_and_help_send_nothing(self):
        self.typed("")
        self.typed("help rooms")
        self.typed("help nosuchverb")
        self.assertEqual(self.sent(), [])
        self.assertTrue(hexchat.printed)

    def test_bare_help_is_the_services_own_help(self):
        self.typed("help")
        self.assertEqual(self.sent(), ["quote MIMID help"])

    def test_naming_a_form_sends_help_rather_than_answering_locally(self):
        self.typed("squery help rooms")
        self.typed("privmsg help rooms")
        self.assertEqual(
            self.sent(),
            [
                "quote " + sent_lines.squery_line("help rooms"),
                "quote " + sent_lines.privmsg_line("help rooms"),
            ],
        )

    def test_an_unknown_or_excluded_verb_sends_nothing(self):
        for verb in ("nosuchverb",) + EXCLUDED_VERBS:
            del hexchat.commands[:]
            self.typed(verb + " x")
            self.assertEqual(self.sent(), [], verb)

    def test_cr_lf_and_nul_send_nothing(self):
        for bad in ("rooms\r", "rooms\n", "rooms\x00", "rooms\r\nQUIT"):
            del hexchat.commands[:]
            self.typed(bad)
            self.assertEqual(self.sent(), [], repr(bad))

    def test_a_form_with_no_verb_sends_nothing(self):
        for text in ("squery", "privmsg", "squery   ", "privmsg   "):
            del hexchat.commands[:]
            self.typed(text)
            self.assertEqual(self.sent(), [], text)

    def test_the_callback_always_eats_the_command(self):
        for text in ("", "rooms", "nosuchverb", "rooms\r", "squery rooms"):
            self.assertEqual(self.typed(text), hexchat.EAT_ALL, text)


def notice_words(source, target, text):
    """A server NOTICE as HexChat's Python wrapper presents one.

    create_wordlist drops C's dummy index and stops at the last
    non-empty entry, so word[0] is the prefix, word[1] the command,
    word[2] the target and word_eol[3] the trailing text.
    """
    words = [":" + source, "NOTICE", target, ":" + text]
    word_eol = [" ".join(words[index:]) for index in range(len(words))]
    return words, word_eol


class ServiceNotices(PackTestCase):
    def setUp(self):
        super().setUp()
        self.front = hexchat.ListItem("#chat", 2, NETWORK, SERVER)
        self.query = hexchat.ListItem("bob", 3, NETWORK, SERVER)
        self.server_tab = hexchat.ListItem(NETWORK, 1, NETWORK, SERVER)
        self.other_server = hexchat.ListItem("other", 1, "other", "other.invalid")
        hexchat.channels.extend(
            [self.front, self.query, self.server_tab, self.other_server]
        )

    def deliver(self, source, target, text):
        words, word_eol = notice_words(source, target, text)
        return self.notice(words, word_eol, None)

    def test_a_service_notice_goes_once_to_this_networks_server_tab(self):
        result = self.deliver("*mimid!mimid@mimid.invalid", "alice", "two  spaces")
        self.assertEqual(result, hexchat.EAT_HEXCHAT)
        self.assertEqual(self.server_tab.context.printed, ["*mimid\ttwo  spaces"])
        self.assertEqual(self.front.context.printed, [])
        self.assertEqual(self.query.context.printed, [])
        self.assertEqual(self.other_server.context.printed, [])
        self.assertEqual(hexchat.printed, [])

    def test_a_bare_nick_mask_is_the_service_too(self):
        self.deliver("*mimid", "alice", "one")
        self.assertEqual(self.server_tab.context.printed, ["*mimid\tone"])

    def test_another_nick_is_left_alone(self):
        result = self.deliver("bob!bob@a.example", "alice", "hello")
        self.assertEqual(result, hexchat.EAT_NONE)
        self.assertEqual(self.server_tab.context.printed, [])

    def test_a_ctcp_framed_reply_is_left_alone(self):
        result = self.deliver("*mimid", "alice", "\x01VERSION 1\x01")
        self.assertEqual(result, hexchat.EAT_NONE)
        self.assertEqual(self.server_tab.context.printed, [])

    def test_a_one_word_answer_and_a_short_line_do_not_raise(self):
        self.deliver("*mimid", "alice", "ok")
        self.assertEqual(self.server_tab.context.printed, ["*mimid\tok"])
        for words in ([":*mimid"], [":*mimid", "NOTICE"], [":*mimid", "NOTICE", "a"]):
            word_eol = [" ".join(words[index:]) for index in range(len(words))]
            self.assertEqual(self.notice(words, word_eol, None), hexchat.EAT_NONE)

    def test_with_no_server_tab_the_reply_is_not_dropped(self):
        del hexchat.channels[:]
        hexchat.channels.append(self.front)
        result = self.deliver("*mimid", "alice", "fallback")
        self.assertEqual(result, hexchat.EAT_HEXCHAT)
        self.assertEqual(hexchat.printed, ["*mimid\tfallback"])
        self.assertEqual(self.front.context.printed, [])

    def test_the_reply_extractor_agrees_with_the_shared_harness(self):
        raw = "@time=2026-12-30T00:00:00Z :*mimid!m@h NOTICE alice :two  spaces"
        self.assertEqual(sent_lines.service_reply_texts([raw]), ["two  spaces"])


class Source(unittest.TestCase):
    def test_the_script_evaluates_nothing(self):
        text = (HEXCHAT_DIR / "mimi.py").read_text(encoding="utf-8")
        self.assertNotIn("eval(", text)
        self.assertNotIn("exec(", text)
        self.assertNotIn("/exec", text)

    def test_find_context_is_not_reachable_at_all(self):
        """The stub defines no find_context, so a call would raise.

        Grepping the source would not do: the script's own comment says
        why `find_context(server=network)` is wrong, and saying so is not
        calling it. Every test above loads and drives the real script
        against this stub, so a call would have failed there.
        """
        self.assertFalse(hasattr(hexchat, "find_context"))

    def test_the_readme_offers_no_ready_made_excluded_command(self):
        readme = (HEXCHAT_DIR / "README.md").read_text(encoding="utf-8")
        for excluded in EXCLUDED_VERBS:
            self.assertNotIn("/mimi " + excluded, readme, excluded)
            self.assertNotIn("/quote MIMID " + excluded, readme, excluded)
            self.assertNotIn("/msg *mimid " + excluded, readme, excluded)


if __name__ == "__main__":
    unittest.main(verbosity=2)
