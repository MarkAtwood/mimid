"""Offline tests for the real WeeChat MIMI pack.

Run directly with ``python3 clients/irc/weechat/tests/test_mimi.py`` or
through the ``weechat_pack`` Rust test.  The script is copied beside the
generated table into a temporary directory, exactly as a user installs it,
then loaded against the stub ``weechat`` module in this directory.  Nothing
here needs a network, a WeeChat binary, or a particular working directory.
"""

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parent
WEECHAT_DIR = TESTS_DIR.parent
HARNESS_DIR = WEECHAT_DIR.parent / "harness"

sys.path.insert(0, str(TESTS_DIR))
sys.path.insert(0, str(HARNESS_DIR))

import sent_lines  # noqa: E402
import weechat  # noqa: E402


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


def load_python_file(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load %s" % path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MimiPackTest(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        install = Path(self.tempdir.name)
        for name in ("mimi.py", "mimi_commands.py"):
            shutil.copyfile(WEECHAT_DIR / name, install / name)
        weechat.reset()
        self.mimi = load_python_file(install / "mimi.py", "mimi_under_test")
        self.generated = load_python_file(
            install / "mimi_commands.py", "mimi_commands_under_test"
        )
        weechat.reset()

    def tearDown(self):
        self.tempdir.cleanup()

    def callback(self, registry, name):
        """Resolve WeeChat's callback-name string against the real script."""
        callback = registry[name]["callback"]
        if isinstance(callback, str):
            return getattr(self.mimi, callback)
        return callback

    def run_mimi(self, args):
        callback = self.callback(weechat.commands, "mimi")
        weechat.buffers["buffer"] = {"localvar_server": "mimi"}
        return callback("", "buffer", args)

    def assert_nothing_sent(self, verb):
        weechat.reset()
        self.assertEqual(self.run_mimi(verb), weechat.WEECHAT_RC_OK)
        sent_lines.assert_sent_lines(weechat.sent, [])
        self.assertTrue(
            any("nothing was sent" in message for _, message in weechat.printed),
            "%r was refused without a local explanation" % verb,
        )

    def test_install_loads_generated_table_and_registers_hooks(self):
        self.assertEqual(self.mimi.MIMI_COMMANDS, self.generated.MIMI_COMMANDS)
        self.assertEqual(self.mimi.MIMI_COMMANDS["leave"]["usage"], "leave <room>")
        self.assertIn("mimi", weechat.commands)
        self.assertIn("mimi_verbs", weechat.completions)
        self.assertIn("irc_in2_notice", weechat.modifiers)
        self.assertEqual(
            weechat.commands["mimi"]["completion"],
            "%(mimi_verbs)",
        )
        self.assertTrue(
            any(item["name"] == "mimi" for item in weechat.registrations),
            "the script did not register itself",
        )

    def test_autoload_symlink_loads_the_table_beside_the_real_script(self):
        root = Path(self.tempdir.name)
        real = root / "python"
        autoload = root / "autoload"
        real.mkdir()
        autoload.mkdir()
        for name in ("mimi.py", "mimi_commands.py"):
            shutil.copyfile(WEECHAT_DIR / name, real / name)
        (autoload / "mimi.py").symlink_to(real / "mimi.py")
        module = load_python_file(
            autoload / "mimi.py", "mimi_autoload_symlink_under_test"
        )
        self.assertEqual(module.MIMI_COMMANDS, self.generated.MIMI_COMMANDS)
        cases = (
            ("leave #chat", "leave #chat"),
            ("unplug #chat", "unplug #chat"),
            ("verify bob code 12345", "verify bob code 12345"),
            ("rooms", "rooms"),
            ("plug #chat", "plug #chat"),
            ("ban #chat bob 7d spamming links", "ban #chat bob 7d spamming links"),
        )
        for args, command in cases:
            with self.subTest(command=command):
                weechat.reset()
                self.assertEqual(self.run_mimi(args), weechat.WEECHAT_RC_OK)
                sent_lines.assert_sent_lines(
                    weechat.sent, [sent_lines.mimid_line(command)]
                )
                self.assertEqual(weechat.sent_servers, ["mimi"])
                self.assertEqual(
                    weechat.command_calls[-1][1],
                    "/quote -server mimi MIMID " + command,
                )

    def test_bare_mimi_shows_usage_without_sending(self):
        self.assertEqual(self.run_mimi("   "), weechat.WEECHAT_RC_OK)
        sent_lines.assert_sent_lines(weechat.sent, [])
        text = "\n".join(message for _, message in weechat.printed)
        self.assertIn("usage: /mimi <verb> [args]", text)
        self.assertIn("leave", text)
        self.assertIn("SQUERY", text.upper())

    def test_unknown_secret_media_operator_and_transport_verbs_are_refused(self):
        for verb in (
            "not-a-verb",
            "password add laptop",
            "passwords",
            "media-secret call",
            "call #chat https://call.example",
            "start-call #chat",
            "call-signal call offer sdp",
            "rekey call",
            "users",
            "dcc #chat msgid",
            "xdcc list",
        ):
            with self.subTest(verb=verb):
                self.assert_nothing_sent(verb)

    def test_excluded_verbs_are_absent_from_table_and_completion(self):
        for name in EXCLUDED_VERBS:
            self.assertNotIn(name, self.mimi.MIMI_COMMANDS)
        weechat.reset()
        callback = self.callback(weechat.completions, "mimi_verbs")
        self.assertEqual(
            callback("", "mimi_verbs", "buffer", "completion"),
            weechat.WEECHAT_RC_OK,
        )
        words = [word for _, word, _, _ in weechat.completion_words]
        self.assertIn("leave", words)
        self.assertIn("rooms", words)
        for name in EXCLUDED_VERBS:
            self.assertNotIn(name, words)

    def test_one_irc_line_is_required(self):
        for command in ("rooms\r\nQUIT", "rooms\r\n", "rooms\n", "rooms\x00"):
            with self.subTest(command=command):
                self.assert_nothing_sent(command)

    def test_service_notice_extraction_and_server_buffer_routing(self):
        lines = [
            "@time=2026-12-18T00:00:00.000Z :*mimid!mimid@mimid.invalid "
            "NOTICE alice :rooms: #one",
            ":*mimid NOTICE alice :second answer",
            ":*mimid!mimid@example.test NOTICE alice :third answer",
            ":bob!u@example.test NOTICE alice :ordinary notice",
        ]
        self.assertEqual(
            sent_lines.service_reply_texts(lines),
            ["rooms: #one", "second answer", "third answer"],
        )

        callback = self.callback(weechat.modifiers, "irc_in2_notice")
        for line, text in zip(lines[:3], ("rooms: #one", "second answer", "third answer")):
            with self.subTest(line=line):
                weechat.reset()
                self.assertEqual(callback("", "irc_in2_notice", "mimi", line), "")
                self.assertEqual(weechat.printed, [("server.mimi", "*mimid\t" + text)])
        weechat.reset()
        self.assertEqual(
            callback("", "irc_in2_notice", "mimi", lines[3]),
            lines[3],
            "an ordinary NOTICE must keep its meaning",
        )
        self.assertEqual(weechat.printed, [])

    def test_ctcp_service_reply_is_not_rewritten_or_dropped(self):
        line = ":*mimid!mimid@mimid.invalid NOTICE alice :\x01ROOMS answer\x01"
        callback = self.callback(weechat.modifiers, "irc_in2_notice")
        weechat.reset()
        self.assertEqual(callback("", "irc_in2_notice", "mimi", line), line)
        self.assertEqual(weechat.printed, [])

    def test_single_word_service_reply_without_colon_is_routed(self):
        line = ":*mimid!mimid@mimid.invalid NOTICE alice OK"
        callback = self.callback(weechat.modifiers, "irc_in2_notice")
        weechat.reset()
        self.assertEqual(callback("", "irc_in2_notice", "mimi", line), "")
        self.assertEqual(weechat.printed, [("server.mimi", "*mimid\tOK")])


if __name__ == "__main__":
    unittest.main(verbosity=2)