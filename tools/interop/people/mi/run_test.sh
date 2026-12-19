#!/usr/bin/env bash
# Offline test of build_corpus.py's per-list cap (bead mimid-hehk.37): a
# mailing list that reaches its share of the lists cap ends only that list;
# the next list is still fetched. The IMAP class is a fake and the source's
# cap is lowered, so nothing leaves this machine and no large files are made.
#
# Usage: tools/interop/people/mi/run_test.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BUILD_CORPUS=${BUILD_CORPUS:-$HERE/build_corpus.py}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

python3 -B - "$BUILD_CORPUS" "$T" <<'PY'
import importlib.util
import os
from pathlib import Path
import sys

script, tmp = sys.argv[1:3]
spec = importlib.util.spec_from_file_location("build_corpus_under_test", script)
corpus = importlib.util.module_from_spec(spec)
spec.loader.exec_module(corpus)


def check(ok, message):
    if not ok:
        raise SystemExit(f"FAIL: {message}")


def message(subject, body):
    return (
        "From: Alice <alice@example.com>\r\n"
        "Date: Fri, 18 Dec 2026 12:00:00 +0000\r\n"
        f"Subject: {subject}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{body}\r\n"
    ).encode()


# mimi's message is over its 2 KiB share; mls's fits comfortably.
messages = {
    "Shared Folders/mimi": (1, message("first", "x" * 3000)),
    "Shared Folders/mls": (2, message("second", "short")),
}


class FakeIMAP:
    def __init__(self):
        self.folder = None
        self.logged_out = False

    def login(self, user, password):
        return "OK", [b"logged in"]

    def select(self, folder, readonly=False):
        self.folder = folder.strip('"')
        return "OK", [b"1"]

    def response(self, code):
        assert code == "UIDVALIDITY"
        return "OK", [b"42"]

    def uid(self, command, *args):
        uid, raw = messages[self.folder]
        if command == "SEARCH":
            return "OK", [str(uid).encode()]
        if command == "FETCH":
            prefix = f"{uid} (UID {uid} BODY[] {{{len(raw)}}})".encode()
            return "OK", [(prefix, raw), b")"]
        raise AssertionError(command)

    def logout(self):
        self.logged_out = True
        return "BYE", [b"logged out"]


fake = FakeIMAP()
corpus.imaplib.IMAP4_SSL = lambda host, port: fake
corpus.SOURCE_CAPS["lists"] = 4096
os.environ["IETF_IMAP_PASSWORD"] = "offline-test"
out = Path(tmp, "out")
state = {}
report = corpus.Report()
corpus.build_lists(str(out), state, report)

check("lists: mimi reached its cap at UID 1" in report.lines,
      "the first list did not stop at its cap")
check(any(line.startswith("lists: mls: 1 new messages") for line in report.lines),
      "the second list was not fetched after the first reached its cap")
check(state.get("imap", {}).get("mls", {}).get("last_uid") == 2,
      "the second list's UID was not saved")
mls_files = list((out / "corpus" / "lists" / "mls").rglob("*.txt"))
check(len(mls_files) == 1 and "short" in mls_files[0].read_text(),
      "the second list's message was not written")
check(not list((out / "corpus" / "lists" / "mimi").rglob("*.txt")),
      "the list at its cap still wrote a message")
check(fake.logged_out, "the IMAP connection was not closed")
PY
echo "PASS"
