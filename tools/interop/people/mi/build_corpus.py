#!/usr/bin/env python3
"""Build the text corpus Mi, the mimid guide, answers from.

    build_corpus.py OUT [--redactions FILE] [--report FILE] [--only SOURCE...]

OUT/corpus is what Mi may search and read; OUT/state holds this
builder's own bookkeeping (IMAP UIDs, GitHub cursors, raw issue JSON)
and is never shown to her. Nothing here is written to the repository:
the corpus is public text plus Mark's redacted notes, rebuilt by a daily
timer (mi-corpus.timer.example).

Sources, each under its own directory of OUT/corpus and its own byte cap
(SOURCE_CAPS), so the corpus stays bounded:

  mimid/       github.com/MarkAtwood/mimid at main, as published: text
               files only, no test fixtures, keys or binaries; the beads
               (public decisions) rendered one text file per issue.
  atwood/      Mark's published drafts, from their public GitHub repos.
  specs/       MIMI and MLS drafts and RFCs, the latest version of each,
               from a local spec directory (public IETF texts).
  notes/       Mark's research notes and reports, REDACTED: a file is
               copied only if the redactions file (a human review, kept
               outside the repository) says to include it, with its
               listed spans replaced. A file the review has not seen, or
               one changed since it, is left out, so a new note waits
               for review.
  wg-github/   the ietf-wg-mimi repositories and their issues and PRs
               with comments (GitHub API; incremental by `since`).
  lists/       the mimi and mls list archives from the IETF's public
               read-only IMAP (anonymous), 2023 on, incremental by UID:
               From name (no address), Date, Subject, body with quoted
               text trimmed. The anonymous login's password is by
               convention the reader's address; it is read from
               IETF_IMAP_PASSWORD and the lists are skipped without it.

Every source except specs/ is also scrubbed of e-mail addresses (other
than example and list addresses), private and tailnet IP addresses,
tailnet host names and token-shaped strings. Mailing lists and issues
are written by strangers: Mi's prompt treats the whole corpus as data.

The build is idempotent: a repository whose commit has not moved is not
fetched again, and the IMAP and issue fetches resume where they stopped.
"""

import argparse
import datetime as dt
import email
import email.header
import email.policy
import email.utils
import html
import imaplib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request

UA = "mimid-mi-corpus/0.1"
MB = 1 << 20

# Per-source byte caps. A source over its cap keeps its first files (in
# the order the builder walks them) and says so in the report.
SOURCE_CAPS = {
    "mimid": 40 * MB,
    "atwood": 4 * MB,
    "specs": 20 * MB,
    "notes": 2 * MB,
    "wg-github": 30 * MB,
    "lists": 30 * MB,
}
MAX_FILE = 400_000          # one file, after rendering
MAX_SPEC = 1_200_000        # one spec text (RFC 9420 is ~ 500 kB)
MAX_MAIL = 24_000           # one list message, after trimming

MIMID_REPO = "MarkAtwood/mimid"
ATWOOD_REPOS = [
    "MarkAtwood/ietf-mimi-calls",
    "MarkAtwood/ietf-mimi-catchup",
    "MarkAtwood/ietf-mimi-keepalive",
    "MarkAtwood/ietf-mimi-provider-auth",
]
WG_REPOS = [
    "ietf-wg-mimi/mimi-protocol",
    "ietf-wg-mimi/mimi-room-policy",
    "ietf-wg-mimi/draft-ietf-mimi-content",
    "ietf-wg-mimi/mimi-arch",
    "ietf-wg-mimi/draft-ietf-mimi-user-discovery-reqs",
]
LISTS = {"mimi": "Shared Folders/mimi", "mls": "Shared Folders/mls"}
LIST_SINCE = "01-Jan-2023"
IMAP_HOST = "imap.ietf.org"
IMAP_USER = "anonymous"

# Which local spec texts: MIMI and MLS drafts, MLS's RFCs, did:webvh.
SPEC_RE = re.compile(r"(mimi|mls|rfc9420|rfc9750|did-webvh)", re.I)

TEXT_EXT = {
    ".rs", ".md", ".toml", ".sql", ".py", ".sh", ".c", ".h", ".ts", ".js",
    ".cddl", ".txt", ".json", ".yml", ".yaml", ".xml", ".edn", ".service",
    ".example", ".html", ".css", ".abnf", ".mk",
}
TEXT_NAMES = {"README", "LICENSE", "NOTICE", "Makefile", "Cargo.toml", ".gitignore"}
# Paths never copied: fixtures (binary, keys, hostile inputs), lock files,
# anything that names secrets.
SKIP_PATH = re.compile(
    r"(^|/)(target|fixtures|\.private|\.git|node_modules)(/|$)"
    r"|\.(lock|key|pem|der|p12|pfx|crt|bin|hex|cbor|ed25519|out|png|jpg|svg|pdf)$"
    r"|(^|/)\.env|secret|credentials\.json|settings\.local\.json",
    re.I,
)
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")

# Scrubbing, everywhere but specs/.
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
EMAIL_OK = re.compile(r"@([a-z0-9.-]*\.)?(example(\.com|\.org|\.net)?|invalid|test|localhost|ietf\.org)$", re.I)
IP_PRIVATE = re.compile(
    r"\b(100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])|10|192\.168|172\.(1[6-9]|2\d|3[01]))(\.\d{1,3}){1,3}\b"
)
TAILNET = re.compile(r"\b[a-z0-9-]+(\.[a-z0-9-]+)*\.ts\.net\b", re.I)
TOKENISH = re.compile(
    r"\b(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}"
    r"|sk-ant-[A-Za-z0-9_-]{20,}|tskey-[A-Za-z0-9-]{10,}|xox[abp]-[A-Za-z0-9-]{10,})\b"
)
# The made-up addresses mimid's docs and tests use as examples.
IP_EXAMPLE_OK = {"10.0.0.1", "192.168.1.5", "192.168.1.10", "100.64.0.0", "100.64.1.2", "100.64.1.6", "100.64.1.9"}
HOST_EXAMPLE_OK = {"host.tailnet.ts.net", "pixel-8.tailnet.ts.net", "router.ts.net"}


def scrub(text, counts=None):
    def sub(rx, kind, ok=None):
        nonlocal text

        def repl(m):
            if ok and ok(m.group(0)):
                return m.group(0)
            if counts is not None:
                counts[kind] = counts.get(kind, 0) + 1
            return f"[{kind}]"

        text = rx.sub(repl, text)

    sub(TOKENISH, "token")
    sub(EMAIL, "email", lambda s: bool(EMAIL_OK.search(s)))
    sub(IP_PRIVATE, "ip", lambda s: s in IP_EXAMPLE_OK)
    sub(TAILNET, "host", lambda s: s.lower() in HOST_EXAMPLE_OK)
    return text


def log(*a):
    print(*a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- GitHub

def gh_token():
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok:
        return tok
    if shutil.which("gh"):
        out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    return None  # unauthenticated: 60 requests an hour


class GitHub:
    def __init__(self):
        self.token = gh_token()

    def get(self, url, raw=False):
        if not url.startswith("http"):
            url = "https://api.github.com/" + url.lstrip("/")
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
        if self.token and url.startswith("https://api.github.com/"):
            req.add_header("Authorization", f"Bearer {self.token}")
        with urllib.request.urlopen(req, timeout=120) as r:
            body = r.read()
            link = r.headers.get("Link", "")
        if raw:
            return body
        nxt = re.search(r'<([^>]+)>;\s*rel="next"', link)
        return json.loads(body), (nxt.group(1) if nxt else None)

    def pages(self, url):
        out = []
        while url:
            data, url = self.get(url)
            out.extend(data)
        return out

    def head_sha(self, repo, branch="main"):
        data, _ = self.get(f"repos/{repo}/commits/{branch}")
        return data["sha"]

    def tarball(self, repo, sha):
        return self.get(f"https://codeload.github.com/{repo}/tar.gz/{sha}", raw=True)


def is_text_path(path):
    base = os.path.basename(path)
    ext = os.path.splitext(base)[1].lower()
    return ext in TEXT_EXT or base in TEXT_NAMES


def extract_repo(blob, dest, report, cap, render_beads=False):
    """Copy a repo tarball's text files into dest; returns bytes written."""
    total = 0
    beads = {}
    comments = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        for m in tf:
            if not m.isfile():
                continue
            path = m.name.split("/", 1)[1] if "/" in m.name else m.name
            if path.startswith(".beads/"):
                if render_beads and re.match(r"\.beads/issues/[^/]+\.json$", path):
                    beads[path] = json.load(tf.extractfile(m))
                elif render_beads and path.startswith(".beads/comments/") and m.size < 2 * MB:
                    comments[path] = tf.extractfile(m).read().decode("utf-8", "replace")
                continue
            if SKIP_PATH.search(path):
                report.excluded.append((path, "path rule (fixtures, keys, binaries, lock files, secrets)"))
                continue
            if not is_text_path(path):
                report.excluded.append((path, "not a text file type"))
                continue
            data = tf.extractfile(m).read()
            if b"\0" in data:
                report.excluded.append((path, "binary"))
                continue
            text = data.decode("utf-8", "replace")
            if PRIVATE_KEY.search(text):
                report.excluded.append((path, "contains a private key"))
                continue
            counts = {}
            text = scrub(text[:MAX_FILE], counts)
            if counts:
                report.scrubbed.append((os.path.basename(dest), path, counts))
            if total + len(text) > cap:
                report.excluded.append((path, "source byte cap reached"))
                continue
            write(os.path.join(dest, path), text)
            total += len(text)
    if render_beads:
        total += render_bead_files(beads, comments, os.path.join(dest, "beads"), report, cap - total)
    return total


BEAD_FIELDS = ["description", "design", "acceptance_criteria", "notes"]


def render_bead_files(beads, comments, dest, report, cap):
    total = 0
    by_id = {}
    for path, text in comments.items():
        by_id.setdefault(os.path.basename(path).split(".json")[0], []).append(text)
    for _, b in sorted(beads.items()):
        lines = [
            f"bead {b.get('id')}: {b.get('title', '')}",
            f"type: {b.get('issue_type', '')}  status: {b.get('status', '')}  priority: {b.get('priority', '')}",
        ]
        if b.get("labels"):
            labels = b["labels"]
            lines.append("labels: " + (", ".join(labels) if isinstance(labels, list) else str(labels)))
        lines.append(f"created: {str(b.get('created_at', ''))[:10]}  closed: {str(b.get('closed_at') or '')[:10]}")
        for dep in b.get("dependencies") or []:
            if isinstance(dep, dict) and dep.get("type") == "parent-child":
                lines.append(f"parent: {dep.get('depends_on_id')}")
        for f in BEAD_FIELDS:
            if b.get(f):
                lines += ["", f"## {f}", str(b[f])]
        if b.get("close_reason"):
            lines += ["", "## close reason", str(b["close_reason"])]
        for c in by_id.get(b.get("id"), []):
            for row in c.splitlines():
                try:
                    cj = json.loads(row)
                except ValueError:
                    continue
                lines += ["", f"## comment ({cj.get('author', '?')}, {str(cj.get('created_at', ''))[:10]})",
                          str(cj.get("text", ""))]
        text = scrub("\n".join(lines)[:MAX_FILE] + "\n")
        if total + len(text) > cap:
            report.excluded.append((f".beads/issues/{b.get('id')}", "source byte cap reached"))
            continue
        write(os.path.join(dest, f"{b.get('id')}.txt"), text)
        total += len(text)
    return total


# ----------------------------------------------------------------- files

def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def swap_in(new_dir, final_dir):
    """Replace final_dir by new_dir (two renames and a cleanup)."""
    old = final_dir + ".old"
    shutil.rmtree(old, ignore_errors=True)
    if os.path.exists(final_dir):
        os.rename(final_dir, old)
    os.rename(new_dir, final_dir)
    shutil.rmtree(old, ignore_errors=True)


def fresh(d):
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    return d


def dir_stats(d):
    files = size = 0
    for root, _, names in os.walk(d):
        for n in names:
            files += 1
            size += os.path.getsize(os.path.join(root, n))
    return files, size


class Report:
    def __init__(self):
        self.excluded = []      # (path, reason)
        self.scrubbed = []      # (source, path, {kind: n})
        self.notes = []         # (path, action, reason, [(line, kind, note)])
        self.lines = []

    def say(self, s):
        log(s)
        self.lines.append(s)


# --------------------------------------------------------------- sources

def build_repo_source(name, repos, out, state, gh, report, render_beads=False):
    corpus = os.path.join(out, "corpus", name, "repos") if name == "wg-github" else os.path.join(out, "corpus", name)
    shas = state.setdefault("shas", {})
    wanted = {r: gh.head_sha(r) for r in repos}
    if all(shas.get(r) == s for r, s in wanted.items()) and os.path.isdir(corpus):
        report.say(f"{name}: unchanged")
        return
    tmp = fresh(corpus + ".new")
    total = 0
    for repo in repos:
        dest = tmp if len(repos) == 1 else os.path.join(tmp, repo.split("/")[1])
        total += extract_repo(gh.tarball(repo, wanted[repo]), dest, report, SOURCE_CAPS[name] - total,
                              render_beads=render_beads)
        report.say(f"{name}: {repo} at {wanted[repo][:12]}")
    swap_in(tmp, corpus)
    shas.update(wanted)


def build_specs(out, specs_dir, report):
    corpus = os.path.join(out, "corpus", "specs")
    if not os.path.isdir(specs_dir):
        report.say(f"specs: {specs_dir} missing; keeping the previous copy")
        return
    latest = {}
    for n in os.listdir(specs_dir):
        if not n.endswith((".txt", ".md")) or not SPEC_RE.search(n):
            continue
        m = re.match(r"(.+?)-(\d\d)\.txt$", n)
        stem, ver = (m.group(1), int(m.group(2))) if m else (n, 0)
        if stem not in latest or latest[stem][0] < ver:
            latest[stem] = (ver, n)
    tmp = fresh(corpus + ".new")
    total = 0
    for _, n in sorted(latest.values(), key=lambda v: v[1]):
        with open(os.path.join(specs_dir, n), encoding="utf-8", errors="replace") as f:
            text = f.read()[:MAX_SPEC]
        if total + len(text) > SOURCE_CAPS["specs"]:
            report.excluded.append((f"specs/{n}", "source byte cap reached"))
            continue
        write(os.path.join(tmp, n), text)
        total += len(text)
    swap_in(tmp, corpus)
    report.say(f"specs: {len(latest)} texts (latest version of each) from {specs_dir}")


def build_notes(out, notes_root, redactions_file, report):
    """Mark's notes, copied only as the human review says."""
    corpus = os.path.join(out, "corpus", "notes")
    if not redactions_file or not os.path.exists(redactions_file):
        report.say("notes: no redactions file; notes left out (fail closed)")
        shutil.rmtree(corpus, ignore_errors=True)
        return
    with open(redactions_file) as f:
        review = json.load(f)["files"]
    tmp = fresh(corpus + ".new")
    for sub in ("research_notes", "reports"):
        for dirpath, _, names in os.walk(os.path.join(notes_root, sub)):
            for n in sorted(names):
                full = os.path.join(dirpath, n)
                rel = os.path.relpath(full, notes_root)
                entry = review.get(rel)
                if entry is None:
                    report.notes.append((rel, "exclude", "not yet reviewed", []))
                    continue
                if entry["action"] != "include":
                    report.notes.append((rel, "exclude", entry.get("reason", ""), []))
                    continue
                with open(full, encoding="utf-8", errors="replace") as f:
                    lines = f.read().split("\n")
                done = []
                for r in entry.get("redactions", []):
                    i = r["line"] - 1
                    if not (0 <= i < len(lines) and r["text"] in lines[i]):
                        # The note changed since the review: leave it out
                        # rather than guess where the span went.
                        done = None
                        break
                    lines[i] = lines[i].replace(r["text"], f"[redacted: {r['kind']}]")
                    done.append((r["line"], r["kind"], r.get("note", "")))
                if done is None:
                    report.notes.append((rel, "exclude", "changed since review (a listed span no longer matches)", []))
                    continue
                counts = {}
                text = scrub("\n".join(lines), counts)
                for kind, k in counts.items():
                    done.append((0, kind, f"{k} automatic {kind} scrub(s)"))
                write(os.path.join(tmp, rel), text)
                report.notes.append((rel, "include", entry.get("reason", ""), done))
    swap_in(tmp, corpus)


def build_wg_issues(out, state, gh, report):
    """Issues and PRs with comments, one text file each, incrementally."""
    raw_dir = os.path.join(out, "state", "github")
    os.makedirs(raw_dir, exist_ok=True)
    cursors = state.setdefault("issue_since", {})
    for repo in WG_REPOS:
        short = repo.split("/")[1]
        raw_path = os.path.join(raw_dir, f"{short}.json")
        raw = {"issues": {}, "comments": {}, "reviews": {}}
        if os.path.exists(raw_path):
            with open(raw_path) as f:
                raw = json.load(f)
        since = cursors.get(repo)
        started = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        q = f"&since={since}" if since else ""
        for it in gh.pages(f"repos/{repo}/issues?state=all&per_page=100{q}"):
            rec = {k: it.get(k) for k in ("number", "title", "state", "created_at", "closed_at", "body", "html_url")}
            rec.update(user=(it.get("user") or {}).get("login"), pr="pull_request" in it,
                       labels=[lab["name"] for lab in it.get("labels", [])])
            raw["issues"][str(it["number"])] = rec
        for c in gh.pages(f"repos/{repo}/issues/comments?per_page=100{q}"):
            raw["comments"][str(c["id"])] = {"n": c["issue_url"].rsplit("/", 1)[1],
                                             "user": (c.get("user") or {}).get("login"),
                                             "at": c.get("created_at"), "body": c.get("body")}
        for c in gh.pages(f"repos/{repo}/pulls/comments?per_page=100{q}"):
            raw["reviews"][str(c["id"])] = {"n": c["pull_request_url"].rsplit("/", 1)[1],
                                            "user": (c.get("user") or {}).get("login"),
                                            "at": c.get("created_at"), "body": c.get("body"), "path": c.get("path")}
        write(raw_path, json.dumps(raw))
        cursors[repo] = started
        # Render all of this repo's issues again: cheap, and it keeps the
        # files in step with the raw store.
        threads = {}
        for c in list(raw["comments"].values()) + list(raw["reviews"].values()):
            threads.setdefault(c["n"], []).append(c)
        dest = os.path.join(out, "corpus", "wg-github", "issues", short)
        tmp = fresh(dest + ".new")
        for n, it in raw["issues"].items():
            kind = "PR" if it["pr"] else "issue"
            lines = [
                f"{repo} {kind} #{n}: {it['title']}",
                f"state: {it['state']}  opened: {(it['created_at'] or '')[:10]} by {it['user']}"
                f"  closed: {(it['closed_at'] or '')[:10]}",
                f"url: {it['html_url']}",
            ]
            if it["labels"]:
                lines.append("labels: " + ", ".join(it["labels"]))
            lines += ["", (it["body"] or "").strip()]
            for c in sorted(threads.get(n, []), key=lambda c: c["at"] or ""):
                where = f" on {c['path']}" if c.get("path") else ""
                lines += ["", f"--- {c['user']} {(c['at'] or '')[:10]}{where}", (c["body"] or "").strip()]
            write(os.path.join(tmp, f"{int(n):04d}.txt"), scrub("\n".join(lines))[:MAX_FILE] + "\n")
        swap_in(tmp, dest)
        report.say(f"wg-github: {repo}: {len(raw['issues'])} issues/PRs, "
                   f"{len(raw['comments']) + len(raw['reviews'])} comments")


# ------------------------------------------------------------------ mail

QUOTE_INTRO = re.compile(r"^(On .{0,200}wrote:|.{0,120}<[^>]*@[^>]*> wrote:|-----Original Message-----)\s*$")
FOOTER = re.compile(r"^_{20,}\s*$")


def decode_header(v):
    if not v:
        return ""
    try:
        return str(email.header.make_header(email.header.decode_header(str(v))))
    except Exception:
        return str(v)


def body_text(msg):
    part = None
    for want in ("text/plain", "text/html"):
        for p in msg.walk():
            if p.get_content_type() == want and not p.get_filename():
                part = p
                break
        if part is not None:
            break
    if part is None:
        return ""
    try:
        text = part.get_content()
    except Exception:
        text = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
    if part.get_content_type() == "text/html":
        text = re.sub(r"(?is)<(script|style).*?</\1>", "", text)
        text = html.unescape(re.sub(r"<[^>]+>", "", text))
    return text


def trim_mail(text):
    out = []
    for line in text.replace("\r\n", "\n").split("\n"):
        if FOOTER.match(line):
            break  # the list footer and anything after it
        if line.lstrip().startswith(">"):
            if out and out[-1] != "[...]":
                out.append("[...]")
            continue
        if QUOTE_INTRO.match(line.strip()):
            continue
        out.append(line.rstrip())
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()[:MAX_MAIL]


def slug(s, n=60):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:n] or "no-subject"


def build_lists(out, state, report):
    password = os.environ.get("IETF_IMAP_PASSWORD")
    if not password:
        report.say("lists: IETF_IMAP_PASSWORD unset; keeping the previous copy")
        return
    lstate = state.setdefault("imap", {})
    m = imaplib.IMAP4_SSL(IMAP_HOST, 993)
    m.login(IMAP_USER, password)
    try:
        for name, folder in LISTS.items():
            st = lstate.setdefault(name, {})
            typ, data = m.select(f'"{folder}"', readonly=True)
            if typ != "OK":
                report.say(f"lists: {folder}: {data}")
                continue
            validity = m.response("UIDVALIDITY")[1][0].decode()
            dest = os.path.join(out, "corpus", "lists", name)
            if st.get("uidvalidity") != validity:
                st.clear()
                st["uidvalidity"] = validity
                shutil.rmtree(dest, ignore_errors=True)
            last = int(st.get("last_uid", 0))
            typ, data = m.uid("SEARCH", None, "SINCE", LIST_SINCE)
            uids = [int(u) for u in data[0].split() if int(u) > last]
            size = dir_stats(dest)[1] if os.path.isdir(dest) else 0
            cap = SOURCE_CAPS["lists"] // len(LISTS)
            got = 0
            for i in range(0, len(uids), 50):
                batch = uids[i:i + 50]
                typ, data = m.uid("FETCH", ",".join(map(str, batch)), "(UID BODY.PEEK[])")
                for item in data:
                    if not isinstance(item, tuple):
                        continue
                    uid = int(re.search(rb"UID (\d+)", item[0]).group(1))
                    msg = email.message_from_bytes(item[1], policy=email.policy.default)
                    who = email.utils.parseaddr(decode_header(msg.get("From", "")))[0] or "(no name)"
                    subject = decode_header(msg.get("Subject", "")).replace("\n", " ")
                    try:
                        day = email.utils.parsedate_to_datetime(str(msg.get("Date"))).strftime("%Y-%m-%d")
                    except Exception:
                        day = "0000-00-00"
                    text = scrub(f"{name}@ietf.org list message\nFrom: {who}\nDate: {msg.get('Date', '')}\n"
                                 f"Subject: {subject}\n\n{trim_mail(body_text(msg))}\n")
                    if size + len(text) > cap:
                        report.say(f"lists: {name} reached its cap at UID {uid}")
                        return
                    write(os.path.join(dest, day[:4], f"{day}-{uid}-{slug(subject)}.txt"), text)
                    size += len(text)
                    got += 1
                    st["last_uid"] = max(int(st.get("last_uid", 0)), uid)
            report.say(f"lists: {name}: {got} new messages (to UID {st.get('last_uid')})")
    finally:
        m.logout()


# ------------------------------------------------------------------ main

def write_report(path, report, stats):
    lines = ["# Mi corpus review report", f"built {dt.datetime.now().isoformat(timespec='seconds')}", "",
             "## Per source"]
    for s, (files, size) in stats.items():
        lines.append(f"- {s}: {files} files, {size:,} bytes (cap {SOURCE_CAPS.get(s, 0):,})")
    lines += ["", "## Build log"] + [f"- {line}" for line in report.lines]
    lines += ["", "## Notes and reports (human-reviewed; every file)"]
    for rel, action, reason, done in report.notes:
        lines.append(f"- {action.upper()}: {rel} ({reason})")
        for line, kind, note in done or []:
            lines.append(f"    - redacted {'line %d' % line if line else 'file'}: {kind}: {note}")
    lines += ["", "## Automatic scrubs outside the notes (source/file: kinds)"]
    lines += [f"- {src}/{p}: {counts}" for src, p, counts in report.scrubbed]
    lines += ["", f"## Files left out of repository sources ({len(report.excluded)})"]
    reasons = {}
    for p, r in report.excluded:
        reasons.setdefault(r, []).append(p)
    for r, ps in reasons.items():
        lines += [f"### {r} ({len(ps)})"] + [f"- {p}" for p in ps]
    write(path, "\n".join(lines) + "\n")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("out")
    p.add_argument("--specs-dir", default=os.path.expanduser("~/PROJECT/IETF/specs"))
    p.add_argument("--notes-root", default=os.path.expanduser("~/PROJECT/IETF"),
                   help="the directory holding research_notes/ and reports/")
    p.add_argument("--redactions", help="the human review of the notes (JSON, outside the repository)")
    p.add_argument("--report", help="where to write the review report (default OUT/state/report.md)")
    p.add_argument("--only", nargs="*", choices=list(SOURCE_CAPS), help="build only these sources")
    args = p.parse_args()

    out = os.path.abspath(args.out)
    os.makedirs(os.path.join(out, "corpus"), exist_ok=True)
    os.makedirs(os.path.join(out, "state"), mode=0o700, exist_ok=True)
    state_path = os.path.join(out, "state", "builder.json")
    state = {}
    if os.path.exists(state_path):
        with open(state_path) as f:
            state = json.load(f)
    want = set(args.only or SOURCE_CAPS)
    report = Report()
    gh = GitHub()

    def wg():
        build_repo_source("wg-github", WG_REPOS, out, state, gh, report)
        build_wg_issues(out, state, gh, report)

    steps = [
        ("mimid", lambda: build_repo_source("mimid", [MIMID_REPO], out, state, gh, report, render_beads=True)),
        ("atwood", lambda: build_repo_source("atwood", ATWOOD_REPOS, out, state, gh, report)),
        ("specs", lambda: build_specs(out, args.specs_dir, report)),
        ("notes", lambda: build_notes(out, args.notes_root, args.redactions, report)),
        ("wg-github", wg),
        ("lists", lambda: build_lists(out, state, report)),
    ]
    failed = False
    for name, step in steps:
        if name not in want:
            continue
        try:
            step()
        except Exception as e:  # one source down must not stop the others
            failed = True
            report.say(f"{name}: FAILED: {type(e).__name__}: {e}")
        # Saved after every source, so an interrupted run resumes.
        write(state_path, json.dumps(state, indent=1))

    stats = {s: dir_stats(os.path.join(out, "corpus", s))
             for s in SOURCE_CAPS if os.path.isdir(os.path.join(out, "corpus", s))}
    write(os.path.join(out, "state", "stats.json"), json.dumps(stats, indent=1))
    write_report(args.report or os.path.join(out, "state", "report.md"), report, stats)
    for s, (files, size) in stats.items():
        log(f"{s}: {files} files, {size:,} bytes")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
