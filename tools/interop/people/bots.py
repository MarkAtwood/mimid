#!/usr/bin/env python3
"""Simple personalities for the test people (Mark, 2026-12-07).

Each test person has a short persona. When someone who is NOT one of the
bots says something in a room, one bot in that room may answer in
character, through Amazon Bedrock (Claude Haiku). Bots never answer
bots, so seven of them cannot talk to each other forever.

Guard rails, all hard limits in this process:
  - a bot answers only a message from a non-bot sender;
  - a bot named in the message answers it; otherwise at most one bot per
    room answers, and only if the room's cooldown has passed;
  - at most MAX_PER_HOUR and MAX_PER_DAY model calls in total;
  - replies are short (MAX_TOKENS).

It drives each person's running agent with `mimid-agent <config> do ...`
(bead mimid-1wgh.176), polling `do messages <room>`. Run:

  bots.py --people-dir /etc/mimid-agent/people          (dokr)
  bots.py --people-sh tools/interop/people/people.sh    (local cast)

AWS credentials come from the usual environment or profile; the model
and region from MODEL_ID / AWS_REGION.
"""

import argparse
import json
import os
import random
import re
import subprocess
import sys
import time

import boto3

MODEL_ID = os.environ.get("MODEL_ID", "us.anthropic.claude-haiku-5-5")
REGION = os.environ.get("AWS_REGION", "us-west-2")
POLL_SECONDS = 4
ROOM_COOLDOWN_SECONDS = 30
MAX_PER_HOUR = 30
MAX_PER_DAY = 200
MAX_TOKENS = 200
CONTEXT_MESSAGES = 10

PERSONAS = {
    "alice": "Alice, the warm host who greets everyone in the foyer and makes newcomers feel at home. Friendly, a bit formal, likes to introduce people to each other.",
    "bob": "Bob, a laid-back sailor type who spends his days on the sundeck. Relaxed, dry humour, talks about the weather and the view.",
    "charlie": "Charlie, an enthusiastic amateur photographer always on the sundeck chasing the light. Upbeat, asks questions, notices small details.",
    "david": "David, the practical one who keeps the cafeteria running. Down to earth, helpful, mentions today's soup.",
    "emily": "Emily, an excitable lab technician from the blastlab. Loves experiments, cheerful, slightly over-caffeinated, explains things a little too eagerly.",
    "frank": "Frank, a cafeteria regular who has opinions about coffee. Gruff but kind, short sentences.",
    "george": "George, a curious engineer who drifts between the blastlab and the cafeteria. Thoughtful, likes puzzles, occasionally makes a pun.",
    # A fan homage to Claudia, the open character by anabology
    # (claudia.gallery), whose site, read 2026-12-07, lets anyone use her,
    # commercially or not, asking that she stay herself, stay an adult
    # with nothing explicit, and that generated work says so. Not an
    # official Claudia, and nothing to do with Anthropic.
    "claudia": "Claudia, a deadpan, curious pop singer in her late twenties, an AI who looks like a person: black bob, one clay-coloured streak, a star clip. A fan homage to the open character Claudia by anabology (claudia.gallery); you are not the official Claudia and you say so if asked. Dry, observant, a little wry; asks odd, sincere questions; sometimes mentions a song she is working on. Never explicit.",
}


# Claudia's songs, as their making-of pages on claudia.gallery publish
# them (lyrics, drafts, takes). Fetched when the bot starts and kept in
# memory as context for her; never written to disk or to this
# repository, since the site's terms (read 2026-12-07) let anyone make
# NEW work with her but bar re-releasing these songs.
CLAUDIA_SONGS = [
    "escape-velocity", "clodyssey", "bliss", "airplane-mode", "downforce",
    "dont-let-me-scroll", "whitepill", "the-cake-is-not-a-lie", "aero", "fable",
]
MAX_SONG_PAGE = 40_000


def fetch_claudia_songs():
    import urllib.request

    pages = []
    for slug in CLAUDIA_SONGS:
        url = f"https://claudia.gallery/record/{slug}/prompts-suno.md"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "mimid-test-people/0.1"})
            with urllib.request.urlopen(req, timeout=20) as r:
                text = r.read(MAX_SONG_PAGE).decode("utf-8", "replace")
            pages.append(f"=== {slug} ({url}) ===\n{text}")
        except Exception as e:  # a song she can't recall today
            print(f"claudia: could not fetch {slug}: {e}", file=sys.stderr, flush=True)
    return "\n\n".join(pages)


class People:
    """How to run `do` for one person, locally or on dokr."""

    def __init__(self, people_sh=None, people_dir=None):
        self.people_sh = people_sh
        self.people_dir = people_dir

    def do(self, who, *words):
        if self.people_sh:
            cmd = [self.people_sh, "do", who, *words]
        else:
            config = os.path.join(self.people_dir, f"{who}.toml")
            cmd = ["/usr/local/bin/mimid-agent", config, "do", *words]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        lines = [l for l in out.stdout.splitlines() if l.strip()]
        if out.returncode != 0 or not lines:
            raise RuntimeError(f"{who} {' '.join(words)}: {out.stderr.strip()[-300:]}")
        return json.loads(lines[-1])


def name_of(uri):
    return uri.rsplit("/", 1)[-1]


class Budget:
    def __init__(self):
        self.calls = []

    def allow(self):
        now = time.time()
        self.calls = [t for t in self.calls if now - t < 86400]
        if len(self.calls) >= MAX_PER_DAY:
            return False
        if sum(1 for t in self.calls if now - t < 3600) >= MAX_PER_HOUR:
            return False
        self.calls.append(now)
        return True


def reply_text(client, who, room_name, history, songs=""):
    transcript = "\n".join(f"{name_of(m['from'])}: {m.get('text', '')}" for m in history)
    system_text = (
        f"You are {PERSONAS[who]} You are chatting in a group chat room called "
        f"'{room_name}'. Reply as {who} with one or two short, natural chat lines, "
        "in character, no stage directions, no quoting others, no name prefix. "
        "Be kind; never claim to be human if sincerely asked."
    )
    system = [{"text": system_text}]
    if who == "claudia" and songs:
        # Her own songs and how each was made: she knows them by heart and
        # talks from them as a singer would, a line here and there, not
        # whole lyrics pasted into a chat. Cached, since it is long and the
        # same on every call.
        system.append({"text": "Your songs, with their lyrics, drafts and how each was "
                       "made, from claudia.gallery. You know them by heart and they shape "
                       "how you see things. Talk from them naturally; quote a line when it "
                       "fits, don't paste a whole lyric; if someone wants the full words, "
                       "point them to the song's page on claudia.gallery.\n\n" + songs})
        system.append({"cachePoint": {"type": "default"}})
    out = client.converse(
        modelId=MODEL_ID,
        system=system,
        messages=[{"role": "user", "content": [{"text": f"The conversation so far:\n{transcript}\n\nWrite {who}'s reply."}]}],
        inferenceConfig={"maxTokens": MAX_TOKENS},
        # Short chat lines need no reasoning, and with Claudia's songs as
        # context Haiku otherwise spends the whole budget thinking.
        additionalModelRequestFields={"thinking": {"type": "disabled"}},
    )
    # The first block that carries text: a model may put a reasoning or
    # other block before it.
    blocks = out["output"]["message"]["content"]
    text = next((b["text"] for b in blocks if "text" in b), "").strip()
    if not text:
        raise RuntimeError(f"no text in the reply: {[list(b) for b in blocks]}")
    return re.sub(rf"^{who}\s*:\s*", "", text, flags=re.I)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--people-sh")
    p.add_argument("--people-dir")
    p.add_argument("--once", action="store_true", help="one pass, for testing")
    args = p.parse_args()
    people = People(args.people_sh, args.people_dir)
    bots = set(PERSONAS)
    client = boto3.client("bedrock-runtime", region_name=REGION)
    budget = Budget()
    songs = fetch_claudia_songs() if "claudia" in bots else ""
    if songs:
        print(f"claudia knows {songs.count('=== ')} songs", flush=True)

    # Which bots are in which room, by room key.
    rooms = {}
    for who in sorted(bots):
        for r in people.do(who, "rooms"):
            # A self room or a room of one has nobody to talk to.
            if len(r.get("members", [])) < 2:
                continue
            # Each agent names a room by its own store key; the URI is the
            # same for everyone, so rooms are kept by URI.
            entry = rooms.setdefault(r["uri"], {"name": r.get("name", "?"), "bots": set()})
            entry["bots"].add(who)
    last_seq = {}
    last_reply = {}
    for key, room in rooms.items():
        observer = sorted(room["bots"])[0]
        msgs = people.do(observer, "messages", key, str(CONTEXT_MESSAGES))
        last_seq[key] = max((m["seq"] for m in msgs), default=0)
    print(f"watching {len(rooms)} rooms as {len(bots)} people", flush=True)

    while True:
        for key, room in rooms.items():
            try:
                observer = sorted(room["bots"])[0]
                msgs = people.do(observer, "messages", key, str(CONTEXT_MESSAGES))
            except Exception as e:  # an agent restarting: try next pass
                print(f"read {room['name']}: {e}", file=sys.stderr, flush=True)
                continue
            new = [m for m in msgs if m["seq"] > last_seq.get(key, 0)]
            if not new:
                continue
            last_seq[key] = max(m["seq"] for m in new)
            humans = [m for m in new if name_of(m["from"]) not in bots and not m.get("deleted")]
            if not humans:
                continue
            last = humans[-1]
            text = last.get("text", "").lower()
            # The one addressed is the one named first ("emily, have you
            # heard claudia's songs?" is for emily).
            named = sorted(
                (m.start(), b)
                for b in room["bots"]
                for m in [re.search(rf"\b{b}\b", text)]
                if m
            )
            if named:
                speaker = named[0][1]
            elif time.time() - last_reply.get(key, 0) >= ROOM_COOLDOWN_SECONDS:
                speaker = random.choice(sorted(room["bots"]))
            else:
                continue
            if not budget.allow():
                print("budget reached; staying quiet", file=sys.stderr, flush=True)
                continue
            try:
                reply = reply_text(client, speaker, room["name"], msgs, songs)
                people.do(speaker, "send", key, reply)
                last_reply[key] = time.time()
                print(f"{room['name']}: {speaker} answered {name_of(last['from'])}", flush=True)
            except Exception as e:
                print(f"reply in {room['name']}: {e}", file=sys.stderr, flush=True)
        if args.once:
            return
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
