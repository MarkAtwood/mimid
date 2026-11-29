# Commit messages

What a commit message in this repository says, and what it must not. The
rules moved here from AGENTS.md on 2026-11-29, when Mark asked whether
the standing instructions had filled up with in-the-moment decisions
hardened into policy. They are long for the reason examples are long,
and examples belong in a document a writer consults rather than in
instructions every session loads. AGENTS.md keeps the rule and points
here.

The shape, which is not negotiable and stays in AGENTS.md: conventional
commits, subject at 72 characters, no `Co-Authored-By` or other
attribution line, and ask before committing except inside a review loop.

**A commit message says what the change does and what it costs.** From
the message review of 2026-11-26:

- **No history of the patch.** Never "an earlier version", "I built X
  before Y", "my first argument claimed", "which was the option I
  recommended". Record a rejected alternative as a property of the
  design — "not `MAX(room_event.fanout_seq)`, because retention deletes
  event rows" — never as a story about the author. If a sentence has an
  author in it, delete the author and see whether anything is left.
- **Stop at the last fact.** No closing aphorism, moral or announced
  lesson. The restatement hides in the final paragraph, which is why
  reading a message bottom-up finds it.
- **No preambles, no capitals for emphasis, no gate reports.** Do not
  announce a list; the items speak. Rewrite rather than SHOUT a word.
  Never "it is not only X": give X's reason. A test count is one line at
  most and never an argument, since it is true of every commit and dates
  at once.
- **Do not argue that the approach wins.** State what it does and what
  it costs. Two messages written as advocacy were reverted.
