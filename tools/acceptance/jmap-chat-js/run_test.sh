#!/usr/bin/env bash
# Offline test of run.sh's clean-up (bead mimid-hehk.34): a WORK the caller
# names survives the run, only the files run.sh put there go, and a WORK
# run.sh made itself with mktemp is removed. git, npm, npx, cargo and the
# fixture binary are stubs on PATH, so no network, node or build is needed.
#
# Usage: tools/acceptance/jmap-chat-js/run_test.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

mkdir -p "$T/bin" "$T/target/debug/examples" "$T/tmp"
cat >"$T/bin/git" <<'STUB'
#!/usr/bin/env bash
# git -C <dir> rev-parse <rev> | git -C <dir> archive <rev>
case "$3" in
  rev-parse) echo 0000000 ;;
  archive) d=$(mktemp -d); tar -c -C "$d" .; rmdir "$d" ;;
esac
STUB
printf '#!/bin/sh\nexit 0\n' >"$T/bin/npm"
cp "$T/bin/npm" "$T/bin/npx"
cp "$T/bin/npm" "$T/bin/cargo"
# The fixture prints its line, then runs until its stdin closes.
printf '#!/bin/sh\necho {}\ncat >/dev/null\n' >"$T/target/debug/examples/acceptance_fixture"
chmod +x "$T/bin/"* "$T/target/debug/examples/acceptance_fixture"

run() {
  env -u KEEP PATH="$T/bin:$PATH" CARGO_TARGET_DIR="$T/target" TMPDIR="$T/tmp" \
    JMAP_CHAT_JS="$T" SKIP_BROWSER=1 "$@" "$HERE/run.sh" >"$T/log" 2>&1 ||
    { cat "$T/log" >&2; echo "FAIL: run.sh exited non-zero" >&2; exit 1; }
}

# A caller's WORK: its own file stays, run.sh's files go.
mkdir "$T/work"
echo mine >"$T/work/keep.txt"
run WORK="$T/work"
[ "$(cat "$T/work/keep.txt" 2>/dev/null)" = mine ] ||
  { echo "FAIL: the caller's WORK lost its file" >&2; exit 1; }
for f in app stdin fixture.json; do
  [ ! -e "$T/work/$f" ] || { echo "FAIL: run.sh left $f in the caller's WORK" >&2; exit 1; }
done

# A caller's WORK with KEEP=1: the app copy is kept.
run WORK="$T/work" KEEP=1
[ -d "$T/work/app" ] || { echo "FAIL: KEEP=1 did not keep the app copy" >&2; exit 1; }

# No WORK: the directory run.sh made is removed.
run
[ -z "$(ls -A "$T/tmp")" ] || { echo "FAIL: run.sh left its own WORK: $(ls -A "$T/tmp")" >&2; exit 1; }
echo "PASS"
