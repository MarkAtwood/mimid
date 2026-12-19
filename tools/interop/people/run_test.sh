#!/usr/bin/env bash
# Offline test of people.sh's peer warning (bead mimid-hehk.36): when `up`
# names someone on b while provider a is already running without b in its
# [peers], the warning says how to make the pair federated and the running
# provider's configuration is not rewritten. No provider or agent is started.
#
# Usage: tools/interop/people/run_test.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
PEOPLE_SH=${PEOPLE_SH:-$HERE/people.sh}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# The pid is this shell's, which is certainly alive, so start_provider takes
# its "already running" path. Load people.sh's definitions without its
# command-line dispatch, then call that function for just provider a.
mkdir -p "$T/a"
printf 'domain = "a.example"\n' >"$T/a/server.toml"
cp "$T/a/server.toml" "$T/a/server.toml.before"
printf '%s\n' "$$" >"$T/a/pid"
# shellcheck source=/dev/null
source <(sed '/^case \${1:-} in$/,$d' "$PEOPLE_SH")
DIR=$T
export DIR

start_provider a b 2>"$T/warning"
grep -qF 'provider a.example is running without b.example as a peer;' "$T/warning" ||
  { cat "$T/warning" >&2; fail "the missing-peer warning was not printed"; }
grep -qF './people.sh down, then up again' "$T/warning" ||
  { cat "$T/warning" >&2; fail "the warning does not say how to add the peer"; }
cmp -s "$T/a/server.toml" "$T/a/server.toml.before" ||
  fail "a running provider's server.toml was rewritten"

# With the peer already configured there is nothing to warn about.
printf '\n[peers]\n"b.example" = "http://127.0.0.1:18701"\n' >>"$T/a/server.toml"
start_provider a b 2>"$T/warning"
[ ! -s "$T/warning" ] ||
  { cat "$T/warning" >&2; fail "a configured peer still produced a warning"; }

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck "$PEOPLE_SH" || fail "shellcheck warnings in $PEOPLE_SH"
fi
echo "PASS"
