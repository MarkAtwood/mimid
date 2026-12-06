#!/usr/bin/env bash
# Latency run (tools/interop/haven/README, "Latency run"): a message from
# alice's mimid-agent through mimid's hub to Haven's mimihubd and erin, a
# client on mimihubd's client lane, and erin's reply back, timed hop by
# hop. Builds everything in release, makes a throwaway CA, and runs the
# orchestrator (alice/) in an unprivileged user+network namespace, so
# every listener is on the namespace's own loopback and nothing reaches
# the network. Usage: HAVEN=<checkout> ./run.sh   (N=, WARMUP=, OUT= pass through)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
MIMID_ROOT=$(cd "$HERE/../../../.." && pwd)
HAVEN=${HAVEN:?set HAVEN to a checkout of github.com/havenmessenger/interop at the commit erin/Cargo.toml pins}
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}
HAVEN_TARGET=${HAVEN_TARGET:-$CACHE/mimid-haven-release-target}
MIMID_TARGET=${MIMID_TARGET:-$CACHE/mimid-latency-release-target}
TOOL_TARGET=${TOOL_TARGET:-$CACHE/mimid-haven-latency-target}
CARGO_TARGET_DIR=$HAVEN_TARGET cargo build --quiet --release --locked --manifest-path "$HAVEN/Cargo.toml" -p mimihubd
CARGO_TARGET_DIR=$MIMID_TARGET cargo build --quiet --release --manifest-path "$MIMID_ROOT/Cargo.toml" -p mimid-server -p mimid-agent
CARGO_TARGET_DIR=$TOOL_TARGET cargo build --quiet --release --manifest-path "$HERE/erin/Cargo.toml"
CARGO_TARGET_DIR=$TOOL_TARGET cargo build --quiet --release --manifest-path "$HERE/alice/Cargo.toml"
export HUBD=$HAVEN_TARGET/release/mimihubd MIMID=$MIMID_TARGET/release/mimid \
  AGENT=$MIMID_TARGET/release/mimid-agent ERIN=$TOOL_TARGET/release/haven-latency-erin
export WORK OUT=${OUT:-$HERE/out}
# WORK_ROOT is where both hubs' and the agent's state goes. Every
# durable write there waits for its fsync, so the filesystem is part of
# what is measured: WORK_ROOT=/dev/shm (tmpfs, fsync a no-op) shows the
# run without it.
WORK_ROOT=${WORK_ROOT:-$CACHE}
mkdir -p "$WORK_ROOT"
WORK=$(mktemp -d "$WORK_ROOT/mimid-haven-latency.XXXXXX")
# KEEP_WORK=1 keeps the run's state and every process's log (WORK/logs).
trap '[ -n "${KEEP_WORK:-}" ] && echo "kept $WORK" >&2 || rm -rf "$WORK"' EXIT
trap 'exit 130' INT TERM
"$HERE/certs.sh" "$WORK/certs"
# Whatever reads the system's roots from SSL_CERT_FILE trusts the
# throwaway CA; mimid's server, mimihubd, the agent ([server_tls] roots)
# and erin (LANE_CA) are given it in their configuration.
export SSL_CERT_FILE=$WORK/certs/ca.pem
# A PID namespace too, with the orchestrator as its init: when it exits,
# however it exits, the kernel kills every process it started (the hubs,
# the agent, erin), so a finished or failed run leaves nothing
# running, and the trap above removes its state.
unshare --user --map-root-user --net --pid --fork --kill-child bash -c 'ip link set lo up && exec "$0"' "$TOOL_TARGET/release/mimid-haven-latency"
