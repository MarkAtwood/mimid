#!/usr/bin/env bash
# Build and run mimid-loadtest (tools/loadtest/README.md, bead
# mimid-q13m). Usage:
#   ./run.sh one-room --users 10 --messages 100 --rate 20
# Set CARGO_TARGET_DIR and, if wanted, RUSTC_WRAPPER in the environment;
# this script only adds --release --locked to the build.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
: "${CARGO_TARGET_DIR:=${XDG_CACHE_HOME:-$HOME/.cache}/mimid-loadtest-target}"
export CARGO_TARGET_DIR
cargo build --quiet --release --locked --manifest-path "$HERE/Cargo.toml"
exec "$CARGO_TARGET_DIR/release/mimid-loadtest" "$@"