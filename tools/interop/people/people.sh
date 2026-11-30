#!/usr/bin/env bash
# Local people on a local mimid, driven directly (bead mimid-1wgh.176).
#
# One provider and N agents on loopback, each agent one person, each
# driven with `mimid-agent <config> do ...`. No IRC, no JMAP client, no
# certificates: the point is the action.
#
# Usage:
#   ./people.sh up alice bob carol     start the provider and those people
#   ./people.sh do alice rooms         one command for one person
#   ./people.sh do alice send room hi  anything `do` takes
#   ./people.sh admin users            anything `mimid admin` takes
#   ./people.sh down                   stop everything, keep the state
#   ./people.sh clean                  stop everything and remove it
#
# Everything lives under $DIR (default /var/tmp/mimid-people), so a run
# is thrown away by removing one directory.
set -euo pipefail

DIR=${DIR:-/var/tmp/mimid-people}
DOMAIN=${DOMAIN:-a.example}
SERVER_PORT=${SERVER_PORT:-18601}
LOCAL_PORT=${LOCAL_PORT:-18602}
AGENT_PORT_BASE=${AGENT_PORT_BASE:-18610}
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
BIN=${BIN:-$ROOT/target/debug}
SERVER_CONFIG=$DIR/server.toml
TOKEN_FILE=$DIR/local-token

say() { printf '%s\n' "$*" >&2; }

build() {
  say "building mimid and mimid-agent"
  (cd "$ROOT" && cargo build -p mimid-server -p mimid-agent)
}

# The provider: plain HTTP on loopback, with the control listener on so
# that `mimid admin` can make users and mint their tokens.
write_server_config() {
  mkdir -p "$DIR"
  if [ ! -f "$TOKEN_FILE" ]; then
    openssl rand -hex 32 > "$TOKEN_FILE"
    chmod 600 "$TOKEN_FILE"
  fi
  cat > "$SERVER_CONFIG" <<EOF
domain = "$DOMAIN"
listen = "127.0.0.1:$SERVER_PORT"
base_url = "http://127.0.0.1:$SERVER_PORT"
database = "$DIR/server/mimid.sqlite"
local_listen = "127.0.0.1:$LOCAL_PORT"
local_token = "$(cat "$TOKEN_FILE")"
EOF
  mkdir -p "$DIR/server"
}

# One agent per person: its own state directory, its own MLS keys, its
# own loopback endpoint. `invites = "any"` so that joining is one
# command on the inviter's side and nobody has to accept by hand.
write_agent_config() {
  local who=$1 port=$2 token=$3
  mkdir -p "$DIR/$who"
  printf '%s\n' "$token" > "$DIR/$who/server-token"
  chmod 600 "$DIR/$who/server-token"
  cat > "$DIR/$who/agent.toml" <<EOF
server_url = "http://127.0.0.1:$SERVER_PORT"
user_uri = "mimi://$DOMAIN/u/$who"
token_file = "$DIR/$who/server-token"
state_dir = "$DIR/$who/state"
listen = "127.0.0.1:$port"
sync_interval_ms = 500
key_packages = 5
invites = "any"
EOF
  printf '%s\n' "$port" > "$DIR/$who/port"
}

admin() { "$BIN/mimid" admin "$SERVER_CONFIG" "$@"; }

wait_for_port() {
  local port=$1 tries=100
  while [ $tries -gt 0 ]; do
    if (exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null; then exec 3>&-; return 0; fi
    tries=$((tries - 1))
    read -r -t 0.1 < /dev/zero || true
  done
  say "nothing listening on $port"
  return 1
}

up() {
  [ $# -gt 0 ] || { say "usage: ./people.sh up <name>..."; exit 2; }
  build
  write_server_config
  say "starting the provider on 127.0.0.1:$SERVER_PORT"
  "$BIN/mimid" "$SERVER_CONFIG" > "$DIR/server/log" 2>&1 &
  echo $! > "$DIR/server/pid"
  wait_for_port "$SERVER_PORT"
  wait_for_port "$LOCAL_PORT"

  local port=$AGENT_PORT_BASE
  for who in "$@"; do
    local uri="mimi://$DOMAIN/u/$who"
    say "making $uri"
    admin add-user "$uri" > /dev/null
    # The answer carries the token once; keep it for this person alone.
    local token
    token=$(admin token "$uri" | sed -n 's/.*"token"[: ]*"\([^"]*\)".*/\1/p')
    [ -n "$token" ] || { say "no token for $who"; exit 1; }
    write_agent_config "$who" "$port" "$token"
    say "starting $who's agent on 127.0.0.1:$port"
    "$BIN/mimid-agent" "$DIR/$who/agent.toml" > "$DIR/$who/log" 2>&1 &
    echo $! > "$DIR/$who/pid"
    wait_for_port "$port"
    port=$((port + 1))
  done
  say "up: $*"
  say "  ./people.sh do <who> <command>...   drives one person"
  say "  ./people.sh admin <command>...      drives the provider"
}

drive() {
  local who=${1:?usage: ./people.sh do <who> <command>...}
  shift
  local config=$DIR/$who/agent.toml
  [ -f "$config" ] || { say "no person called $who; ./people.sh up $who"; exit 2; }
  "$BIN/mimid-agent" "$config" do "$@" --at "127.0.0.1:$(cat "$DIR/$who/port")"
}

stop_one() {
  local pidfile=$1
  [ -f "$pidfile" ] || return 0
  local pid
  pid=$(cat "$pidfile")
  if kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null || true; fi
  rm -f "$pidfile"
}

down() {
  for pidfile in "$DIR"/*/pid; do stop_one "$pidfile"; done
  say "down"
}

case ${1:-} in
  up) shift; up "$@" ;;
  do) shift; drive "$@" ;;
  admin) shift; admin "$@" ;;
  down) down ;;
  clean) down; rm -rf "$DIR"; say "removed $DIR" ;;
  *) sed -n '2,16p' "$0" >&2; exit 2 ;;
esac
