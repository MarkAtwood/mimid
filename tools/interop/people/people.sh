#!/usr/bin/env bash
# Local people on a local mimid, driven directly (bead mimid-1wgh.176).
#
# One provider and N agents on loopback, each agent one person, each
# driven with `mimid-agent <config> do ...`. No IRC, no JMAP client, no
# certificates: the point is the action.
#
# Usage:
#   ./people.sh up alice bob           start one provider and those people
#   ./people.sh up alice b:bob         alice on a.example, bob on b.example
#   ./people.sh do alice rooms         one command for one person
#   ./people.sh do alice send room hi  anything `do` takes
#   ./people.sh admin a users          anything `mimid admin` takes, per provider
#   ./people.sh device alice laptop    a second agent of alice's, as alice-laptop
#   ./people.sh down                   stop everything, keep the state
#   ./people.sh start [who...]         start again what `down` stopped
#   ./people.sh clean                  stop everything and remove it
#
# `device <who> <device>` gives an existing person another client: a
# second token for the same user URI (never another account), with its
# own state directory, token file and port under
# $DIR/people/<who>-<device>. `do <who>-<device> ...`, `start` and `down`
# treat it like any person; `do <who>-<device> devices` lists the
# account's devices and `do <who>-<device> forget-device <id>` removes
# the old one. `up` still makes one agent per person.
#
# A name may be prefixed with the provider it belongs to: `a:alice` or
# `b:bob`, and a bare name means `a`. Naming anyone on `b` starts the
# second provider as well and lists each in the other's `[peers]`, so a
# room with people from both is federated traffic over loopback.
#
# BUILD=no skips the cargo build, for a BIN that is already built.
#
# Everything lives under $DIR (default /var/tmp/mimid-people), so a run
# is thrown away by removing one directory.
#
# Each agent polls every 100 ms, which is only its fallback: an agent
# syncs as soon as its server's EventSource names something its sync
# reads. So the wait for a federated invite is the fanout crossing the
# two providers, not this interval, and lowering it further buys little.
set -euo pipefail
# server.toml carries the provider's local_token, which makes users and
# mints their tokens: nothing under $DIR is for other local users.
umask 077

DIR=${DIR:-/var/tmp/mimid-people}
A_DOMAIN=${A_DOMAIN:-a.example}
B_DOMAIN=${B_DOMAIN:-b.example}
A_PORT=${A_PORT:-18601}
A_LOCAL_PORT=${A_LOCAL_PORT:-18602}
B_PORT=${B_PORT:-18701}
B_LOCAL_PORT=${B_LOCAL_PORT:-18702}
AGENT_PORT_BASE=${AGENT_PORT_BASE:-18610}
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
BIN=${BIN:-$ROOT/target/debug}

# Which provider a side is: `a` or `b`.
domain_of() { case $1 in b) printf '%s' "$B_DOMAIN";; *) printf '%s' "$A_DOMAIN";; esac; }
port_of() { case $1 in b) printf '%s' "$B_PORT";; *) printf '%s' "$A_PORT";; esac; }
local_port_of() { case $1 in b) printf '%s' "$B_LOCAL_PORT";; *) printf '%s' "$A_LOCAL_PORT";; esac; }
config_of() { printf '%s/%s/server.toml' "$DIR" "$1"; }

say() { printf '%s\n' "$*" >&2; }

build() {
  [ "${BUILD:-yes}" = no ] && return 0
  say "building mimid and mimid-agent"
  (cd "$ROOT" && cargo build -p mimid-server -p mimid-agent)
}

# A provider: plain HTTP on loopback, with the control listener on so
# that `mimid admin` can make users and mint their tokens. `peer` is the
# other side's letter when there is one, which puts each in the other's
# [peers] and turns provider authentication down to observe: these are
# loopback addresses with no certificates and no DNS.
write_server_config() {
  local side=$1 peer=${2:-}
  local token_file=$DIR/$side/local-token
  mkdir -p "$DIR/$side"
  if [ ! -f "$token_file" ]; then
    openssl rand -hex 32 > "$token_file"
    chmod 600 "$token_file"
  fi
  {
    cat <<EOF
domain = "$(domain_of "$side")"
listen = "127.0.0.1:$(port_of "$side")"
base_url = "http://127.0.0.1:$(port_of "$side")"
database = "$DIR/$side/mimid.sqlite"
local_listen = "127.0.0.1:$(local_port_of "$side")"
local_token = "$(cat "$token_file")"
EOF
    if [ -n "$peer" ]; then
      cat <<EOF

[peers]
"$(domain_of "$peer")" = "http://127.0.0.1:$(port_of "$peer")"

[provider_auth]
mode = "observe"
dns_keys = false
dane = false
EOF
    fi
  } > "$(config_of "$side")"
}

# One agent per person: its own state directory, its own MLS keys, its
# own loopback endpoint. `invites = "any"` so that joining is one
# command on the inviter's side and nobody has to accept by hand.
# `uri` is the person's user URI, which a second device shares with the
# first even though its directory is named differently.
write_agent_config() {
  local who=$1 side=$2 port=$3 token=$4 uri=${5:-}
  [ -n "$uri" ] || uri="mimi://$(domain_of "$side")/u/$who"
  mkdir -p "$DIR/people/$who"
  printf '%s\n' "$token" > "$DIR/people/$who/server-token"
  chmod 600 "$DIR/people/$who/server-token"
  cat > "$DIR/people/$who/agent.toml" <<EOF
server_url = "http://127.0.0.1:$(port_of "$side")"
user_uri = "$uri"
token_file = "$DIR/people/$who/server-token"
state_dir = "$DIR/people/$who/state"
listen = "127.0.0.1:$port"
sync_interval_ms = 100
key_packages = 5
invites = "any"
EOF
  printf '%s\n' "$port" > "$DIR/people/$who/port"
  printf '%s\n' "$uri" > "$DIR/people/$who/uri"
}

# `admin [a|b] <command>...`; a bare command goes to a.
admin() {
  local side=a
  case ${1:-} in a|b) side=$1; shift;; esac
  "$BIN/mimid" admin "$(config_of "$side")" "$@"
}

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

start_provider() {
  local side=$1 peer=${2:-}
  # A later `up` beside a running provider leaves it be. It reads its
  # configuration only at start, so a peer it was started without is
  # not added now: say so rather than leave the room half federated.
  if [ -f "$DIR/$side/pid" ] && kill -0 "$(cat "$DIR/$side/pid")" 2>/dev/null; then
    if [ -n "$peer" ] && ! grep -qF '[peers]' "$(config_of "$side")"; then
      say "provider $(domain_of "$side") is running without $(domain_of "$peer") as a peer;"
      say "  ./people.sh down, then up again, to list each in the other's [peers]"
    fi
    return 0
  fi
  write_server_config "$side" "$peer"
  say "starting provider $(domain_of "$side") on 127.0.0.1:$(port_of "$side")"
  "$BIN/mimid" "$(config_of "$side")" > "$DIR/$side/log" 2>&1 &
  echo $! > "$DIR/$side/pid"
  wait_for_port "$(port_of "$side")"
  wait_for_port "$(local_port_of "$side")"
}

# The first agent port no person or device under $DIR holds yet. The
# caller gives it to one agent and increments from there.
next_agent_port() {
  local port=$AGENT_PORT_BASE held
  for held in "$DIR"/people/*/port; do
    [ -f "$held" ] || continue
    [ "$(cat "$held")" -ge "$port" ] && port=$(( $(cat "$held") + 1 ))
  done
  printf '%s\n' "$port"
}

up() {
  [ $# -gt 0 ] || { say "usage: ./people.sh up [a:|b:]<name>..."; exit 2; }
  build
  mkdir -p "$DIR/people"

  # Which providers are wanted: b only if someone is on it, and then
  # each lists the other as a peer.
  local wants_b=
  for spec in "$@"; do
    case $spec in b:*) wants_b=yes;; esac
  done
  if [ -n "$wants_b" ]; then
    start_provider a b
    start_provider b a
  else
    start_provider a
  fi

  # A later `up` adds people beside those already here, so start past
  # every port a person already holds, not at the base again.
  local port
  port=$(next_agent_port)
  for spec in "$@"; do
    local side=a who=$spec
    case $spec in
      a:*) side=a; who=${spec#a:} ;;
      b:*) side=b; who=${spec#b:} ;;
    esac
    local uri
    uri="mimi://$(domain_of "$side")/u/$who"
    say "making $uri"
    admin "$side" add-user "$uri" > /dev/null
    # The answer carries the token once; keep it for this person alone.
    local token
    token=$(admin "$side" token "$uri" | sed -n 's/.*"token"[: ]*"\([^"]*\)".*/\1/p')
    [ -n "$token" ] || { say "no token for $who"; exit 1; }
    write_agent_config "$who" "$side" "$port" "$token"
    say "starting $who's agent on 127.0.0.1:$port"
    "$BIN/mimid-agent" "$DIR/people/$who/agent.toml" > "$DIR/people/$who/log" 2>&1 &
    echo $! > "$DIR/people/$who/pid"
    wait_for_port "$port"
    port=$((port + 1))
  done
  say "up: $*"
  say "  ./people.sh do <who> <command>...     drives one person"
  say "  ./people.sh uri <who>                 their user URI, to paste"
  say "  ./people.sh admin [a|b] <command>...  drives a provider"
}

# `device <who> <device>`: another agent of an existing person, under
# <who>-<device>, with the person's own user URI. The token is a new one
# for that account (never add-user), so the two agents are two devices
# of one user. The directory's `uri` stays the person's, which is what
# `drive` substitutes bare names with.
device() {
  [ $# -eq 2 ] || { say "usage: ./people.sh device <who> <device>"; exit 2; }
  local who=$1 name=$2
  local base=$who-$name
  [ -f "$DIR/people/$who/uri" ] || { say "no person called $who; ./people.sh up $who"; exit 2; }
  [ ! -e "$DIR/people/$base" ] || {
    say "a person or device called $base already exists; ./people.sh start $base"
    exit 2
  }
  local uri
  uri=$(cat "$DIR/people/$who/uri")
  local side
  case $uri in
    "mimi://$(domain_of a)/u/"*) side=a ;;
    "mimi://$(domain_of b)/u/"*) side=b ;;
    *) say "cannot tell which provider $uri belongs to"; exit 2 ;;
  esac
  local token
  token=$(admin "$side" token "$uri" | sed -n 's/.*"token"[: ]*"\([^"]*\)".*/\1/p')
  [ -n "$token" ] || { say "no token for $uri"; exit 1; }
  local port
  port=$(next_agent_port)
  write_agent_config "$base" "$side" "$port" "$token" "$uri"
  say "starting $base's agent for $uri on 127.0.0.1:$port"
  "$BIN/mimid-agent" "$DIR/people/$base/agent.toml" > "$DIR/people/$base/log" 2>&1 &
  echo $! > "$DIR/people/$base/pid"
  wait_for_port "$port"
  say "device: $base is another device of $uri"
  say "  ./people.sh do $base devices             lists the account's devices"
  say "  ./people.sh do $base forget-device <id>  removes the old one"
}

# Start again, from the configuration and state already under $DIR, the
# providers and the people `down` stopped: everyone, or those named.
start() {
  local side pidfile who cfg
  for side in a b; do
    cfg=$(config_of "$side")
    [ -f "$cfg" ] || continue
    pidfile=$DIR/$side/pid
    if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then continue; fi
    say "starting provider $(domain_of "$side") on 127.0.0.1:$(port_of "$side")"
    "$BIN/mimid" "$cfg" >> "$DIR/$side/log" 2>&1 &
    echo $! > "$pidfile"
    wait_for_port "$(port_of "$side")"
  done
  local names=("$@")
  if [ ${#names[@]} -eq 0 ]; then
    for cfg in "$DIR"/people/*/agent.toml; do
      [ -f "$cfg" ] && names+=("$(basename "$(dirname "$cfg")")")
    done
  fi
  for who in "${names[@]}"; do
    cfg=$DIR/people/$who/agent.toml
    [ -f "$cfg" ] || { say "no person called $who"; exit 2; }
    pidfile=$DIR/people/$who/pid
    if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then continue; fi
    say "starting $who's agent on 127.0.0.1:$(cat "$DIR/people/$who/port")"
    "$BIN/mimid-agent" "$cfg" >> "$DIR/people/$who/log" 2>&1 &
    echo $! > "$pidfile"
    wait_for_port "$(cat "$DIR/people/$who/port")"
  done
}

drive() {
  local who=${1:?usage: ./people.sh do <who> <command>...}
  shift
  local config=$DIR/people/$who/agent.toml
  [ -f "$config" ] || { say "no person called $who; ./people.sh up $who"; exit 2; }
  # A bare name in the words becomes that person's URI, so a driver can
  # write `invite room bob` instead of pasting a mimi:// URI.
  local words=() word
  for word in "$@"; do
    if [ -f "$DIR/people/$word/uri" ]; then
      words+=("$(cat "$DIR/people/$word/uri")")
    else
      words+=("$word")
    fi
  done
  "$BIN/mimid-agent" "$config" "do" "${words[@]}" \
    --at "127.0.0.1:$(cat "$DIR/people/$who/port")"
}

uri() {
  local who=${1:?usage: ./people.sh uri <who>}
  [ -f "$DIR/people/$who/uri" ] || { say "no person called $who"; exit 2; }
  cat "$DIR/people/$who/uri"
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
  for pidfile in "$DIR"/people/*/pid "$DIR"/a/pid "$DIR"/b/pid; do
    stop_one "$pidfile"
  done
  say "down"
}

case ${1:-} in
  up) shift; up "$@" ;;
  do) shift; drive "$@" ;;
  uri) shift; uri "$@" ;;
  admin) shift; admin "$@" ;;
  device) shift; device "$@" ;;
  start) shift; start "$@" ;;
  down) down ;;
  clean) down; rm -rf "$DIR"; say "removed $DIR" ;;
  *) sed -n '2,22p' "$0" >&2; exit 2 ;;
esac
