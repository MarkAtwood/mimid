#!/usr/bin/env bash
# Throwaway CA and certificates for the latency run, regenerated every
# run; never committed. One CA, so each provider trusts the other's
# server and client certificates.
set -euo pipefail
C=$1; mkdir -p "$C"; cd "$C"
q() { "$@" >/dev/null 2>&1; }
q openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout ca-key.pem -out ca.pem -subj "/CN=mimid-haven-latency-ca"
leaf() { # name CN SAN
  q openssl req -newkey rsa:2048 -nodes -keyout "$1-key.pem" -out "$1.csr" -subj "/CN=$2"
  q openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 2 \
    -out "$1.pem" -extfile <(printf 'subjectAltName=%s\n' "$3")
}
leaf hub haven.localhost "DNS:haven.localhost"            # mimihubd's peer listener
leaf haven-client haven.localhost "DNS:haven.localhost"   # what mimihubd presents to mimid
leaf lane localhost "DNS:localhost"                       # mimihubd's client lane
leaf mimid mimid.localhost "DNS:mimid.localhost"          # mimid's listener
leaf mimid-client mimid.localhost "DNS:mimid.localhost"   # what mimid presents to mimihubd
