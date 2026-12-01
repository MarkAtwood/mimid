#!/usr/bin/env bash
# Throwaway CA and certificates, regenerated every run; never committed.
set -euo pipefail
C=$1; mkdir -p "$C"; cd "$C"
q() { "$@" >/dev/null 2>&1; }
q openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout ca-key.pem -out ca.pem -subj "/CN=mimid-haven-harness-ca"
leaf() { # name CN SAN
  q openssl req -newkey rsa:2048 -nodes -keyout "$1-key.pem" -out "$1.csr" -subj "/CN=$2"
  q openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 2 \
    -out "$1.pem" -extfile <(printf 'subjectAltName=%s\n' "$3")
}
# haven.localhost as well as localhost, because mimi-hubd runs as
# domain=haven.localhost and anything poking at it directly reaches for
# that name first. selftest.sh uses localhost:8443 and does not need
# this; it was added after a diagnostic session spent time on a hostname
# mismatch that looked like the hub refusing a request.
leaf hub localhost "DNS:localhost,DNS:haven.localhost,IP:127.0.0.1"
leaf proxy haven.localhost "DNS:haven.localhost"
# The client certificate names mimid's provider domain (b.example in the
# driver): mimi-hubd 07ce96f refuses a From header the certificate does not
# carry (protocol-07 §4.1, Haven DIV-16) and takes /notify only from the
# room's hub (§5.5). Bead mimid-1wgh.46.6.
leaf client mimid-harness-proxy "DNS:b.example"
# HAVEN-ONLY: a certificate in Haven's own name, never presented by mimid.
# Haven's own provider, for b4.sh's setup only: since 137b791 mimi-hubd
# takes a consent decision only from its user's own provider, so the grant
# a Haven user gives mimid's alice is sent as haven.localhost, directly to
# the hub, as Haven's examples/seed_table.sh does.
leaf seed haven-harness-seed "DNS:haven.localhost"
