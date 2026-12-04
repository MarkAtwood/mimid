#!/usr/bin/env bash
# Runs inside the private namespace started by run.sh. The operator's
# listener (addParticipant, roomPolicy, untrackRoom; plain HTTP, loopback
# only) is on 127.0.0.1:9090: mimi-hubd moved those routes off the mTLS
# lane in DIV-16 (before ffd9e24).
set -euo pipefail
C="$WORK/certs"
ip link set lo up
# HAVEN-ONLY: the test users whose consent the operator may record on the
# loopback listener (mimihubd policy operator_consent_test_users, since
# c8e5ff3); protocol-07 has the user decide (§5.7).
printf 'operator_consent_test_users = ["bob%s", "grace%s", "heidi%s"]\n' "${RUN_TAG:-}" "${RUN_TAG:-}" "${RUN_TAG:-}" >"$WORK/policy.toml"
MIMI_POLICY="$WORK/policy.toml" MIMI_PROVIDER_DOMAIN=haven.localhost MIMI_BIND_ADDR=127.0.0.1:8443 \
MIMI_DB_PATH="$WORK/hub.db" MIMI_SERVER_CERT="$C/hub.pem" MIMI_SERVER_KEY="$C/hub-key.pem" \
MIMI_CLIENT_CA="$C/ca.pem" MIMI_ADMIN_BIND_ADDR=127.0.0.1:9090 "$HUBD" >"$WORK/hubd.log" 2>&1 &
HUB=$!
# PASSTHROUGH=1: socat forwards TCP only, so the hub's own certificate
# reaches the caller and mimid must present its own client certificate
# (driver MIMID_CLIENT_CERT; bead mimid-6x2f). Otherwise socat holds the
# client certificate, as before.
if [ -n "${PASSTHROUGH:-}" ]; then
socat TCP-LISTEN:443,pf=ip6,ipv6only=0,reuseaddr,fork TCP:127.0.0.1:8443 2>"$WORK/socat.log" &
else
socat OPENSSL-LISTEN:443,pf=ip6,ipv6only=0,reuseaddr,fork,cert="$C/proxy.pem",key="$C/proxy-key.pem",verify=0 \
  OPENSSL:127.0.0.1:8443,cert="$C/client.pem",key="$C/client-key.pem",cafile="$C/ca.pem",verify=1,commonname=localhost,snihost=localhost \
  2>"$WORK/socat.log" &
fi
PROXY=$!
trap 'kill $HUB $PROXY 2>/dev/null || true' EXIT
for _ in $(seq 100); do
  grep -q 'listening (mTLS)' "$WORK/hubd.log" 2>/dev/null && break
  kill -0 $HUB 2>/dev/null || { echo "mimi-hubd exited:"; cat "$WORK/hubd.log"; exit 1; }
  sleep 0.1
done
grep -q 'listening (mTLS)' "$WORK/hubd.log" || { echo "mimi-hubd not ready:"; cat "$WORK/hubd.log"; exit 1; }
export SSL_CERT_FILE="$C/ca.pem"   # mimid (rustls native roots) and curl trust the throwaway CA
set +e; "$@"; rc=$?; set -e
[ $rc -eq 0 ] || { echo "--- hubd.log"; tail -20 "$WORK/hubd.log"; echo "--- socat.log"; tail -20 "$WORK/socat.log"; }
exit $rc
