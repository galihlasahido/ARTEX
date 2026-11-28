#!/usr/bin/env bash
# Link this host's LOCAL Android emulator to ARTEX for dynamic mobile pentest.
#
# ARTEX runs in Docker on this machine; the emulator runs natively on the host
# (Docker on macOS cannot accelerate it). This starts the mobile-node agent on
# the host: it dials out to ARTEX over WebSocket and bridges the emulator's adbd,
# so ARTEX's agent can `adb connect` the emulator and route its traffic to the
# recorder. Use with the "Mobile App -> Backend Pentest (app ter-install di
# emulator lokal)" task template.
#
# Prerequisites:
#   - a rooted emulator running (adbd on 127.0.0.1:5555), frida-server on it;
#   - Go + this repo on the host (the agent runs via `go run`);
#   - a mobile-node token from ARTEX (ARTEX_NODE_TOKEN), or an admin JWT
#     (ARTEX_ADMIN_TOKEN) so this script can mint one.
#
# Usage:
#   ARTEX_NODE_TOKEN=<raw token>  ./link-local-emulator.sh
#   ARTEX_ADMIN_TOKEN=<admin JWT> ./link-local-emulator.sh      # mints the token
#   # options (env): ARTEX_URL (default http://127.0.0.1:8787), ADBD
#   #                (default 127.0.0.1:5555), START_FRIDA=1, INSECURE_TLS=1
set -euo pipefail

cd "$(dirname "$0")/../.."  # repo root (deploy/mobile-node/ -> ..)

ARTEX_URL="${ARTEX_URL:-http://127.0.0.1:8787}"
ADBD="${ADBD:-127.0.0.1:5555}"

log() { printf '\033[36m[link]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[link] error:\033[0m %s\n' "$*" >&2; exit 1; }

# --- preflight: adb + emulator -------------------------------------------------
command -v adb >/dev/null 2>&1 || die "adb not found — install Android platform-tools"
command -v go  >/dev/null 2>&1 || die "go not found — the agent runs via 'go run'"

log "connecting adb to $ADBD ..."
adb connect "$ADBD" >/dev/null 2>&1 || true
if ! adb devices | awk '{print $1}' | grep -qx "$ADBD"; then
  die "emulator not reachable at $ADBD — start it first, e.g.: emulator -avd <name> -writable-system"
fi
log "emulator reachable at $ADBD"

# --- optional: start frida-server on the (rooted) emulator ---------------------
if [ "${START_FRIDA:-0}" = "1" ]; then
  log "starting frida-server on the emulator (best-effort) ..."
  adb -s "$ADBD" shell "su -c 'setenforce 0 2>/dev/null; ( /data/local/tmp/frida-server & ) >/dev/null 2>&1'" \
    >/dev/null 2>&1 || log "WARN: could not start frida-server (push it to /data/local/tmp and chmod +x first)"
fi

# --- node token: use the given one, or mint it with an admin JWT ---------------
NODE_TOKEN="${ARTEX_NODE_TOKEN:-}"
if [ -z "$NODE_TOKEN" ]; then
  [ -n "${ARTEX_ADMIN_TOKEN:-}" ] || die "set ARTEX_NODE_TOKEN (from ARTEX), or ARTEX_ADMIN_TOKEN (admin JWT) so this script can mint one"
  log "minting a mobile-node token via $ARTEX_URL ..."
  resp="$(curl -fsS -X POST "$ARTEX_URL/api/mobile-node/token" -H "Authorization: Bearer $ARTEX_ADMIN_TOKEN")" \
    || die "token mint failed — is ARTEX up at $ARTEX_URL and the admin token valid?"
  NODE_TOKEN="$(printf '%s' "$resp" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("token",""))')"
  [ -n "$NODE_TOKEN" ] || die "no token in response: $resp"
  log "token minted (shown once by ARTEX)"
fi

# --- derive the WebSocket URL from ARTEX_URL -----------------------------------
tls_flag=()
case "$ARTEX_URL" in
  https://*) ws="wss://${ARTEX_URL#https://}/api/mobile-node/connect"
             [ "${INSECURE_TLS:-0}" = "1" ] && tls_flag=(-insecure) ;;
  http://*)  ws="ws://${ARTEX_URL#http://}/api/mobile-node/connect" ;;
  *)         die "ARTEX_URL must start with http:// or https:// (got: $ARTEX_URL)" ;;
esac

log "linking emulator $ADBD  ->  ARTEX ($ws)"
log "verify from another shell:  curl -s $ARTEX_URL/api/mobile-node"
log "press Ctrl-C to unlink. starting agent ..."
exec go run ./cmd/mobile-node-agent -url "$ws" -token "$NODE_TOKEN" -adbd "$ADBD" "${tls_flag[@]}"
