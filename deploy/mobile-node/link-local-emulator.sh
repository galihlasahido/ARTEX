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
#   AVD=<avd name>                ./link-local-emulator.sh     # pick the emulator by AVD name
#   ARTEX_NODE_TOKEN=<raw token>  ./link-local-emulator.sh
#   ARTEX_ADMIN_TOKEN=<admin JWT> ./link-local-emulator.sh      # mints the token
#   # options (env): AVD (resolve/start an emulator by its AVD name — overrides
#   #                ADBD), START_AVD=1 (start the AVD if it is not running),
#   #                ARTEX_URL (default http://127.0.0.1:8787), ADBD (default
#   #                127.0.0.1:5555), START_FRIDA=1, INSECURE_TLS=1
set -euo pipefail

cd "$(dirname "$0")/../.."  # repo root (deploy/mobile-node/ -> ..)

ARTEX_URL="${ARTEX_URL:-http://127.0.0.1:8787}"
ADBD="${ADBD:-127.0.0.1:5555}"
AVD="${AVD:-}"

log() { printf '\033[36m[link]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[link] error:\033[0m %s\n' "$*" >&2; exit 1; }

# resolve_adbd_from_avd <avd-name> -> prints "127.0.0.1:<adbd-port>" for the
# RUNNING emulator whose AVD name matches, or returns non-zero. A running
# emulator shows up in `adb devices` as emulator-<console-port>; its adbd TCP
# port is console-port+1, and `adb -s <serial> emu avd name` reports the AVD.
resolve_adbd_from_avd() {
  local want="$1" serial name port
  for serial in $(adb devices | awk '/^emulator-[0-9]+/{print $1}'); do
    name="$(adb -s "$serial" emu avd name 2>/dev/null | head -1 | tr -d '\r\n')"
    if [ "$name" = "$want" ]; then
      port="${serial#emulator-}"
      printf '127.0.0.1:%s\n' "$((port + 1))"
      return 0
    fi
  done
  return 1
}

# --- preflight: adb + emulator -------------------------------------------------
command -v adb >/dev/null 2>&1 || die "adb not found — install Android platform-tools"
command -v go  >/dev/null 2>&1 || die "go not found — the agent runs via 'go run'"

# --- resolve the emulator by AVD name (overrides ADBD) -------------------------
if [ -n "$AVD" ]; then
  adb start-server >/dev/null 2>&1 || true
  resolved="$(resolve_adbd_from_avd "$AVD" || true)"
  if [ -z "$resolved" ]; then
    # Not running. Start it when asked (or when the emulator binary is present).
    command -v emulator >/dev/null 2>&1 || die "AVD '$AVD' is not running and the 'emulator' binary is not on PATH (add Android SDK emulator/ to PATH, or start it manually)"
    emulator -list-avds 2>/dev/null | grep -qx "$AVD" || die "AVD '$AVD' not found — available: $(emulator -list-avds 2>/dev/null | tr '\n' ' ')"
    if [ "${START_AVD:-1}" != "1" ]; then
      die "AVD '$AVD' is not running (set START_AVD=1 to boot it automatically)"
    fi
    log "AVD '$AVD' not running — booting it in the background (-writable-system) ..."
    nohup emulator -avd "$AVD" -writable-system >"/tmp/artex-emu-${AVD}.log" 2>&1 &
    log "waiting for '$AVD' to come up (up to ~120s) ..."
    for _ in $(seq 1 60); do
      sleep 2
      resolved="$(resolve_adbd_from_avd "$AVD" || true)"
      [ -n "$resolved" ] && break
    done
    [ -n "$resolved" ] || die "AVD '$AVD' did not register with adb (see /tmp/artex-emu-${AVD}.log)"
    # wait for full boot so adbd + packages are ready
    boot_serial="emulator-$(( ${resolved##*:} - 1 ))"
    adb -s "$boot_serial" wait-for-device
    log "'$AVD' booting — waiting for sys.boot_completed ..."
    for _ in $(seq 1 90); do
      [ "$(adb -s "$boot_serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r\n')" = "1" ] && break
      sleep 2
    done
  fi
  ADBD="$resolved"
  log "AVD '$AVD'  ->  adbd $ADBD"
fi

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
