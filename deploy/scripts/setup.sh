#!/usr/bin/env bash
# One-command startup of the PulseChain Lite RPC:
#   ./scripts/setup.sh [--lan] [--proxy] [lighthouse|prysm] [--no-wait]
#   [--manual | --start-once | --autostart]
# Experimental validator modes (blocks not yet validated within the slot):
#   ./scripts/setup.sh validator|full --experimental-validator [--validator]
set -euo pipefail
cd "$(dirname "$0")/.."

MODE=rpc
CL=lighthouse
PROXY=0
VALIDATOR=0
EXPERIMENTAL=0
LAN=0
WAIT=1
STARTUP=""
WAIT_MINUTES=20
for arg in "$@"; do
  case "$arg" in
    rpc|validator|full) MODE="$arg" ;;
    lighthouse|prysm) CL="$arg" ;;
    --lan) LAN=1 ;;
    --proxy) PROXY=1 ;;
    --validator) VALIDATOR=1 ;;
    --experimental-validator) EXPERIMENTAL=1 ;;
    --no-wait) WAIT=0 ;;
    --manual|--start-once|--autostart)
      [ -z "$STARTUP" ] || { echo "Choose only one startup mode" >&2; exit 2; }
      case "$arg" in --manual) STARTUP=manual ;; --start-once) STARTUP=once ;; --autostart) STARTUP=auto ;; esac ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done
NEEDS_EXP=0
{ [ "$MODE" != rpc ] || [ "$VALIDATOR" = 1 ]; } && NEEDS_EXP=1
if [ "$NEEDS_EXP" = 1 ] && [ "$EXPERIMENTAL" = 0 ]; then
  echo "Validator modes are disabled in this release (blocks are not validated fast enough over p2p yet)." >&2
  echo "Use the default rpc mode, or add --experimental-validator to run them anyway." >&2
  exit 2
fi
if [ "$VALIDATOR" = 1 ] && [ "$MODE" = rpc ]; then
  echo "--validator needs mode validator or full" >&2; exit 2
fi
. scripts/require-docker.sh
require_docker

PROFILES="$CL"
[ "$PROXY" = 1 ] && PROFILES="$PROFILES,proxy"
if [ "$VALIDATOR" = 1 ]; then
  if [ "$CL" = prysm ]; then PROFILES="$PROFILES,validator-prysm"; else PROFILES="$PROFILES,validator"; fi
fi

set_env() {
  if grep -q "^$1=" .env; then
    sed -i.bak "s|^$1=.*|$1=$2|" .env && rm -f .env.bak
  else
    printf '\n%s=%s\n' "$1" "$2" >> .env
  fi
}
# Probe the data mount, not the directory containing this installer. Docker
# Desktop and remote engines can hide the physical backing device.
DATA_DIR=${DATA_DIR:-$(sed -n 's/^DATA_DIR=//p' .env | tr -d '\r')}
DATA_DIR=${DATA_DIR:-./data}
kind="unknown (may be SSD)"
endpoint=${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)}
case "$endpoint" in
  unix://*)
    case "$DATA_DIR" in
      .*|/*) storage=$DATA_DIR ;;
      pulselite-data)
        storage=$(docker volume inspect --format '{{.Mountpoint}}' "${COMPOSE_PROJECT_NAME:-pulselite}_pulselite-data" 2>/dev/null ||
          docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)
        [ -d "$storage" ] || storage="" ;;
      *) storage="" ;;
    esac
    if [ -n "$storage" ]; then kind=$(sh scripts/storage-kind.sh "$storage/consensus/lighthouse/beacon"); fi ;;
esac
echo "Chain data in $DATA_DIR on $kind storage." >&2
echo "Continuous writes can wear out an SSD even with a small database." >&2
echo "An earlier 1,000 MiB Docker test wrote 434 GB in 47.6 hours. Your rate may differ." >&2
if [ -z "$STARTUP" ] && [ -t 0 ] && [ -t 2 ]; then
  echo "manual = leave stopped (stops existing services), once = run in the background until stopped or rebooted" >&2
  echo "auto = run now and automatically when Docker restarts unless stopped" >&2
  read -r -p "Type manual, once or auto [manual] " STARTUP || STARTUP=manual
fi
# Override any inherited policy for this run as well as saving the choice.
case "$STARTUP" in
  auto) export LITEPULSE_RESTART=unless-stopped ;;
  once) export LITEPULSE_RESTART=no ;;
  *) STARTUP=manual; export LITEPULSE_RESTART=no ;;
esac
# Stop the old selection before changing .env, including services from the
# optional Rust overlay. An omitted profile must not retain autostart.
previous=${COMPOSE_PROFILES:-$(sed -n 's/^COMPOSE_PROFILES=//p' .env | tr -d '\r')}
if [ "$STARTUP" = manual ] || [ "$previous" != "$PROFILES" ]; then
  docker compose -f docker-compose.yml -f docker-compose.litepulse.yml --profile '*' stop ||
    docker_fail "Could not stop the previous stack. Settings are unchanged."
fi
export COMPOSE_PROFILES="$PROFILES"
set_env LITEPULSE_RESTART "$LITEPULSE_RESTART"
set_env PULSELITE_MODE "$MODE"
if [ "$NEEDS_EXP" = 1 ]; then
  set_env PULSELITE_EXPERIMENTAL_VALIDATOR true
  set_env LIGHTHOUSE_EXTRA_FLAGS ""
else
  set_env PULSELITE_EXPERIMENTAL_VALIDATOR false
  set_env LIGHTHOUSE_EXTRA_FLAGS "--disable-deposit-contract-sync"
  # Older validator setups left a zero budget in .env.
  if grep -q '^LH_DB_BUDGET_MB=0$' .env; then set_env LH_DB_BUDGET_MB 2000; fi
fi
set_env COMPOSE_PROFILES "$PROFILES"
if [ "$LAN" = 1 ]; then set_env RPC_BIND 0.0.0.0; else set_env RPC_BIND 127.0.0.1; fi

# A host-path DATA_DIR gets its JWT here; a named volume gets it from pulselite.
case "$DATA_DIR" in
  .*|/*)
    mkdir -p "$DATA_DIR"
    if [ ! -s "$DATA_DIR/jwt.hex" ]; then
      openssl rand -hex 32 | tr -d '\n' > "$DATA_DIR/jwt.hex"
      echo "Created shared JWT secret $DATA_DIR/jwt.hex"
    fi ;;
esac

if [ "$STARTUP" = manual ]; then
  docker compose create --build
  echo "Configured and stopped. Automatic startup is off. Run 'docker compose up -d' to start."
  exit 0
fi
echo "Stop the stack with 'docker compose stop'. Restart policy: $LITEPULSE_RESTART"
echo "Starting PulseChain Lite: mode=${MODE} consensus=${CL} profiles=${PROFILES}"
docker compose up -d --build ||
  docker_fail "Starting the containers failed (see the messages above). Fix the problem and run setup again."

PORT=$(grep '^RPC_PORT=' .env | cut -d= -f2 | tr -d '\r')
URL="http://127.0.0.1:${PORT:-8545}"
echo
echo "Dashboard + RPC: $URL  (open it in a browser)"
[ "$LAN" = 1 ] && echo "From other devices: http://<this-computer's-LAN-IP>:${PORT:-8545}"
[ "$WAIT" = 0 ] && exit 0

echo "Waiting for the node to become ready (Ctrl+C to stop waiting; the node keeps running)..."
END=$(( $(date +%s) + WAIT_MINUTES * 60 ))
LAST=""
while [ "$(date +%s)" -lt "$END" ]; do
  BODY=$(curl -s --max-time 5 "$URL/ready" || true)
  if echo "$BODY" | grep -q '"ready":true'; then
    echo
    echo "READY: serving verified state and accepting transactions."
    echo "Wallet settings: RPC URL $URL | Chain ID 369 | Symbol PLS | Explorer https://scan.pulsechain.com"
    exit 0
  fi
  MSG=$(echo "$BODY" | sed -n 's/.*"summary":"\([^"]*\)".*/\1/p')
  [ -z "$MSG" ] && MSG="starting containers..."
  if [ "$MSG" != "$LAST" ]; then echo "  [$(date +%H:%M:%S)] $MSG"; LAST="$MSG"; fi
  sleep 5
done
echo "Not ready after $WAIT_MINUTES minutes; it may still be syncing. Check $URL or 'docker compose logs -f'."
