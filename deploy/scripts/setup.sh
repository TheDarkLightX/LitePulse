#!/usr/bin/env bash
# One-command start of LitePulse and lighthouse-pulse in Docker:
#   ./scripts/setup.sh [--lan] [--proxy] [--build] [--no-wait | --wait-minutes N]
#     --lan            also answer other devices on your network (no token; never forward it to the internet)
#     --proxy          one endpoint on 127.0.0.1:8080: JSON-RPC at /, Beacon API at /eth/...
#     --build          build LitePulse from this checkout instead of pulling the published image
#     --no-wait        start and return without waiting for readiness
#     --wait-minutes N stop waiting after N minutes (default: wait until ready; Ctrl+C stops waiting)
# Opt-in: the Go service LitePulse was forked from (DevJuyoung's PulseChain Lite RPC) in its place:
#   ./scripts/setup.sh --go [--lan] [--proxy] [--no-wait | --wait-minutes N]
# and its experimental validator modes (blocks not yet validated within the slot):
#   ./scripts/setup.sh --go validator|full --experimental-validator [--validator]
set -euo pipefail
cd "$(dirname "$0")/.."

MODE=rpc
GO=0
BUILD=0
PROXY=0
VALIDATOR=0
EXPERIMENTAL=0
LAN=0
WAIT=1
# Empty: wait until ready. The time to the first verified read has no measured upper bound
# (crates/litepulse/QUICKSTART.md, "How long it takes"), so a limit is the caller's choice.
WAIT_MINUTES=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    rpc|validator|full) MODE="$1" ;;
    --go) GO=1 ;;
    --build) BUILD=1 ;;
    --lan) LAN=1 ;;
    --proxy) PROXY=1 ;;
    --validator) VALIDATOR=1 ;;
    --experimental-validator) EXPERIMENTAL=1 ;;
    --no-wait) WAIT=0 ;;
    --wait-minutes)
      [ "$#" -ge 2 ] || { echo "--wait-minutes needs a whole number of minutes" >&2; exit 2; }
      WAIT_MINUTES="$2"
      shift ;;
    lighthouse) ;; # The only consensus client; accepted for older command lines.
    prysm)
      echo "prysm-pulse is no longer included: it cannot import new blocks from PulseChain peers. lighthouse-pulse is the supported consensus client." >&2
      exit 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
case "$WAIT_MINUTES" in
  "") ;;
  *[!0-9]*|0*) echo "--wait-minutes needs a positive whole number of minutes" >&2; exit 2 ;;
esac
NEEDS_EXP=0
{ [ "$MODE" != rpc ] || [ "$VALIDATOR" = 1 ]; } && NEEDS_EXP=1
if [ "$NEEDS_EXP" = 1 ] && [ "$GO" = 0 ]; then
  echo "Validator modes belong to the Go service. Add --go to run it in LitePulse's place." >&2
  exit 2
fi
if [ "$NEEDS_EXP" = 1 ] && [ "$EXPERIMENTAL" = 0 ]; then
  echo "Validator modes are disabled in this release (blocks are not validated fast enough over p2p yet)." >&2
  echo "Use the default rpc mode, or add --experimental-validator to run them anyway." >&2
  exit 2
fi
if [ "$VALIDATOR" = 1 ] && [ "$MODE" = rpc ]; then
  echo "--validator needs mode validator or full" >&2; exit 2
fi
if [ "$BUILD" = 1 ] && [ "$GO" = 1 ]; then
  echo "--build applies to LitePulse; the Go service is always built from this checkout." >&2; exit 2
fi
. scripts/require-docker.sh
require_docker

# Before 0.2.1 this stack ran as the Compose project "pulselite", whose containers hold the same ports.
if [ -n "$(docker ps -q --filter label=com.docker.compose.project=pulselite)" ]; then
  docker_fail "The earlier stack (Compose project \"pulselite\") is still running and holds the same ports. Stop it with
  docker compose -p pulselite down
(its data volume is kept), then run setup again."
fi

if [ "$GO" = 1 ]; then PROFILES=go; SERVICE="the Go service"; else PROFILES=litepulse; SERVICE=LitePulse; fi
[ "$PROXY" = 1 ] && PROFILES="$PROFILES,proxy"
[ "$VALIDATOR" = 1 ] && PROFILES="$PROFILES,validator"

set_env() {
  if grep -q "^$1=" .env; then
    sed -i.bak "s|^$1=.*|$1=$2|" .env && rm -f .env.bak
  else
    printf '\n%s=%s\n' "$1" "$2" >> .env
  fi
}
set_env PULSELITE_MODE "$MODE"
if [ "$NEEDS_EXP" = 1 ]; then
  set_env PULSELITE_EXPERIMENTAL_VALIDATOR true
  set_env LIGHTHOUSE_EXTRA_FLAGS ""
  set_env LH_FRESH_START false
  set_env LH_DB_BUDGET_MB 0
else
  set_env PULSELITE_EXPERIMENTAL_VALIDATOR false
  set_env LIGHTHOUSE_EXTRA_FLAGS "--disable-deposit-contract-sync"
  set_env LH_FRESH_START true
  set_env LH_DB_BUDGET_MB 2000
fi
set_env COMPOSE_PROFILES "$PROFILES"
set_env COMPOSE_PATH_SEPARATOR ","
if [ "$BUILD" = 1 ]; then
  set_env COMPOSE_FILE "docker-compose.yml,docker-compose.source.yml"
else
  set_env COMPOSE_FILE "docker-compose.yml"
fi
if [ "$LAN" = 1 ]; then set_env RPC_BIND 0.0.0.0; else set_env RPC_BIND 127.0.0.1; fi

# Compose leaves the services of profiles no longer selected running. Stop and remove them, so that, for
# example, the Go service does not keep LitePulse's port.
UNUSED=()
[ "$GO" = 1 ] && UNUSED+=(litepulse) || UNUSED+=(execution)
[ "$PROXY" = 1 ] || UNUSED+=(proxy)
[ "$VALIDATOR" = 1 ] || UNUSED+=(validator)
COMPOSE_PROFILES=litepulse,go,proxy,validator docker compose rm --stop --force "${UNUSED[@]}" >/dev/null 2>&1 || true

UP=(docker compose up -d --remove-orphans)
SOURCE="the published image"
if [ "$GO" = 1 ]; then UP+=(--build); SOURCE="built from this checkout"; fi
if [ "$BUILD" = 1 ]; then UP+=(--build); SOURCE="built from this checkout"; fi
echo "Starting $SERVICE ($SOURCE) with lighthouse-pulse: profiles=$PROFILES"
if ! "${UP[@]}"; then
  if [ "$GO" = 0 ] && [ "$BUILD" = 0 ]; then
    docker_fail "Starting the containers failed (see the messages above). If the LitePulse image could not be downloaded, check the connection, or build it from this checkout with --build. Then run setup again."
  fi
  docker_fail "Starting the containers failed (see the messages above). Fix the problem and run setup again."
fi

PORT=$(grep '^RPC_PORT=' .env | cut -d= -f2 | tr -d '\r')
URL="http://127.0.0.1:${PORT:-8545}"
echo
echo "Dashboard + RPC: $URL  (open it in a browser)"
if [ "$LAN" = 1 ]; then
  echo "From other devices: http://<this-computer's-LAN-IP>:${PORT:-8545}"
  echo "Anyone on your network can use it, without a token. Never forward this port to the internet."
fi
[ "$WAIT" = 0 ] && exit 0

if [ -n "$WAIT_MINUTES" ]; then
  echo "Waiting up to $WAIT_MINUTES minutes for the node to become ready (Ctrl+C stops waiting; the node keeps running)..."
  END=$(( $(date +%s) + WAIT_MINUTES * 60 ))
else
  echo "Waiting for the node to become ready. A first start can take minutes or longer (Ctrl+C stops waiting; the node keeps running)..."
  END=""
fi
# LitePulse's own readiness cadence (crates/litepulse/src/status.rs, STATUS_POLL_INTERVAL, taken from the
# Go service): a poll every 5 s, each request allowed one interval.
POLL_SECONDS=5
LAST=""
while [ -z "$END" ] || [ "$(date +%s)" -lt "$END" ]; do
  BODY=$(curl -s --max-time "$POLL_SECONDS" "$URL/ready" || true)
  if echo "$BODY" | grep -q '"ready":true'; then
    echo
    echo "READY: serving verified state and accepting transactions."
    echo "Wallet settings: RPC URL $URL | Chain ID 369 | Symbol PLS | Explorer https://scan.pulsechain.com"
    exit 0
  fi
  MSG=$(echo "$BODY" | sed -n 's/.*"summary":"\([^"]*\)".*/\1/p')
  [ -z "$MSG" ] && MSG="starting containers..."
  if [ "$MSG" != "$LAST" ]; then echo "  [$(date +%H:%M:%S)] $MSG"; LAST="$MSG"; fi
  sleep "$POLL_SECONDS"
done
echo "Not ready after $WAIT_MINUTES minutes; it may still be syncing. Check $URL or 'docker compose logs -f'."
exit 1
