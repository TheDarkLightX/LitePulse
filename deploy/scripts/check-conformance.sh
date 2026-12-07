#!/usr/bin/env bash
# Compares LitePulse's answers with the Go service's on one Linux machine with systemd, one
# phase per call:
#
#   check-conformance.sh start ARCHIVE GO [INSTALL OPTIONS]
#       install LitePulse and lighthouse-pulse as root from ARCHIVE and wait for a verified read
#       (check-service-install.sh root), then start the Go service GO in its default discovery
#       mode on its own loopback ports, with a head feed from the same lighthouse, and wait
#       until it is ready
#   check-conformance.sh compare DRIVER
#       send both services the same block-pinned and constant requests and judge the pairs
#       (bench/conformance.py run, with the paired driver DRIVER)
#   check-conformance.sh recover
#     Ask the service to retire its serving peers and observe a checked read.
#   check-conformance.sh finish
#       stop the Go service and the head feed; report LitePulse's memory and restarts; check
#       LitePulse's logs for other hosts' addresses
#   check-conformance.sh scan
#       check that the results folder holds no address, enode, home path, host or user name
#       (bench/scan_results.py), so that it can be published
#
# (start runs `check-conformance.sh sample-memory` in the background; finish stops it.)
#
# CHECK_DEADLINE (seconds since the epoch) bounds every wait. The readiness waits end
# `bench/conformance.py reserve` seconds before it, so the comparison keeps the time it can
# take. CONFORMANCE_OUT is the results folder, which is published: counts, methods, the block,
# memory and times, and no address. CONFORMANCE_PRIVATE holds the Go service's data, Engine
# secret and log, which can hold peer addresses; nothing in it is published or printed, except
# the Go service's fatal lines with every address redacted. Run on a disposable machine: start
# installs system services. Needs jq, curl and python3.12 besides the installer's tools.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bench=$(cd "$here/../../bench" && pwd)
out=${CONFORMANCE_OUT:?set CONFORMANCE_OUT}
private=${CONFORMANCE_PRIVATE:?set CONFORMANCE_PRIVATE}
mkdir -p "$out"
# check-service-install.sh appends its own result lines here too.
export CHECK_RESULTS=$out/results.txt
unit=litepulse.service
record=/var/lib/litepulse/service.json
trace_file=/var/lib/litepulse/request-trace.jsonl
trace_enabled=${CONFORMANCE_TRACE_REQUESTS:-0}
dial_mode=${CONFORMANCE_DIAL_MODE:-default}
recovery_enabled=${CONFORMANCE_RECOVERY:-0}

say() {
  echo "$phase: $*"
  echo "$phase: $*" >> "$CHECK_RESULTS"
}

fail() {
  say "FAIL $*" >&2
  exit 1
}

# Seconds since START (a `date +%s.%N` reading), to the millisecond.
since() {
  awk -v start="$1" -v end="$(date +%s.%N)" 'BEGIN { printf "%.3f", end - start }'
}

# Seconds left before DEADLINE (seconds since the epoch); fails once it has passed.
remaining() {
  local left=$(($1 - $(date +%s)))
  [ "$left" -gt 0 ] || fail "the deadline has passed"
  echo "$left"
}

comparison_deadline() {
  local reserve=0
  if [ "$recovery_enabled" = 1 ]; then
    reserve=$(python3.12 -B "$bench/dial_conformance.py" reserve) || return
  fi
  echo "$((CHECK_DEADLINE - reserve))"
}

# A limit named in bench/compare.py, where its reason is written.
compare_limit() {
  (cd "$bench" && python3.12 -B -c "import compare; print(compare.$1)")
}

# The Go service's fatal and critical lines, with every non-loopback address, enode, home
# path, host and user name redacted (bench/scan_results.py), then FAIL with the reason.
go_failure() {
  (cd "$bench" && python3.12 -B -c '
import sys
from scan_results import sanitize
for line in open(sys.argv[1], errors="replace"):
    if line.startswith(("fatal:", "Fatal:", "CRIT")):
        print("the Go service logged:", sanitize(line.rstrip()))
' "$private/go.log") >&2 || true
  fail "$@"
}

# Stops the process group that NAME.pid leads: SIGTERM, then SIGKILL once STOP_SECONDS pass.
stop() {
  local file=$private/$1.pid pid
  [ -f "$file" ] || return 0
  pid=$(cat "$file")
  kill -TERM -- "-$pid" 2> /dev/null || true
  timeout "$(compare_limit STOP_SECONDS)" tail --pid="$pid" -f /dev/null || kill -KILL -- "-$pid" 2> /dev/null || true
  rm "$file"
}

phase=${1:-}
shift || true
case $phase in
  start)
    archive=$(realpath "${1:?archive}")
    go=$(realpath "${2:?Go service}")
    shift 2
    install -d -m 700 "$private"
    case $dial_mode in
      default|adaptive|signed|fork) ;;
      *) fail "invalid dial mode" ;;
    esac
    case $recovery_enabled:$trace_enabled in
      0:*|1:1) ;;
      *) fail "recovery measurement requires request tracing" ;;
    esac
    compare_until=$(comparison_deadline)
    ready_deadline=$((compare_until - $(cd "$bench" && python3.12 -B conformance.py reserve)))
    remaining "$ready_deadline" > /dev/null
    # journalctl's --since takes seconds since the epoch after an @.
    date +%s > "$private/started"
    # LitePulse's resident memory, from before its unit starts until finish, sampled at the
    # readiness polling interval.
    setsid "$0" sample-memory < /dev/null > /dev/null 2>&1 &
    echo $! > "$private/sampler.pid"
    if [ "$trace_enabled" = 1 ] || [ "$dial_mode" != default ]; then
      # The installer starts LitePulse. Supply the measurement environment
      # before that first start.
      dropin=/run/systemd/system/litepulse.service.d
      sudo install -d "$dropin"
      {
        printf '[Service]\n'
        if [ "$trace_enabled" = 1 ]; then
          printf 'Environment=LITEPULSE_TRACE_REQUESTS=%s\n' "$trace_file"
        fi
        if [ "$dial_mode" != default ]; then
          printf 'Environment=LITEPULSE_PEER_POLICY=%s\n' "$dial_mode"
        fi
        if [ "$recovery_enabled" = 1 ]; then
          printf 'Environment=LITEPULSE_CONFORMANCE_RECOVERY=1\n'
        fi
        if [ "${CONFORMANCE_MEASURE_PEER_ORDER:-0}" = 1 ]; then
          printf 'Environment=LITEPULSE_MEASURE_PEER_ORDER=1\n'
        fi
      } | sudo tee "$dropin/conformance-trace.conf" > /dev/null
    fi
    CHECK_DEADLINE=$ready_deadline "$here/check-service-install.sh" root "$archive" "$@"

    beacon=$(sudo jq -r .beaconPort "$record")
    # PULSELITE_ variables would override the Go service's defaults, as compare.py also guards.
    if compgen -e | grep -q '^PULSELITE_'; then fail "a PULSELITE_ variable is set"; fi
    (umask 077 && python3.12 -c 'import secrets; print(secrets.token_hex(32))' > "$private/jwt.hex")
    started=$(date +%s.%N)
    # The default mode: rpc, devp2p discovery from the PulseChain bootnodes, its default p2p port.
    # Only the HTTP listeners move to loopback ports the system picks, beside LitePulse's.
    setsid "$go" --datadir "$private/go" --authrpc.jwtsecret "$private/jwt.hex" \
      --beacon "http://127.0.0.1:$beacon" --rpc.addr 127.0.0.1 --rpc.port 0 \
      --authrpc.addr 127.0.0.1 --authrpc.port 0 --metrics.addr 127.0.0.1:0 \
      < /dev/null > "$private/go.log" 2>&1 &
    echo $! > "$private/go.pid"
    (cd "$bench" && python3.12 -B conformance.py go-listeners --log "$private/go.log" \
      --pid "$(cat "$private/go.pid")" --deadline "$ready_deadline") > "$private/listeners.json" \
      || go_failure "the Go service did not open its listeners"
    # The Go service takes its heads from an Engine API client; lighthouse drives LitePulse's.
    setsid python3.12 -B "$bench/head_feed.py" --beacon "http://127.0.0.1:$beacon" \
      --engine "$(jq -r .engine "$private/listeners.json")" --jwt "$private/jwt.hex" \
      < /dev/null > "$out/head-feed.jsonl" 2> "$private/head-feed.log" &
    echo $! > "$private/head-feed.pid"
    poll=$(compare_limit READY_POLL_SECONDS)
    until curl -fs -o /dev/null "$(jq -r .metrics "$private/listeners.json")/ready"; do
      [ -d "/proc/$(cat "$private/go.pid")" ] || go_failure "the Go service exited before it was ready"
      [ "$(date +%s)" -lt "$ready_deadline" ] || go_failure "the Go service was not ready before the deadline"
      sleep "$poll"
    done
    say "PASS the Go service answered /ready $(since "$started") s after its start" \
      "(polled every $poll s), in its default discovery mode"
    ;;
  sample-memory)
    poll=$(compare_limit READY_POLL_SECONDS)
    while :; do
      pid=$(systemctl show -p MainPID --value "$unit" 2> /dev/null || echo 0)
      if [ "${pid:-0}" -gt 0 ]; then
        rss=$(sed -n 's/^VmRSS:[[:space:]]*\([0-9]*\) kB$/\1/p' "/proc/$pid/status" 2> /dev/null || true)
        [ -z "$rss" ] || echo "$(date +%s) $pid $rss" >> "$out/memory-samples.txt"
      fi
      sleep "$poll"
    done
    ;;
  compare)
    driver=$(realpath "${1:?driver}")
    listen=$(sudo jq -r .listen "$record")
    compare_until=$(comparison_deadline)
    rc=0
    (cd "$bench" && python3.12 -B conformance.py run \
      --upstream "$(jq -r .rpc "$private/listeners.json")" \
      --upstream-ready "$(jq -r .metrics "$private/listeners.json")/ready" \
      --candidate "http://$listen" --candidate-ready "http://$listen/ready" \
      --driver "$driver" --out "$out/conformance" --deadline "$compare_until") > "$private/verdict.txt" || rc=$?
    while read -r line; do say "$line"; done < "$private/verdict.txt"
    [ "$rc" = 0 ] || fail "the comparison did not pass (exit $rc)"
    ;;
  recover)
    [ "$recovery_enabled" = 1 ] || fail "recovery measurement is not enabled"
    remaining "$CHECK_DEADLINE" > /dev/null
    listen=$(sudo jq -r .listen "$record")
    python3.12 -B "$bench/dial_conformance.py" recover \
      --candidate "http://$listen" --deadline "$CHECK_DEADLINE" --out "$out/recovery-probe.json"
    ;;
  finish)
    stop head-feed
    stop sampler
    stop go
    status=0
    if [ -s "$out/memory-samples.txt" ]; then
      pid=$(systemctl show -p MainPID --value "$unit")
      hwm=$(sudo sed -n 's/^VmHWM:[[:space:]]*\([0-9]*\) kB$/\1/p' "/proc/$pid/status" 2> /dev/null || true)
      peak=$(systemctl show -p MemoryPeak --value "$unit")
      restarts=$(systemctl show -p NRestarts --value "$unit")
      # /proc reports kB, meaning KiB. memory.json is in bytes; the line, in MB (10^6 bytes).
      line=$(python3.12 -B - "$out/memory-samples.txt" "$hwm" "$peak" "$restarts" \
        "$(compare_limit READY_POLL_SECONDS)" "$out/memory.json" << 'EOF'
import json, statistics, sys
samples, hwm, peak, restarts, poll, output = sys.argv[1:]
rss = [int(line.split()[2]) * 1024 for line in open(samples) if line.strip()]
summary = {
    "vmrss_samples": len(rss), "sample_interval_seconds": int(poll),
    "vmrss_bytes": {"min": min(rss), "median": statistics.median(rss), "max": max(rss), "last": rss[-1]},
    "vmhwm_bytes": int(hwm) * 1024 if hwm else None,
    "memory_peak_bytes": int(peak) if peak.isdigit() else None,
    "restarts": int(restarts),
}
open(output, "w").write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
mb = lambda value: "unread" if value is None else f"{value / 1e6:,.1f} MB"
print(f"NOTE LitePulse resident memory: {len(rss)} VmRSS samples every {poll} s, median "
      f"{mb(statistics.median(rss))}, max {mb(max(rss))}; VmHWM {mb(summary['vmhwm_bytes'])}; "
      f"MemoryPeak of its unit {mb(summary['memory_peak_bytes'])}; restarts {restarts}")
EOF
      )
      say "$line"
      [ "$restarts" = 0 ] || { say "FAIL $unit restarted $restarts times during the run" >&2; status=1; }
    fi
    if [ -f "$private/started" ] && [ -x /usr/local/bin/litepulse ]; then
      "$here/check-service-install.sh" logs "$(cat "$private/started")" || status=1
    fi
    if [ "$trace_enabled" = 1 ] && sudo test -f "$trace_file"; then
      # Stop after the memory and restart sample, so the writer drains before copying.
      sudo systemctl stop "$unit" || status=1
      sudo install -m 600 -o "$(id -u)" -g "$(id -g)" "$trace_file" "$out/request-trace.jsonl" || status=1
    fi
    exit "$status"
    ;;
  scan)
    python3.12 -B "$bench/scan_results.py" "$out" \
      || fail "the results folder holds an address, enode, home path, host or user name"
    say "PASS the results folder holds no address, enode, home path, host or user name"
    ;;
  *)
    # The comment block at the top of this file.
    awk 'NR > 1 && /^#/ { print; next } NR > 1 { exit }' "$0" >&2
    exit 2
    ;;
esac
