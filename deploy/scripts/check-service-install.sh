#!/usr/bin/env bash
# Checks the one-command install on a Linux machine with systemd, one phase per call:
#
#   check-service-install.sh root ARCHIVE [INSTALL OPTIONS]   install as root from an empty folder
#   check-service-install.sh restart                          kill each service; it must come back
#   check-service-install.sh upgrade ARCHIVE [OPTIONS]        install again; the state must stay
#   check-service-install.sh boot                             both services are enabled at boot
#   check-service-install.sh uninstall                        uninstall --purge leaves nothing
#   check-service-install.sh user ARCHIVE [INSTALL OPTIONS]   install as this user with lingering on
#
# ARCHIVE is a release archive with ARCHIVE.sha256 beside it. CHECK_DEADLINE (seconds since
# the epoch) bounds every wait. Each result line is also appended to CHECK_RESULTS when it
# is set. The phases print no service logs, so no peer address reaches the output. Run on
# a disposable machine: the phases install and remove system services, an account and
# files under /usr/local and /var/lib.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
installer=$here/../install.sh
units=(litepulse.service litepulse-lighthouse.service)

# Prints one result line, named by its phase, and appends it to CHECK_RESULTS when that is set.
say() {
  echo "$phase: $*"
  if [ -n "${CHECK_RESULTS:-}" ]; then echo "$phase: $*" >> "$CHECK_RESULTS"; fi
}

fail() {
  say "FAIL $*" >&2
  exit 1
}

# Seconds since START (a `date +%s.%N` reading), to the millisecond.
since() {
  awk -v start="$1" -v end="$(date +%s.%N)" 'BEGIN { printf "%.3f", end - start }'
}

remaining() {
  local left=$((${CHECK_DEADLINE:?set CHECK_DEADLINE} - $(date +%s)))
  [ "$left" -gt 0 ] || fail "the deadline has passed"
  echo "$left"
}

# Runs the installer from a new empty folder and reports the elapsed time.
install_from_empty() {
  local archive=$1
  shift
  local empty
  empty=$(mktemp -d)
  cd "$empty"
  local start took output
  output=$(mktemp)
  start=$(date +%s.%N)
  "$@" "$installer" --archive "$archive" "${extra[@]}" | tee "$output"
  took=$(since "$start")
  cd /
  rmdir "$empty" || fail "the installer left files in the folder it was run from"
  say "PASS one command from an empty folder to a verified read: $took s"
  # The installer's own lines on the downloads, including any wait a server asked for.
  { grep -E '^(Downloaded and checked|The server answered)' "$output" || true; } |
    while read -r line; do say "NOTE $line"; done
  rm "$output"
}

phase=${1:-}
shift || true
case $phase in
  root)
    archive=$(realpath "${1:?archive}")
    shift
    extra=("$@")
    # An assignment, so that a passed deadline stops the script (set -e).
    wait=$(remaining)
    install_from_empty "$archive" sudo env LITEPULSE_WAIT="$wait" sh
    ;;
  restart)
    for unit in "${units[@]}"; do
      before=$(systemctl show -p NRestarts --value "$unit")
      pid=$(systemctl show -p MainPID --value "$unit")
      [ "$pid" -gt 0 ] || fail "$unit has no main process"
      killed=$(date +%s.%N)
      sudo kill -9 "$pid"
      # The state is read once a second, the resolution of the time reported.
      until [ "$(systemctl show -p NRestarts --value "$unit")" -gt "$before" ] \
        && [ "$(systemctl show -p SubState --value "$unit")" = running ]; do
        remaining > /dev/null
        sleep 1
      done
      say "PASS $unit running again after kill -9: $(since "$killed") s," \
        "NRestarts $(systemctl show -p NRestarts --value "$unit")," \
        "RestartUSec $(systemctl show -p RestartUSec --value "$unit")"
    done
    wait=$(remaining)
    start=$(date +%s.%N)
    /usr/local/bin/litepulse service status --wait "$wait"
    say "PASS verified read again: $(since "$start") s after both restarts"
    ;;
  upgrade)
    # OPTIONS are the installer's own (such as --lighthouse-archive); no
    # service option is passed, so the recorded choices must carry over.
    archive=$(realpath "${1:?archive}")
    shift
    extra=("$@")
    # The JWT secret, LitePulse's node key and the recorded install choices.
    kept=(/var/lib/litepulse/jwt.hex /var/lib/litepulse/litepulse/nodekey /var/lib/litepulse/service.json)
    before=$(sudo sha256sum "${kept[@]}")
    wait=$(remaining)
    install_from_empty "$archive" sudo env LITEPULSE_WAIT="$wait" sh
    [ "$(sudo sha256sum "${kept[@]}")" = "$before" ] || fail "the upgrade changed a kept file"
    say "PASS the upgrade kept the JWT secret, the node key and the recorded choices"
    ;;
  boot)
    wants=$(systemctl show -p Wants --value multi-user.target)
    for unit in "${units[@]}"; do
      [ "$(systemctl is-enabled "$unit")" = enabled ] || fail "$unit is not enabled"
      [[ " $wants " == *" $unit "* ]] || fail "multi-user.target does not want $unit"
      say "PASS $unit enabled and wanted by multi-user.target," \
        "MemoryPeak $(systemctl show -p MemoryPeak --value "$unit") bytes"
      say "NOTE $(systemd-analyze security --no-pager "$unit" | tail -n 1)"
    done
    say "NOTE the boot start is read from the unit state; no reboot was run"
    ;;
  uninstall)
    sudo /usr/local/bin/litepulse service uninstall --purge
    for path in /usr/local/bin/litepulse /usr/local/lib/litepulse /var/lib/litepulse \
      /etc/systemd/system/litepulse.service /etc/systemd/system/litepulse-lighthouse.service; do
      [ ! -e "$path" ] || fail "$path remains"
    done
    ! id litepulse > /dev/null 2>&1 || fail "the litepulse account remains"
    [ -z "$(systemctl list-unit-files --no-legend 'litepulse*')" ] || fail "a litepulse unit remains"
    say "PASS uninstall --purge left no program, unit, data or account"
    ;;
  user)
    archive=$(realpath "${1:?archive}")
    shift
    extra=("$@")
    sudo loginctl enable-linger "$(id -un)"
    runtime=/run/user/$(id -u)
    until [ -S "$runtime/systemd/private" ]; do
      remaining > /dev/null
      sleep 1
    done
    export XDG_RUNTIME_DIR=$runtime
    wait=$(remaining)
    install_from_empty "$archive" env LITEPULSE_WAIT="$wait" sh
    wants=$(systemctl --user show -p Wants --value default.target)
    for unit in "${units[@]}"; do
      [ "$(systemctl --user is-enabled "$unit")" = enabled ] || fail "user $unit is not enabled"
      [[ " $wants " == *" $unit "* ]] || fail "default.target does not want user $unit"
    done
    say "PASS user services enabled and wanted by default.target, lingering on"
    "$HOME/.local/bin/litepulse" service uninstall --purge
    for path in "$HOME/.local/bin/litepulse" "$HOME/.local/lib/litepulse" "$HOME/.local/share/litepulse" \
      "$HOME/.config/systemd/user/litepulse.service" "$HOME/.config/systemd/user/litepulse-lighthouse.service"; do
      [ ! -e "$path" ] || fail "$path remains"
    done
    say "PASS user uninstall --purge left no program, unit or data"
    ;;
  *)
    # The comment block at the top of this file.
    awk 'NR > 1 && /^#/ { print; next } NR > 1 { exit }' "$0" >&2
    exit 2
    ;;
esac
