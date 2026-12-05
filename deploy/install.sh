#!/bin/sh
# Installs LitePulse and a local lighthouse-pulse consensus client as two
# background services on Linux with systemd, then waits until LitePulse answers
# a verified balance read.
#
#   curl -fsSL https://raw.githubusercontent.com/TheDarkLightX/LitePulse/main/deploy/install.sh | sh
#
# Run as root, the services are system services that start at boot. Run as
# another user, they are that user's services, which start at login, or at
# boot once lingering is on (the install turns it on where it is allowed).
#
# Options:
#   --archive FILE   install LitePulse from a release archive already on this
#                    machine; FILE.sha256 must sit beside it
#   --no-wait        return once the services are started
#   Other options go to `litepulse service install`, for example
#   --network pulsechain-testnet-v4 or --listen 127.0.0.1:8546.
#
# Environment: LITEPULSE_VERSION selects the release to download.
# LITEPULSE_WAIT=SECONDS bounds the wait for the verified read; without it the
# installer waits until the read is verified or a service fails, and Ctrl-C
# ends only the wait.
set -eu

LITEPULSE_VERSION=${LITEPULSE_VERSION:-v0.1.0}
REPOSITORY=https://github.com/TheDarkLightX/LitePulse
# lighthouse-pulse v2.5.1, the version the Compose stack runs. The checksums
# were taken from the release's portable archives, downloaded on 2026-12-05.
LIGHTHOUSE_VERSION=v2.5.1
LIGHTHOUSE_BASE=https://gitlab.com/pulsechaincom/lighthouse-pulse/-/jobs/13717573284/artifacts/raw/bin
LIGHTHOUSE_SHA256_X86_64=687ac0ff9fa690bdea470693013d86855ccba96ad0fe71bde86730faa05afb9b
LIGHTHOUSE_SHA256_AARCH64=22ebf9d90a7bee06aac4d0ee84dfb8ec5ee74ab4e5cf8c25a3155ef558251e94
WAIT=${LITEPULSE_WAIT:-}

fail() {
  echo "install: $*" >&2
  exit 1
}

archive=""
wait=yes
want_archive=no
for arg in "$@"; do
  shift
  if [ "$want_archive" = yes ]; then
    archive=$arg
    want_archive=no
    continue
  fi
  case $arg in
    --archive) want_archive=yes ;;
    --archive=*) archive=${arg#--archive=} ;;
    --no-wait) wait=no ;;
    *) set -- "$@" "$arg" ;;
  esac
done
[ "$want_archive" = no ] || fail "--archive needs a file"
case $WAIT in
  *[!0-9]*) fail "LITEPULSE_WAIT must be a whole number of seconds" ;;
esac

[ "$(uname -s)" = Linux ] || fail "this installer supports Linux with systemd; for other systems see $REPOSITORY/blob/main/crates/litepulse/QUICKSTART.md#other-systems"
[ -d /run/systemd/system ] || fail "systemd is not running on this machine"
case $(uname -m) in
  x86_64 | amd64) arch=x86_64 lighthouse_sha256=$LIGHTHOUSE_SHA256_X86_64 ;;
  aarch64 | arm64) arch=aarch64 lighthouse_sha256=$LIGHTHOUSE_SHA256_AARCH64 ;;
  *) fail "no release for $(uname -m)" ;;
esac
for tool in tar sha256sum perl; do
  command -v "$tool" > /dev/null || fail "$tool is required"
done
# get URL FILE downloads once and leaves the response headers in $work/headers.
if command -v curl > /dev/null; then
  get() { curl -fsSL -D "$work/headers" -o "$2" "$1"; }
elif command -v wget > /dev/null; then
  get() { wget -q -S -O "$2" "$1" 2> "$work/headers"; }
else
  fail "curl or wget is required"
fi

# fetch URL FILE downloads, and waits once if the server asks. GitLab.com
# answers 429 with a Retry-After header (seconds until the quota resets) once
# an address has made 60 unauthenticated requests in an hour, as its
# rate-limit documentation says; after that wait the quota is new, so one
# more try follows.
fetch() {
  get "$1" "$2" && return 0
  pause=$(tr -d '\r' < "$work/headers" | sed -n 's/^ *[Rr]etry-[Aa]fter: *\([0-9][0-9]*\)$/\1/p' | tail -n 1)
  [ -n "$pause" ] || return 1
  echo "The server asks this address to wait $pause s (a rate limit); waiting. Ctrl-C stops the install."
  sleep "$pause"
  get "$1" "$2"
}

started=$(date +%s)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ -n "$archive" ]; then
  [ -f "$archive" ] && [ -f "$archive.sha256" ] || fail "$archive and $archive.sha256 are required"
  cp "$archive" "$archive.sha256" "$work/"
  archive=$(basename "$archive")
else
  archive=litepulse-$LITEPULSE_VERSION-$arch-unknown-linux-musl.tar.gz
  echo "Downloading LitePulse $LITEPULSE_VERSION"
  fetch "$REPOSITORY/releases/download/$LITEPULSE_VERSION/$archive" "$work/$archive" \
    || fail "no release archive $archive; build from source (QUICKSTART.md) or pass --archive FILE"
  fetch "$REPOSITORY/releases/download/$LITEPULSE_VERSION/$archive.sha256" "$work/$archive.sha256" \
    || fail "the release has no checksum for $archive"
fi
(cd "$work" && sha256sum -c --quiet "$archive.sha256") || fail "LitePulse archive checksum mismatch"
mkdir "$work/litepulse"
tar -xzf "$work/$archive" -C "$work/litepulse"
litepulse=$(find "$work/litepulse" -type f -name litepulse | head -n 1)
[ -n "$litepulse" ] || fail "no litepulse program in $archive"

lighthouse_archive=lighthouse-$LIGHTHOUSE_VERSION-$arch-unknown-linux-gnu-portable.tar.gz
echo "Downloading lighthouse-pulse $LIGHTHOUSE_VERSION"
fetch "$LIGHTHOUSE_BASE/$lighthouse_archive" "$work/$lighthouse_archive" \
  || fail "could not download $lighthouse_archive"
echo "$lighthouse_sha256  $lighthouse_archive" > "$work/lighthouse.sha256"
(cd "$work" && sha256sum -c --quiet lighthouse.sha256) || fail "lighthouse-pulse archive checksum mismatch"
mkdir "$work/lighthouse"
tar -xzf "$work/$lighthouse_archive" -C "$work/lighthouse"
echo "Downloaded and checked both archives $(($(date +%s) - started)) s after the start"

"$litepulse" service install --lighthouse "$work/lighthouse/lighthouse" "$@"

if [ "$(id -u)" = 0 ]; then
  installed=/usr/local/bin/litepulse
else
  installed=$HOME/.local/bin/litepulse
fi
if [ "$wait" = no ]; then
  echo "Started in $(($(date +%s) - started)) s. Check with: $installed service status"
  exit 0
fi
if [ -n "$WAIT" ]; then
  echo "Waiting up to $WAIT s for a verified answer"
else
  echo "Waiting for a verified answer; Ctrl-C ends the wait, and the services keep running"
fi
# $WAIT is empty or digits (checked above); unquoted, it adds nothing or one argument.
# shellcheck disable=SC2086
if "$installed" service status --wait $WAIT; then
  echo "LitePulse answered a verified read $(($(date +%s) - started)) s after the install started."
else
  echo "Not verified yet after $(($(date +%s) - started)) s. The services keep trying; check with: $installed service status" >&2
  exit 1
fi
