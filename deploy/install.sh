#!/bin/sh
# The LitePulse installer. Its usage text comes first, in a function, because
# under `curl ... | sh` the script is not a file that --help could read.
usage() {
  cat << 'EOF'
Installs LitePulse and a local lighthouse-pulse consensus client as two
services on Linux with systemd. Continuous writes can wear an SSD. Choose
manual, once or auto at the prompt. A missing answer installs stopped.

  curl -fsSL https://raw.githubusercontent.com/TheDarkLightX/LitePulse/main/deploy/install.sh | sh
  curl -fsSL https://raw.githubusercontent.com/TheDarkLightX/LitePulse/main/deploy/install.sh | sh -s -- OPTIONS

Run as root for system services or as another user for user services.
Automatic startup is opt-in on each install, including upgrades.
The v0.2.0 binary lacks these protections. While it is the default, the
installer offers a local build to non-root users with Git, Rust and a C
toolchain. Declining or ignoring that separate prompt cancels the install.

Options:
  -h, --help       print this text and exit, before any check or download
  --from-source    opt in to compiling the pinned v0.2.0 fix as a regular user
  --archive FILE   install LitePulse from a release archive already on this
                   machine; FILE.sha256 must sit beside it
  --lighthouse-archive FILE
                   use a lighthouse-pulse portable archive already on this
                   machine; it must match the checksum in this installer
  --manual         install stopped and disable automatic startup
  --start-once     run now in the background without automatic startup
  --autostart      run now and at boot or login (requests user lingering)
  --no-wait        skip waiting for a verified read when starting
  --dry-run        prepare the executables, print the two unit
                   files the install would write, and exit without binding
                   ports, installing or starting services
  Service options: --network NAME, --listen IP:PORT, --engine-port PORT,
                   --beacon-port PORT, and --p2p-port PORT.

The archive options also accept --archive=FILE and --lighthouse-archive=FILE.
Option names and required values are checked before any download. The
install plan is checked before the lighthouse-pulse archive is downloaded.

Environment: LITEPULSE_VERSION selects the release to download.
LITEPULSE_WAIT=SECONDS bounds the wait for the verified read; without it the
installer waits until the read is verified or a service fails, and Ctrl-C
ends only the wait.
EOF
}
set -eu

LITEPULSE_VERSION=${LITEPULSE_VERSION:-v0.2.0}
REPOSITORY=https://github.com/TheDarkLightX/LitePulse
# lighthouse-pulse v2.5.1, the version the Compose stack runs. The release
# publishes no checksums (its four asset links name only the programs), so
# these are the SHA-256 of its portable archives as downloaded on 2026-12-05.
LIGHTHOUSE_VERSION=v2.5.1
LIGHTHOUSE_BASE=https://gitlab.com/pulsechaincom/lighthouse-pulse/-/jobs/13717573284/artifacts/raw/bin
LIGHTHOUSE_SHA256_X86_64=687ac0ff9fa690bdea470693013d86855ccba96ad0fe71bde86730faa05afb9b
LIGHTHOUSE_SHA256_AARCH64=22ebf9d90a7bee06aac4d0ee84dfb8ec5ee74ab4e5cf8c25a3155ef558251e94
WAIT=${LITEPULSE_WAIT:-}
# Download retries stop once their waits would pass an hour: GitLab.com counts
# an address's unauthenticated requests per hour (60 each hour, its rate-limit
# documentation), so after an hour the address has a new quota.
RETRY_WINDOW=3600

fail() {
  echo "install: $*" >&2
  exit 1
}

archive=""
lighthouse_local=""
wait=yes
dry_run=no
startup=""
from_source=no
# Check option names and arity before doing any archive work. Rust checks
# the service values against the effective install record.
want=""
for arg in "$@"; do
  shift
  if [ -n "$want" ]; then
    case $arg in
      "" | -*)
        fail "$want needs a value. Run the installer with --help for the accepted format." ;;
    esac
    case $want in
      --archive) archive=$arg ;;
      --lighthouse-archive) lighthouse_local=$arg ;;
      *) set -- "$@" "$want" "$arg" ;;
    esac
    want=""
    continue
  fi
  case $arg in
    --archive | --lighthouse-archive | --network | --listen | --engine-port | --beacon-port | --p2p-port)
      want=$arg ;;
    --archive=*)
      archive=${arg#--archive=}
      [ -n "$archive" ] || fail "--archive needs a file. Supply a release archive and its checksum." ;;
    --lighthouse-archive=*)
      lighthouse_local=${arg#--lighthouse-archive=}
      [ -n "$lighthouse_local" ] || fail "--lighthouse-archive needs a file. Supply the portable archive." ;;
    -h | --help) usage && exit 0 ;;
    --manual | --start-once | --autostart)
      [ -z "$startup" ] || fail "choose only one of --manual, --start-once or --autostart"
      startup=$arg
      set -- "$@" "$arg" ;;
    --from-source) from_source=yes ;;
    --no-wait) wait=no ;;
    --dry-run) dry_run=yes && set -- "$@" "$arg" ;;
    *) fail "$arg is not an install option. Run the installer with --help." ;;
  esac
done
[ -z "$want" ] || fail "$want needs a value. Run the installer with --help for the accepted format."
if [ "$from_source" = yes ] && { [ -n "$archive" ] || [ "$LITEPULSE_VERSION" != v0.2.0 ]; }; then
  fail "--from-source is only for the v0.2.0 transition. Omit --archive and version overrides."
fi
case $WAIT in
  *[!0-9]*) fail "LITEPULSE_WAIT must be a whole number of seconds. Set it to a whole number or unset it." ;;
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

# The last HTTP status code and Retry-After seconds in $work/headers, if any.
status() { tr -d '\r' < "$work/headers" | sed -n 's/^ *HTTP\/[0-9.]* \([0-9][0-9][0-9]\).*/\1/p' | tail -n 1; }
retry_after() { tr -d '\r' < "$work/headers" | sed -n 's/^ *[Rr]etry-[Aa]fter: *\([0-9][0-9]*\)$/\1/p' | tail -n 1; }

# fetch URL FILE downloads. After a transient answer (408, 429, 500, 502, 503
# or 504, the codes curl's --retry treats as transient) it waits as long as
# the server's Retry-After says, or else 1 s doubling each time (curl's own
# retry backoff), and tries again, until the waits would pass RETRY_WINDOW.
# Any other failure stops at once.
fetch() {
  waited=0
  delay=1
  while :; do
    : > "$work/headers"
    get "$1" "$2" && return 0
    code=$(status)
    case $code in
      408 | 429 | 500 | 502 | 503 | 504) ;;
      *) return 1 ;;
    esac
    pause=$(retry_after)
    [ -n "$pause" ] || pause=$delay
    if [ $((waited + pause)) -gt "$RETRY_WINDOW" ]; then
      echo "The server answered $code and asks for $pause s more; the installer waits at most $RETRY_WINDOW s in all." >&2
      return 1
    fi
    echo "The server answered $code; waiting $pause s before trying again. Ctrl-C stops the install."
    sleep "$pause"
    waited=$((waited + pause))
    delay=$((delay * 2))
  done
}

started=$(date +%s)
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
trap 'rm -rf "$work"' EXIT

# Temporary bridge until the release pin includes startup consent. Never run
# the v0.2.0 service installer or start an expensive build without permission.
if [ -z "$archive" ] && [ "$LITEPULSE_VERSION" = v0.2.0 ]; then
  echo "LitePulse v0.2.0 starts services automatically and can cause repeated SSD writes." >&2
  guide=$REPOSITORY/blob/main/crates/litepulse/QUICKSTART.md
  [ "$(id -u)" != 0 ] || fail "Build as a regular user first, then use --archive for system services. See $guide"
  for tool in git cargo cc; do
    command -v "$tool" > /dev/null || fail "The corrected build needs $tool. See $guide for build and Docker options."
  done
  if [ "$from_source" != yes ]; then
    echo "Building the fix downloads source and dependencies and writes temporary build files." >&2
    answer=""
    if [ -t 2 ] && ( : </dev/tty ) 2>/dev/null; then
      printf 'Type build to compile locally with Git and Cargo, or press Enter to cancel: ' >&2
      IFS= read -r answer </dev/tty || answer=""
    fi
    [ "$answer" = build ] || fail "Nothing installed. Use --from-source to opt in or --archive with a compatible build."
  fi
  revision=d512982e3cf7eb1ad68fb6b99bb8198f7092a907
  echo "Building LitePulse from $revision"
  (
    unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
    git init -q "$work/source"
    cd "$work/source"
    git fetch -q --depth=1 "$REPOSITORY.git" "$revision"
    git checkout -q --detach "$revision"
    [ "$(git rev-parse HEAD)" = "$revision" ] || fail "Unexpected source revision"
    cargo build --release --locked -p litepulse --target-dir "$work/target"
  ) </dev/null
  litepulse=$work/target/release/litepulse
else
  if [ -n "$archive" ]; then
    [ -f "$archive" ] && [ -f "$archive.sha256" ] ||
      fail "--archive needs the release archive and its adjacent .sha256 file. Supply both files."
    cp -- "$archive" "$archive.sha256" "$work/"
    archive=$(basename "$archive")
  else
    archive=litepulse-$LITEPULSE_VERSION-$arch-unknown-linux-musl.tar.gz
    echo "Downloading LitePulse $LITEPULSE_VERSION"
    release=$REPOSITORY/releases/download/$LITEPULSE_VERSION
    fetch "$release/$archive" "$work/$archive" \
      || fail "could not download $release/$archive. Run the installer again later, or pass --archive FILE with that archive downloaded another way (FILE.sha256 beside it), or build from source (QUICKSTART.md)"
    fetch "$release/$archive.sha256" "$work/$archive.sha256" \
      || fail "could not download $release/$archive.sha256. Run the installer again later, or pass --archive FILE with the archive and its .sha256 file downloaded another way"
  fi
  # Consume exactly one digest and check the archive selected above. Do not
  # let a checksum sidecar choose a different file to hash.
  expected=$(awk '
    NR == 1 && length($1) == 64 && $1 ~ /^[[:xdigit:]]+$/ { digest = tolower($1) }
    END { if (NR != 1 || digest == "") exit 1; print digest }
  ' "$work/$archive.sha256") ||
    fail "The LitePulse checksum file must contain one SHA-256 digest. Use the checksum for the selected release archive."
  actual=$(sha256sum < "$work/$archive")
  [ "${actual%% *}" = "$expected" ] ||
    fail "LitePulse archive checksum mismatch. Supply the archive and checksum from the same release."
  mkdir "$work/litepulse"
  tar -xzf "$work/$archive" -C "$work/litepulse" ||
    fail "The LitePulse archive could not be unpacked. Download the release archive again."
  litepulse=$(find "$work/litepulse" -type f -name litepulse)
  case $litepulse in
    "" | *'
'*) fail "The release archive must contain exactly one litepulse executable. Use the packaged archive for this architecture." ;;
  esac
  [ -x "$litepulse" ] ||
    fail "The release archive's litepulse file is not executable. Use the packaged archive for this architecture."
fi

# A planning run catches invalid service values before obtaining the
# larger consensus archive. It needs no consensus executable.
"$litepulse" service install --lighthouse "$work/lighthouse/lighthouse" "$@" --dry-run > /dev/null

# An old executable always enables both units, even with no terminal. Never
# let an older downloaded release silently opt a user into that behaviour.
if [ "$dry_run" = no ] && ! "$litepulse" service --help | grep -q -- '--manual'; then
  fail "This archive predates startup consent and the write guard. Use --archive with a build that supports --manual. Nothing was installed."
fi

lighthouse_archive=lighthouse-$LIGHTHOUSE_VERSION-$arch-unknown-linux-gnu-portable.tar.gz
if [ -n "$lighthouse_local" ]; then
  [ -f "$lighthouse_local" ] ||
    fail "--lighthouse-archive needs the lighthouse-pulse portable archive. Supply that file."
  cp -- "$lighthouse_local" "$work/$lighthouse_archive"
else
  echo "Downloading lighthouse-pulse $LIGHTHOUSE_VERSION"
  fetch "$LIGHTHOUSE_BASE/$lighthouse_archive" "$work/$lighthouse_archive" \
    || fail "could not download $LIGHTHOUSE_BASE/$lighthouse_archive. Run the installer again later, or pass --lighthouse-archive FILE with that file downloaded another way; it is checked against the same checksum"
fi
echo "$lighthouse_sha256  $lighthouse_archive" > "$work/lighthouse.sha256"
(cd "$work" && sha256sum -c --quiet lighthouse.sha256) ||
  fail "lighthouse-pulse archive checksum mismatch. Supply the portable archive matching this installer."
mkdir "$work/lighthouse"
tar -xzf "$work/$lighthouse_archive" -C "$work/lighthouse" ||
  fail "The lighthouse-pulse archive could not be unpacked. Download the portable archive again."
[ -f "$work/lighthouse/lighthouse" ] && [ -x "$work/lighthouse/lighthouse" ] ||
  fail "The portable archive needs an executable named lighthouse at its top level. Use the portable archive for this architecture."
echo "Prepared LitePulse and checked lighthouse-pulse $(($(date +%s) - started)) s after the start"

# The service command owns startup and the wait. A stopped install never waits.
if [ "$wait" = yes ] && [ "$dry_run" = no ]; then
  set -- "$@" --wait
  [ -z "$WAIT" ] || set -- "$@" "$WAIT"
fi
# curl | sh supplies script bytes on stdin. Only a terminal may supply consent.
if [ -z "$startup" ] && [ "$dry_run" = no ] && [ -t 2 ] && ( : </dev/tty ) 2>/dev/null; then
  "$litepulse" service install --lighthouse "$work/lighthouse/lighthouse" "$@" </dev/tty
else
  "$litepulse" service install --lighthouse "$work/lighthouse/lighthouse" "$@" </dev/null
fi
