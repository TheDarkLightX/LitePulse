#!/bin/sh
# Installer for a signed native Apple Silicon image. The Linux installer is deploy/install.sh.
set -eu

usage() {
    cat <<'HELP'
Usage: sh deploy/install-macos.sh IMAGE.dmg TEAM_ID [--no-wait] [SERVICE OPTIONS]

Supply the .dmg, the adjacent .dmg.sha256 and the publisher's Developer ID
Team ID from the authenticated release instructions. The installer verifies
the checksum, signature and Gatekeeper assessment before running the package.
Install as the logged-in user. One LaunchAgent starts both programs at login.

Every install verifies the serving pair before committing. --startup-wait SECONDS
sets that startup window. After commit, the default is to wait up to 4500 seconds
for a verified balance. Use --wait SECONDS to choose a positive balance wait or
--no-wait to omit the balance wait. --dry-run previews the plist and settings.

Service options also include --network, --listen, --engine-port, --beacon-port,
--p2p-port, --beacon-db-budget-mib and --enable-transaction-relay. Relay defaults
to disabled. Use --no-transaction-relay to restore read-only RPC.
HELP
}

fail() { printf 'macOS install: %s\n' "$*" >&2; exit 1; }
case ${1:-} in -h | --help) usage; exit 0 ;; esac
[ "$#" -ge 2 ] || { usage >&2; exit 2; }
[ "$(/usr/bin/uname -sm)" = "Darwin arm64" ] || fail "an Apple Silicon Mac is required"
[ "$(/usr/bin/id -u)" -ne 0 ] || fail "run as the logged-in user"
case $1 in /*) image=$1 ;; *) image=$PWD/$1 ;; esac
team=$2
shift 2
[ "${#team}" -eq 10 ] || fail "supply the publisher's ten-character Team ID"
case $team in *[!A-Z0-9]*) fail "invalid Developer ID Team ID" ;; esac
case $image in *.dmg) ;; *) fail "supply the .dmg image" ;; esac
[ -f "$image" ] && [ -f "$image.sha256" ] || fail "supply the image and its adjacent .sha256 sidecar"
# Only the Lighthouse payload verified below may be handed to the installer.
for argument in "$@"; do
    case $argument in
        --lighthouse|--lighthouse=*) fail "the installer uses the verified Lighthouse program in the image" ;;
    esac
done
# bench/NODE-TEST-0.2.0.md, step 2: the 75-minute bound. The longest recorded time from start
# to the first verified read is 3,358 s (conformance run 47563225083); the rest is an allowance.
default_wait=4500
if [ "${1:-}" = --no-wait ]; then
    shift
else
    # Add the default only when the caller omitted --wait.
    waits=
    for argument in "$@"; do
        [ "$argument" != --wait ] || waits=yes
    done
    [ -n "$waits" ] || set -- "$@" --wait "$default_wait"
fi

expected=$(/usr/bin/awk '
    NR == 1 && length($1) == 64 && $1 ~ /^[[:xdigit:]]+$/ { digest = tolower($1) }
    END { if (NR != 1 || digest == "") exit 1; print digest }
' "$image.sha256") || fail "expected one SHA-256 digest"
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/litepulse-install.XXXXXX")
mounted=
cleanup() {
    if [ -n "$mounted" ] && ! /usr/bin/hdiutil detach "$work/mount"; then
        printf 'macOS install: detach the image at %s before removing %s\n' "$work/mount" "$work" >&2
        return 1
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

# Copy with metadata and verify the exact bytes that are mounted.
cp -p "$image" "$work/image.dmg"
actual=$(/usr/bin/shasum -a 256 < "$work/image.dmg")
[ "${actual%% *}" = "$expected" ] || fail "image checksum mismatch"
requirement="anchor apple generic and certificate leaf[subject.OU] = \"$team\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
verify() { /usr/bin/codesign --verify --strict --verbose=2 -R="$requirement" "$1"; }
verify "$work/image.dmg"
[ "$(LC_ALL=C /usr/sbin/spctl --status)" = "assessments enabled" ] || fail "enable Gatekeeper for the image assessment"
assessment=$(LC_ALL=C /usr/sbin/spctl --assess --type open --context context:primary-signature --verbose=2 "$work/image.dmg" 2>&1) \
    || fail "$assessment"
printf '%s\n' "$assessment"
printf '%s\n' "$assessment" | /usr/bin/grep -qx 'source=Notarized Developer ID' \
    || fail "Gatekeeper did not confirm Developer ID notarization"
/usr/bin/hdiutil attach -readonly -nobrowse -mountpoint "$work/mount" "$work/image.dmg"
mounted=yes
for name in litepulse lighthouse; do
    [ -f "$work/mount/$name" ] && [ ! -L "$work/mount/$name" ] \
        || fail "the image is missing the $name program"
    verify "$work/mount/$name"
done
start=$(/bin/date +%s)
rc=0
"$work/mount/litepulse" service install --lighthouse "$work/mount/lighthouse" "$@" || rc=$?
printf 'LitePulse service install finished in %s seconds (exit %s).\n' "$(( $(/bin/date +%s) - start ))" "$rc"
exit "$rc"
