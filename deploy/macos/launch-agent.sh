#!/bin/sh
# Enter through a complete generation's absolute executable. The supervisor
# selects from the commit record and holds the runtime lease for both programs.
set -eu
ROOT=${0%/*}
fail() { printf 'LitePulse LaunchAgent: %s\n' "$*" >&2; exit 1; }
target=$(/usr/bin/readlink "$ROOT/current") || fail "missing generation link"
case $target in generations/*) ;; *) fail "invalid generation link" ;; esac
name=${target#generations/}
case $name in
  '' | *[!0-9-]* | -* | *- | *-*-*) fail "invalid generation name" ;;
  *-*) ;;
  *) fail "invalid generation name" ;;
esac
generation=$ROOT/$target
[ "$(CDPATH= cd -P "$generation/bin" && pwd -P)" = "$generation/bin" ] || fail "unsafe generation path"
program=$generation/bin/litepulse
[ -f "$program" ] && [ ! -L "$program" ] && [ -x "$program" ] || fail "invalid LitePulse executable"
exec "$program" service --supervise "$ROOT" "$name"
