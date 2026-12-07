#!/bin/sh
# Invoke the pinned checker on the same source tree Cargo compiles.
set -eu

if [ "$#" -ne 1 ]; then
  echo "Usage: sh deploy/scripts/check-verus.sh VERUS_BINARY" >&2
  exit 2
fi

# The release driver requires this rustup toolchain.
export RUSTUP_TOOLCHAIN=1.100.0
# Serial checking fits a single assigned CPU. Use the release's default
# solver resource allowance. An exhausted proof makes this command fail.
VERUS_THREADS=1
exec "$1" --crate-type lib --edition=2024 --num-threads "$VERUS_THREADS" \
  crates/litepulse-proof-core/src/lib.rs
