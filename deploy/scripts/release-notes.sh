#!/bin/sh
# Prints the CHANGELOG.md section of a release, after checking that the tag names
# the version the crate and the installer name. Any disagreement stops the release.
#
#   release-notes.sh [TAG]    TAG defaults to v<crate version>, for runs without a tag
#
# Run from the repository root.
set -eu

crate=$(sed -n 's/^version = "\(.*\)"$/\1/p' crates/litepulse/Cargo.toml | head -n 1)
installer=$(sed -n 's/^LITEPULSE_VERSION=\${LITEPULSE_VERSION:-\(.*\)}$/\1/p' deploy/install.sh)
tag=${1:-v$crate}

fail() {
    echo "release-notes: $*" >&2
    exit 1
}

case $tag in
v?*) version=${tag#v} ;;
*) fail "the tag $tag is not v followed by a version" ;;
esac
[ -n "$crate" ] || fail "no version in crates/litepulse/Cargo.toml"
[ "$version" = "$crate" ] || fail "the tag $tag names $version, but crates/litepulse/Cargo.toml names $crate"
[ "$tag" = "$installer" ] || fail "the tag is $tag, but deploy/install.sh downloads $installer by default"

# A release has one exact heading. The section stops at the next level-two heading.
notes=$(awk -v heading="## $version" '
    /^## / { selected = ($0 == heading); if (selected) sections++; next }
    selected && !started && /^[[:space:]]*$/ { next }
    selected { started = 1; print }
    END { if (sections != 1) exit 1 }
' CHANGELOG.md) || fail "CHANGELOG.md must have one exact section heading \"## $version\""
printf '%s\n' "$notes" | grep -q '[^[:space:]]' || fail "CHANGELOG.md section \"## $version\" is empty"
printf '%s\n' "$notes"
