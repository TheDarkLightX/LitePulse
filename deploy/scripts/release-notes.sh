#!/bin/sh
# Require the crate version in the tag and the published version in the installer.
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
# Remove this exact staging pair when promoting the installer after publication.
published=$tag
if [ "$tag" = v0.2.1 ]; then published=v0.2.0; fi
[ "$published" = "$installer" ] || fail "expected deploy/install.sh to download $published for $tag, found $installer"

# Use bracketed version headings for new notes and accept the older plain form.
# The section stops at the next level-two heading.
notes=$(awk -v version="$version" '
    /^## / {
        selected = ($0 == "## [" version "]" || $0 == "## " version)
        if (selected) sections++
        next
    }
    selected && !started && /^[[:space:]]*$/ { next }
    selected { started = 1; print }
    END { if (sections != 1) exit 1 }
' CHANGELOG.md) || fail "CHANGELOG.md must have exactly one heading for $version: \"## [$version]\" or \"## $version\""
printf '%s\n' "$notes" | grep -q '[^[:space:]]' || fail "CHANGELOG.md section for $version is empty"
printf '%s\n' "$notes"
