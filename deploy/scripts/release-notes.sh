#!/bin/sh
# Prints the CHANGELOG.md section of a release, after checking that the tag names
# the version the crate and the installer name and, for a tag, the version of the
# image deploy/docker-compose.yml pins. Any disagreement stops the release.
#
#   release-notes.sh [TAG]    TAG defaults to v<crate version>, for runs without a tag
#
# Run from the repository root.
set -eu

crate=$(sed -n 's/^version = "\(.*\)"$/\1/p' crates/litepulse/Cargo.toml | head -n 1)
installer=$(sed -n 's/^LITEPULSE_VERSION=\${LITEPULSE_VERSION:-\(.*\)}$/\1/p' deploy/install.sh)
compose=$(sed -n 's|^    image: ghcr.io/thedarklightx/litepulse:\${LITEPULSE_VERSION:-\(.*\)}$|\1|p' deploy/docker-compose.yml)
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
# A tag publishes the image the Compose file pins. Between releases the Compose file may already name
# the next release, so runs without a tag skip this check.
if [ "$#" -gt 0 ]; then
    [ "$version" = "$compose" ] || fail "the tag $tag names $version, but deploy/docker-compose.yml pins the image ${compose:-(none found)}"
fi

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
