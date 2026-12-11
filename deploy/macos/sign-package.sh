#!/bin/sh
# Sign both Mach-O executables, then notarize and staple their disk image.
# Only an authorized maintainer with a configured Apple notary profile runs this.
set -eu
umask 077

fail() { printf 'macOS package: %s\n' "$*" >&2; exit 1; }
[ "$#" = 4 ] || fail "usage: $0 BUILD_DIRECTORY OUTPUT.dmg DEVELOPER_ID_APPLICATION KEYCHAIN_PROFILE"
[ "$(/usr/bin/uname -sm)" = "Darwin arm64" ] || fail "build and sign on Apple Silicon"
build=$(CDPATH= cd -- "$1" && pwd -P)
case $2 in /*) image=$2 ;; *) image=$PWD/$2 ;; esac
case $image in *.dmg) ;; *) fail "use a .dmg output name" ;; esac
marker=$image.partial
[ ! -e "$marker" ] || fail "an earlier run did not finish publishing $image; remove $marker, and $image and $image.sha256 if present"
[ ! -e "$image" ] && [ ! -e "$image.sha256" ] || fail "choose a new output name"
destination=$(CDPATH= cd -- "$(dirname -- "$image")" && pwd -P) || fail "the output directory must exist"
image=$destination/$(basename -- "$image")
marker=$image.partial
identity=$3
profile=$4
[ -n "$identity" ] && [ -n "$profile" ] || fail "an authorized Developer ID identity and notary profile are required"
manifest="$build/payload.sha256"
[ -f "$manifest" ] && [ ! -L "$manifest" ] || fail "a successful build's payload.sha256 is required"
[ -d "$build/payload" ] && [ ! -L "$build/payload" ] || fail "build payload is missing"

# Reserve the output name until both files are published. noclobber makes the shell create the
# marker exclusively, so two runs cannot share one name.
published=
reserved=
work=
trap 'exit 130' INT
trap 'exit 143' TERM HUP
# The inode number of a file. Staged and published names are hard links in one directory, so
# equal inode numbers mean the published name is this run's own link.
inode() { ls -di -- "$1" 2>/dev/null | awk '{ print $1 }'; }
# Remove a published name only when it is a link to this run's staged file. Ownership is read
# from the filesystem, not from a flag, so an interruption between `ln` and any shell assignment
# still removes exactly what this run published.
unpublish() {
    staged=$(inode "$1")
    [ -n "$staged" ] && [ "$(inode "$2")" = "$staged" ] && rm -f "$2"
    return 0
}
cleanup() {
    if [ "$published" != yes ] && [ -n "$work" ]; then
        unpublish "$work/LitePulse.dmg" "$image"
        unpublish "$work/LitePulse.dmg.sha256" "$image.sha256"
    fi
    # Both names are this run's complete pair, or neither exists: the reservation can go. A
    # signal between creating the reservation and recording it leaves the reservation in place.
    [ "$reserved" != yes ] || rm -f "$marker"
    [ -z "$work" ] || rm -rf "$work"
}
trap cleanup EXIT
( set -C; : > "$marker" ) 2>/dev/null || fail "another run is publishing $image"
reserved=yes
# Stage on the destination filesystem so publication is a pair of hard links.
work=$(mktemp -d "$destination/.litepulse-package.XXXXXX")
mkdir "$work/payload"
for name in litepulse lighthouse build-info.txt LICENSE-LitePulse.txt LICENSE-Lighthouse-Pulse.txt; do
    [ -f "$build/payload/$name" ] && [ ! -L "$build/payload/$name" ] || fail "missing or unsafe payload file: $name"
    cp -p "$build/payload/$name" "$work/payload/$name"
done
cp -p "$manifest" "$work/expected.sha256"
(
    cd "$work/payload"
    /usr/bin/shasum -a 256 litepulse lighthouse build-info.txt LICENSE-LitePulse.txt LICENSE-Lighthouse-Pulse.txt
) > "$work/actual.sha256"
cmp -s "$work/expected.sha256" "$work/actual.sha256" || fail "payload does not match the successful build manifest"
for name in litepulse lighthouse; do
    /usr/bin/codesign --force --options runtime --timestamp --sign "$identity" "$work/payload/$name"
    /usr/bin/codesign --verify --strict --verbose=2 "$work/payload/$name"
done

/usr/bin/hdiutil create -fs APFS -format UDZO -volname LitePulse -srcfolder "$work/payload" "$work/LitePulse.dmg"
/usr/bin/codesign --timestamp --sign "$identity" "$work/LitePulse.dmg"
/usr/bin/codesign --verify --strict --verbose=2 "$work/LitePulse.dmg"
xcrun notarytool submit "$work/LitePulse.dmg" --keychain-profile "$profile" --wait --output-format json \
    > "$build/notary-result.json"
[ "$(/usr/bin/plutil -extract status raw -o - -- "$build/notary-result.json")" = Accepted ] \
    || fail "Apple did not accept the image; inspect $build/notary-result.json"
xcrun stapler staple "$work/LitePulse.dmg"
xcrun stapler validate "$work/LitePulse.dmg"
/usr/sbin/spctl --assess --type open --context context:primary-signature --verbose=2 "$work/LitePulse.dmg"
digest=$(/usr/bin/shasum -a 256 < "$work/LitePulse.dmg")
printf '%s  %s\n' "${digest%% *}" "$(/usr/bin/basename "$image")" > "$work/LitePulse.dmg.sha256"
# ln refuses an existing name. The sidecar goes first: an image is never published without it.
ln "$work/LitePulse.dmg.sha256" "$image.sha256"
ln "$work/LitePulse.dmg" "$image"
published=yes
rm -f "$marker"
echo "Signed and notarized image: $image"
