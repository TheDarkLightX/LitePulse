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
[ ! -e "$image" ] && [ ! -e "$image.sha256" ] || fail "choose a new output name"
identity=$3
profile=$4
[ -n "$identity" ] && [ -n "$profile" ] || fail "an authorized Developer ID identity and notary profile are required"
manifest="$build/payload.sha256"
[ -f "$manifest" ] && [ ! -L "$manifest" ] || fail "a successful build's payload.sha256 is required"
[ -d "$build/payload" ] && [ ! -L "$build/payload" ] || fail "build payload is missing"

work=$(mktemp -d "${TMPDIR:-/tmp}/litepulse-package.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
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
mv "$work/LitePulse.dmg" "$image"
digest=$(/usr/bin/shasum -a 256 < "$image")
printf '%s  %s\n' "${digest%% *}" "$(/usr/bin/basename "$image")" > "$image.sha256"
echo "Signed and notarized image: $image"
