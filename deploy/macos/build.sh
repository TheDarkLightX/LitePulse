#!/bin/sh
# Build the two native programs in a new directory. The build host needs Rust
# and Apple Command Line Tools. End-user installation uses the signed image.
set -eu
umask 077

fail() { printf 'macOS build: %s\n' "$*" >&2; exit 1; }
[ "$#" = 1 ] || fail "usage: $0 NEW_OUTPUT_DIRECTORY"
[ "$(/usr/bin/uname -sm)" = "Darwin arm64" ] || fail "an Apple Silicon Mac running native arm64 tools is required"

/usr/bin/xcode-select -p >/dev/null 2>&1 || fail "complete Apple's Xcode Command Line Tools installation"
xcrun --find clang >/dev/null || fail "the active Xcode developer directory needs a usable clang"
command -v rustup >/dev/null || fail "install rustup for the build account"
command -v cmake >/dev/null || fail "put CMake on PATH for the Lighthouse-Pulse build"
# CMake 4 refuses projects whose cmake_minimum_required is older than 3.5, which
# includes LevelDB as vendored by leveldb-sys 2.0.9 in Lighthouse-Pulse. 3.5 is the
# oldest policy version CMake 4 accepts; CMake 3 ignores this variable.
cmake_major=$(cmake --version | sed -n '1s/^cmake version \([0-9]*\)\..*/\1/p')
if [ "${cmake_major:-0}" -ge 4 ]; then
    export CMAKE_POLICY_VERSION_MINIMUM=3.5
fi

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
revision=$(git -C "$repo" rev-parse HEAD)
git -C "$repo" diff --quiet HEAD -- || fail "commit the source changes before recording a build"
# The build compiles a clean export of $revision, so untracked or ignored files in the checkout
# cannot enter it. An export omits submodule contents and applies export attributes; refuse both.
[ -z "$(git -C "$repo" ls-tree -r "$revision" | awk '$1 == "160000"')" ] \
    || fail "the commit has submodules, which an export leaves empty"
if git -C "$repo" grep -q -e export-ignore -e export-subst "$revision" -- .gitattributes '*/.gitattributes'; then
    fail "export attributes would change the exported sources"
fi
toolchain=1.97.1
target=aarch64-apple-darwin
export MACOSX_DEPLOYMENT_TARGET=15.0
# Rust 1.97.1 can misalign stripped proc-macros on macOS 27 (rust-lang/rust#157750).
# Keep build-time libraries loadable with the pinned compiler.
export CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=none
litepulse_lock=24b18e8f5de637a25099f4e3cd757a1b9fc0e77aced50649bf05f6ba3612e3a4
lighthouse_commit=e671e9dbf55f132e3189f618d2779a133f583086
lighthouse_lock=c5d0c34b63df7378bdc7aefd9e064284faa603801ef181d64f1b5eaa35ca2ee1
lighthouse_url=https://gitlab.com/pulsechaincom/lighthouse-pulse.git

check_lock() {
    digest=$(/usr/bin/shasum -a 256 < "$1")
    [ "${digest%% *}" = "$2" ] || fail "$1 does not match the pinned lockfile hash"
}

mkdir -- "$1" || fail "use a new directory for the build receipts and binaries"
out=$(CDPATH= cd -- "$1" && pwd -P)
mkdir "$out/payload" "$out/litepulse-src"
git -C "$repo" archive --format=tar -o "$out/litepulse-src.tar" "$revision"
tar -x -f "$out/litepulse-src.tar" -C "$out/litepulse-src"
rm "$out/litepulse-src.tar"
src=$out/litepulse-src
check_lock "$src/Cargo.lock" "$litepulse_lock"

{
    printf 'LitePulse commit %s (built from a clean export)\n' "$revision"
    printf 'LitePulse Cargo.lock SHA-256 %s\n' "$litepulse_lock"
    printf 'Lighthouse-Pulse v2.5.1 commit %s\n' "$lighthouse_commit"
    printf 'Lighthouse-Pulse Cargo.lock SHA-256 %s\n' "$lighthouse_lock"
    printf 'Lighthouse features default plus portable (slasher-lmdb)\n'
    printf 'Target %s\nMACOSX_DEPLOYMENT_TARGET=%s\n' "$target" "$MACOSX_DEPLOYMENT_TARGET"
    printf 'Cargo release build dependency strip=%s\n' "$CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP"
    /usr/bin/sw_vers
    xcrun --sdk macosx --show-sdk-version
    xcrun clang --version
    cmake --version
    printf 'CMAKE_POLICY_VERSION_MINIMUM=%s\n' "${CMAKE_POLICY_VERSION_MINIMUM:-unset}"
} > "$out/payload/build-info.txt"

build() {
    logfile=$1
    shift
    if ! "$@" > "$out/$logfile" 2>&1; then
        tail -n 60 "$out/$logfile" >&2
        fail "see $out/$logfile"
    fi
}

build rustup.log rustup toolchain install "$toolchain" --profile minimal --no-self-update
rustup run "$toolchain" rustc -vV >> "$out/payload/build-info.txt"
(
    cd "$src"
    export CARGO_TARGET_DIR="$out/litepulse-target"
    build litepulse-build.log rustup run "$toolchain" cargo build --locked --release \
        --target "$target" -p litepulse --bin litepulse
)
build lighthouse-clone.log git clone --depth 1 --branch v2.5.1 --single-branch \
    "$lighthouse_url" "$out/lighthouse-src"
[ "$(git -C "$out/lighthouse-src" rev-parse HEAD)" = "$lighthouse_commit" ] \
    || fail "Lighthouse-Pulse tag did not resolve to the pinned commit"
check_lock "$out/lighthouse-src/Cargo.lock" "$lighthouse_lock"
(
    cd "$out/lighthouse-src"
    export CARGO_TARGET_DIR="$out/lighthouse-target"
    build lighthouse-build.log rustup run "$toolchain" cargo build --locked --release \
        --target "$target" --bin lighthouse --features portable
)

cp "$out/litepulse-target/$target/release/litepulse" "$out/payload/"
cp "$out/lighthouse-target/$target/release/lighthouse" "$out/payload/"
cp "$src/LICENSE.txt" "$out/payload/LICENSE-LitePulse.txt"
cp "$out/lighthouse-src/LICENSE" "$out/payload/LICENSE-Lighthouse-Pulse.txt"

check_binary() {
    binary=$1
    /usr/bin/file "$binary"
    [ "$(xcrun lipo -archs "$binary")" = arm64 ] || return 1
    xcrun otool -l "$binary" | awk '
        $1 == "cmd" && $2 == "LC_BUILD_VERSION" { build = 1; next }
        $1 == "cmd" { build = 0 }
        build && $1 == "minos" && $2 ~ /^15\.0(\.0)?$/ { matched = 1 }
        END { exit !matched }
    ' || return 1
    deps=$(xcrun otool -L "$binary") || return 1
    printf '%s\n' "$deps" | awk '
        NR == 1 { next }
        $1 !~ /^\/usr\/lib\// && $1 !~ /^\/System\/Library\// { bad = 1 }
        { print }
        END { exit bad }
    ' || return 1
    /usr/bin/codesign --verify --strict "$binary"
}

{
    check_binary "$out/payload/litepulse" || fail "LitePulse architecture, deployment target or dependencies"
    check_binary "$out/payload/lighthouse" || fail "Lighthouse architecture, deployment target or dependencies"
    "$out/payload/litepulse" service --help
    "$out/payload/lighthouse" --version
    "$out/payload/lighthouse" --version | /usr/bin/grep -Eq '(^|[[:space:]])Lighthouse-Pulse/v2\.5\.1-e671e9d([[:space:]]|$)' \
        || fail "Lighthouse-Pulse build identity"
} > "$out/native-binaries.log" 2>&1

# Write the manifest only after the complete payload has passed the native checks.
(
    cd "$out/payload"
    /usr/bin/shasum -a 256 litepulse lighthouse build-info.txt LICENSE-LitePulse.txt LICENSE-Lighthouse-Pulse.txt
) > "$out/payload.sha256.pending"
mv "$out/payload.sha256.pending" "$out/payload.sha256"
echo "Native programs and build receipts: $out"
