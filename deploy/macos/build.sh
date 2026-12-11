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
export CMAKE_POLICY_VERSION_MINIMUM=3.5

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
revision=$(git -C "$repo" rev-parse HEAD)
git -C "$repo" diff --quiet HEAD -- || fail "commit the source changes before recording a build"
# The build compiles a verified export of $revision outside the checkout, so untracked or ignored
# files and the checkout's Cargo configuration cannot enter it.
toolchain=1.97.1
target=aarch64-apple-darwin
export MACOSX_DEPLOYMENT_TARGET=15.0
# Rust 1.97.1 can misalign stripped proc-macros on macOS 27 (rust-lang/rust#157750).
# Keep build-time libraries loadable with the pinned compiler.
export CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=none
litepulse_lock=269ebfcedcd1ffeabae987ca5dc92ae6b4ef787e996b175f481ec0133e98507a
lighthouse_commit=e671e9dbf55f132e3189f618d2779a133f583086
lighthouse_lock=c5d0c34b63df7378bdc7aefd9e064284faa603801ef181d64f1b5eaa35ca2ee1
lighthouse_url=https://gitlab.com/pulsechaincom/lighthouse-pulse.git

check_lock() {
    digest=$(/usr/bin/shasum -a 256 < "$1")
    [ "${digest%% *}" = "$2" ] || fail "$1 does not match the pinned lockfile hash"
}

# Cargo reads .cargo/config.toml from every directory above the one it builds in, so a build
# tree inside the checkout would read the checkout's untracked configuration.
parent=$(CDPATH= cd -- "$(dirname -- "$1")" && pwd -P) || fail "the build directory's parent must exist"
case $parent/ in "$repo"/*) fail "choose a build directory outside the checkout $repo" ;; esac
mkdir -- "$1" || fail "use a new directory for the build receipts and binaries"
out=$(CDPATH= cd -- "$1" && pwd -P)
mkdir "$out/payload" "$out/litepulse-src"
# Export the commit's exact bytes. Attributes from the tree, the checkout's info/attributes or the
# user's configuration could omit (export-ignore), rewrite (export-subst, eol, filters) or keep
# files, so the export runs through a throwaway Git directory that shares the checkout's objects
# and unsets every attribute that changes an archive.
export_git=$out/export.git
git init -q --bare "$export_git"
objects=$(git -C "$repo" rev-parse --path-format=absolute --git-path objects)
printf '%s\n' "$objects" > "$export_git/objects/info/alternates"
printf '* -text -eol -crlf -filter -ident -diff -working-tree-encoding -export-ignore -export-subst\n' \
    > "$export_git/info/attributes"
GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_GLOBAL=/dev/null git --git-dir="$export_git" archive --format=tar \
    -o "$out/litepulse-src.tar" "$revision"
rm -rf "$export_git"
tar -x -f "$out/litepulse-src.tar" -C "$out/litepulse-src"
rm "$out/litepulse-src.tar"
src=$out/litepulse-src
# Require every tracked file in the export with the commit's exact bytes (its blob id), and
# nothing else. Paths Git would quote, links and submodules cannot be compared this way and are
# refused.
git -C "$repo" ls-tree -r --full-tree "$revision" | awk -F '\t' '
    { split($1, meta, " ") }
    (meta[1] != "100644" && meta[1] != "100755") || meta[2] != "blob" || $2 ~ /^"/ { bad = 1; exit }
    { print meta[3] " " $2 }
    END { exit bad }
' > "$out/tracked.txt" || fail "the commit holds a link, submodule or quoted path that the export check cannot compare"
cut -d' ' -f2- "$out/tracked.txt" | sort > "$out/tracked-paths.txt"
(cd "$src" && find . -type f | sed 's|^\./||' | sort) > "$out/exported-paths.txt"
[ -z "$(cd "$src" && find . ! -type f ! -type d)" ] || fail "the export holds a file that is not regular"
cmp -s "$out/tracked-paths.txt" "$out/exported-paths.txt" || fail "the export's files differ from the commit's"
cut -d' ' -f2- "$out/tracked.txt" | sed "s|^|$src/|" \
    | git -C "$repo" hash-object --no-filters --stdin-paths > "$out/exported-ids.txt"
cut -d' ' -f1 "$out/tracked.txt" | cmp -s - "$out/exported-ids.txt" \
    || fail "an exported file differs from the commit's bytes"
rm "$out/tracked.txt" "$out/tracked-paths.txt" "$out/exported-paths.txt" "$out/exported-ids.txt"
check_lock "$src/Cargo.lock" "$litepulse_lock"

caller_cargo_home=${CARGO_HOME:-$HOME/.cargo}
# The clean exports supply any project configuration. Reject settings above
# them and give both builds a new Cargo home so caller overrides cannot enter.
dir=$out
while :; do
    for config in "$dir/.cargo/config.toml" "$dir/.cargo/config"; do
        [ ! -e "$config" ] && [ ! -L "$config" ] || fail "Cargo configuration above the build: $config"
    done
    [ "$dir" != / ] || break
    dir=$(dirname -- "$dir")
done
export CARGO_HOME="$out/cargo-home"
mkdir "$CARGO_HOME"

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
    printf 'Cargo home: clean build-local directory\n'
    for config in "$caller_cargo_home/config.toml" "$caller_cargo_home/config"; do
        if [ -f "$config" ]; then
            digest=$(/usr/bin/shasum -a 256 < "$config")
            printf 'Ignored caller Cargo configuration %s SHA-256 %s\n' "$config" "${digest%% *}"
        fi
    done
} > "$out/payload/build-info.txt"

build() {
    logfile=$1
    shift
    if ! "$@" > "$out/$logfile" 2>&1; then
        tail -n 60 "$out/$logfile" >&2
        fail "see $out/$logfile"
    fi
}

build_cargo() {
    logfile=$1
    target_dir=$2
    shift 2
    # Cargo consumes CARGO_*, RUSTFLAGS and compiler wrappers from the caller
    # even with an empty Cargo home. Pass the pinned build inputs explicitly.
    build "$logfile" env -i HOME="$HOME" PATH="$PATH" TMPDIR="${TMPDIR:-/tmp}" \
        RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" CARGO_HOME="$CARGO_HOME" \
        CARGO_TARGET_DIR="$target_dir" MACOSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET" \
        CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP="$CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP" \
        CMAKE_POLICY_VERSION_MINIMUM="$CMAKE_POLICY_VERSION_MINIMUM" \
        rustup run "$toolchain" cargo build --locked --release --target "$target" "$@"
}

build rustup.log rustup toolchain install "$toolchain" --profile minimal --no-self-update
rustup run "$toolchain" rustc -vV >> "$out/payload/build-info.txt"
(
    cd "$src"
    build_cargo litepulse-build.log "$out/litepulse-target" -p litepulse --bin litepulse
)
build lighthouse-clone.log git clone --depth 1 --branch v2.5.1 --single-branch \
    "$lighthouse_url" "$out/lighthouse-src"
[ "$(git -C "$out/lighthouse-src" rev-parse HEAD)" = "$lighthouse_commit" ] \
    || fail "Lighthouse-Pulse tag did not resolve to the pinned commit"
check_lock "$out/lighthouse-src/Cargo.lock" "$lighthouse_lock"
(
    cd "$out/lighthouse-src"
    build_cargo lighthouse-build.log "$out/lighthouse-target" --bin lighthouse --features portable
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
