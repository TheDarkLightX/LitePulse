#!/bin/sh
# Builds LitePulse's container image from static binaries that were already built, with
# deploy/litepulse.Dockerfile's release stage: no compiler runs and no platform is emulated.
#
#   release-image.sh --version VERSION [--push | --load]
#
# Lay the binaries out first as dist/linux-<arch>/litepulse (amd64, arm64); every platform found there is
# built. VERSION is the release's version without the leading "v", such as 0.2.1 or 0.2.1-rc.1.
#   --push   publishes ghcr.io/thedarklightx/litepulse:VERSION, and :latest unless VERSION is a
#            prerelease (it has a "-" suffix, as semantic versioning defines). release.yml does this
#            for release tags only.
#   --load   loads the image into the local Docker as ghcr.io/thedarklightx/litepulse:VERSION for
#            a test run. Docker's default image store loads one platform, so exactly one must be laid out.
#   neither  builds every platform and keeps the result in the build cache only.
# REVISION (default: git rev-parse HEAD) is recorded in the image's labels.
#
# Run from the repository root.
set -eu

# The published image. deploy/docker-compose.yml names the same repository and
# deploy/scripts/check-litepulse-deploy.sh checks that the two agree.
IMAGE=ghcr.io/thedarklightx/litepulse
SOURCE=https://github.com/TheDarkLightX/LitePulse
DESCRIPTION="Proof-verifying PulseChain JSON-RPC: serves state checked against a consensus client's state root"

fail() {
    echo "release-image: $*" >&2
    exit 1
}

version=""
output=""
while [ "$#" -gt 0 ]; do
    case $1 in
    --version)
        [ "$#" -ge 2 ] || fail "--version needs a value"
        version=$2
        shift 2
        ;;
    --push | --load)
        [ -z "$output" ] || fail "give at most one of --push and --load"
        output=$1
        shift
        ;;
    *) fail "unknown argument $1 (usage: release-image.sh --version VERSION [--push | --load])" ;;
    esac
done
# Semantic versioning's MAJOR.MINOR.PATCH with an optional prerelease suffix.
printf '%s\n' "$version" | grep -E -q '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' ||
    fail "--version needs a version such as 0.2.1 or 0.2.1-rc.1, without the leading v"

platforms=""
for arch in amd64 arm64; do
    binary=dist/linux-$arch/litepulse
    [ -e "$binary" ] || continue
    [ -f "$binary" ] && [ -x "$binary" ] || fail "$binary is not an executable file"
    platforms=${platforms:+$platforms,}linux/$arch
done
[ -n "$platforms" ] || fail "no binary in dist/linux-amd64/litepulse or dist/linux-arm64/litepulse"

tags="--tag $IMAGE:$version"
case $version in
*-*) echo "release-image: $version is a prerelease, so :latest is not moved" ;;
*) tags="$tags --tag $IMAGE:latest" ;;
esac

revision=${REVISION:-$(git rev-parse HEAD)}
set -- --file deploy/litepulse.Dockerfile --build-arg BINARY=release \
    --build-arg "VERSION=$version" --build-arg "REVISION=$revision" --platform "$platforms"
case $output in
--push)
    # Labels describe each platform's image; GitHub's package page reads these annotations from the
    # multi-platform index.
    set -- "$@" --push \
        --annotation "index:org.opencontainers.image.source=$SOURCE" \
        --annotation "index:org.opencontainers.image.description=$DESCRIPTION" \
        --annotation "index:org.opencontainers.image.licenses=Apache-2.0" \
        --annotation "index:org.opencontainers.image.version=$version" \
        --annotation "index:org.opencontainers.image.revision=$revision"
    ;;
--load)
    case $platforms in
    *,*) fail "--load takes one platform; lay out only one of dist/linux-amd64 and dist/linux-arm64" ;;
    esac
    set -- "$@" --load
    ;;
esac
echo "release-image: building $IMAGE:$version for $platforms${output:+ ($output)}"
# shellcheck disable=SC2086 # $tags is a list of --tag options without spaces in its values
docker buildx build "$@" $tags .
