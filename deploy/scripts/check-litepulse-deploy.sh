#!/usr/bin/env bash
# Validate the LitePulse deployment examples without starting a service or building an image.
set -euo pipefail
cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
status=0

check_compose() {
    local compose=(docker compose --env-file deploy/.env -f deploy/docker-compose.yml --profile lighthouse)
    "${compose[@]}" config --format json > "$scratch/go.json" || return
    "${compose[@]}" -f deploy/docker-compose.litepulse.yml --profile litepulse \
        config --format json > "$scratch/rust.json" || return
    jq -e --slurpfile go "$scratch/go.json" --arg root "$PWD" '
        . as $merged
        | $merged.services.litepulse as $rust
        | ($merged.services | del(.litepulse)) == $go[0].services
        and ($merged.services.lighthouse.networks.default.aliases | index("consensus") != null)
        and $merged.services.lighthouse.depends_on.execution.condition == "service_healthy"
        and $rust.depends_on.lighthouse.condition == "service_started"
        and $rust.command == ["--beacon", "http://consensus:3500"]
        and ($rust.ports | length == 1)
        and $rust.ports[0].host_ip == "127.0.0.1"
        and ($rust.ports[0].published | tostring) == "8546"
        and $rust.ports[0].target == 8546
        and ($rust.volumes | any(.source == "litepulse-data" and .target == "/var/lib/litepulse"))
        and ($rust.build.context + "/" + $rust.build.dockerfile == "\($root)/deploy/litepulse.Dockerfile")
    ' "$scratch/rust.json" || return
    echo 'PASS Compose dependency, binding and standalone Go configuration'
}

if docker compose version >/dev/null 2>&1 && command -v jq >/dev/null; then
    check_compose || status=1
else
    echo 'SKIP Compose model check (Docker Compose and jq required)' >&2
    status=1
fi

if command -v systemd-analyze >/dev/null; then
    # Verify the example before installation using an existing executable path.
    # systemd-analyze verifies the unit without invoking ExecStart.
    sed 's@^ExecStart=/usr/local/bin/litepulse @ExecStart=/usr/bin/true @' \
        deploy/litepulse.service > "$scratch/litepulse.service"
    if systemd-analyze verify --man=no "$scratch/litepulse.service"; then
        echo 'PASS systemd unit syntax (substituted executable path)'
    else
        status=1
    fi
else
    echo 'SKIP systemd unit syntax (systemd-analyze required)' >&2
    status=1
fi

if command -v hadolint >/dev/null; then
    hadolint deploy/litepulse.Dockerfile || status=1
else
    echo 'SKIP Hadolint (hadolint unavailable)' >&2
fi

if docker buildx build --help 2>/dev/null | grep -- '--check' >/dev/null; then
    docker buildx build --check --build-arg 'BUILDKIT_DOCKERFILE_CHECK=error=true' \
        --file deploy/litepulse.Dockerfile . || status=1
else
    echo 'SKIP Dockerfile build checks (Buildx with --check required)' >&2
    status=1
fi
exit "$status"
