#!/usr/bin/env bash
# Validate the LitePulse deployment examples without starting a service or building an image.
set -euo pipefail
cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
status=0

# The Compose model as a user gets it: the shipped deploy/.env, nothing from this shell's environment.
# PROFILES replaces the profiles .env selects; "-" keeps them.
compose() {
    local profiles=$1
    shift
    local clean=(env -u COMPOSE_PROFILES -u COMPOSE_FILE -u LITEPULSE_VERSION -u DATA_DIR -u RPC_BIND
        -u RPC_PORT -u BEACON_API_PORT -u PROXY_PORT)
    [ "$profiles" = - ] || clean+=("COMPOSE_PROFILES=$profiles")
    "${clean[@]}" docker compose --env-file deploy/.env "$@"
}

check_compose() {
    local image owner
    image=$(sed -n 's/^IMAGE=//p' deploy/scripts/release-image.sh)
    owner=$(sed -n 's/^USER //p' deploy/litepulse.Dockerfile)
    compose - -f deploy/docker-compose.yml config --format json > "$scratch/default.json" || return
    compose litepulse,proxy -f deploy/docker-compose.yml config --format json > "$scratch/proxy.json" || return
    compose go -f deploy/docker-compose.yml config --format json > "$scratch/go.json" || return
    compose go,validator -f deploy/docker-compose.yml config --format json > "$scratch/validator.json" || return
    compose - -f deploy/docker-compose.yml -f deploy/docker-compose.source.yml config --format json \
        > "$scratch/source.json" || return

    # The default: LitePulse and lighthouse-pulse, wired to each other, on loopback, in one named volume.
    jq -e --arg image "$image" --arg owner "$owner" '
        .services as $s
        | ($s | keys) == ["lighthouse", "litepulse", "prepare"]
        and ($s.litepulse.image | startswith($image + ":"))
        and ($s.litepulse.image | ltrimstr($image + ":") | test("^[0-9]+\\.[0-9]+\\.[0-9]+$"))
        and ($s.litepulse | has("build") | not)
        and $s.litepulse.user == $owner and $s.lighthouse.user == $owner
        and $s.prepare.user == "0:0" and $s.prepare.environment.OWNER == $owner
        and $s.prepare.network_mode == "none"
        and ([$s.prepare, $s.litepulse, $s.lighthouse]
             | all(.volumes | any(.type == "volume" and .source == "litepulse-data" and .target == "/blockchain")))
        and $s.litepulse.depends_on.prepare.condition == "service_completed_successfully"
        and $s.lighthouse.depends_on.prepare.condition == "service_completed_successfully"
        and ($s.litepulse.networks.default.aliases | index("execution") != null)
        and ($s.lighthouse.networks.default.aliases | index("consensus") != null)
        and ($s.litepulse.ports | length == 1)
        and $s.litepulse.ports[0].host_ip == "127.0.0.1"
        and ($s.litepulse.ports[0].published | tostring) == "8545"
        and $s.litepulse.ports[0].target == 8545
        and ($s.lighthouse.ports | map(select(.target == 3500)) | length == 1 and .[0].host_ip == "127.0.0.1")
        and ($s.litepulse.command | join(" ")) == "--listen 0.0.0.0:8545 --http.unauthenticated --beacon http://consensus:3500 --datadir /blockchain/litepulse --disk.watch /blockchain/consensus/lighthouse --authrpc.listen 0.0.0.0:8551 --authrpc.allow-nonloopback --authrpc.jwtsecret /blockchain/jwt.hex"
        and $s.litepulse.stop_grace_period == "20s"
        and $s.lighthouse.stop_grace_period == "3m0s"
    ' "$scratch/default.json" > /dev/null || { echo 'FAIL default Compose model' >&2; return 1; }
    # The opt-in profiles.
    jq -e '.services | keys == ["lighthouse", "litepulse", "prepare", "proxy"]
        and .proxy.ports[0].host_ip == "127.0.0.1"' "$scratch/proxy.json" > /dev/null ||
        { echo 'FAIL proxy profile' >&2; return 1; }
    jq -e '.services as $s | ($s | keys) == ["execution", "lighthouse", "prepare"]
        and $s.execution.depends_on.prepare.condition == "service_completed_successfully"
        and ($s.execution.ports | map(select(.target == 8545)) | .[0].host_ip == "127.0.0.1")' \
        "$scratch/go.json" > /dev/null || { echo 'FAIL go profile' >&2; return 1; }
    jq -e '.services | keys == ["execution", "lighthouse", "prepare", "validator"]' "$scratch/validator.json" \
        > /dev/null || { echo 'FAIL go,validator profile' >&2; return 1; }
    jq -e --arg root "$PWD" '.services.litepulse as $l
        | $l.image == "litepulse:source" and $l.pull_policy == "build"
        and ($l.build.context + "/" + $l.build.dockerfile == "\($root)/deploy/litepulse.Dockerfile")' \
        "$scratch/source.json" > /dev/null || { echo 'FAIL source build override' >&2; return 1; }
    echo 'PASS Compose models: default, proxy, go, go+validator, source build'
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
    for binary in source release; do
        docker buildx build --check --build-arg 'BUILDKIT_DOCKERFILE_CHECK=error=true' \
            --build-arg "BINARY=$binary" --file deploy/litepulse.Dockerfile . || status=1
    done
else
    echo 'SKIP Dockerfile build checks (Buildx with --check required)' >&2
    status=1
fi
exit "$status"
