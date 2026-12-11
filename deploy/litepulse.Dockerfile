# syntax=docker/dockerfile:1.8
# LitePulse's container image: one static binary on an empty base, run as a non-root account.
# Build with the repository root as the context; this file has its own ignore list. The image is the same
# whichever way the binary comes in:
#
#   source (default)  compile the static binary in the build stage below:
#       docker build -f deploy/litepulse.Dockerfile -t litepulse:source .
#   release           copy the static binaries release.yml built, laid out as dist/linux-<arch>/litepulse;
#                     deploy/scripts/release-image.sh lays them out and runs this build:
#       docker buildx build -f deploy/litepulse.Dockerfile --build-arg BINARY=release \
#         --platform linux/amd64,linux/arm64 .
ARG BINARY=source

FROM rust:1.97.1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
COPY third_party/ third_party/
COPY deploy/consensus/lighthouse-run.sh deploy/consensus/lighthouse-run.sh
COPY pulselite/vendor/github.com/ethereum/go-ethereum/params/bootnodes.go pulselite/vendor/github.com/ethereum/go-ethereum/params/bootnodes.go
# The musl target links statically, as release.yml's builds do. `uname -m` names the build machine's
# architecture the way Rust's target triples do (x86_64, aarch64).
RUN target="$(uname -m)-unknown-linux-musl" \
    && rustup target add "$target" \
    && cargo build --locked --release -p litepulse --target "$target" \
    && strip "target/$target/release/litepulse" \
    && install -D -m 0755 "target/$target/release/litepulse" /out/litepulse

FROM scratch AS source
COPY --from=build /out/litepulse /litepulse

FROM scratch AS release
ARG TARGETARCH
COPY dist/linux-${TARGETARCH}/litepulse /litepulse

FROM ${BINARY} AS binary

FROM scratch
ARG VERSION=unreleased
ARG REVISION=unknown
LABEL org.opencontainers.image.title="LitePulse" \
      org.opencontainers.image.description="Proof-verifying PulseChain JSON-RPC: serves state checked against a consensus client's state root" \
      org.opencontainers.image.source="https://github.com/TheDarkLightX/LitePulse" \
      org.opencontainers.image.url="https://github.com/TheDarkLightX/LitePulse" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=binary --chmod=0755 /litepulse /usr/local/bin/litepulse
COPY --chmod=0644 LICENSE.txt /usr/share/doc/litepulse/copyright
# 65532 is the "nonroot" account of Google's distroless images, a common fixed non-root ID for images
# without /etc/passwd. deploy/docker-compose.yml runs LitePulse and lighthouse-pulse as the same ID (x-owner
# there), and deploy/scripts/check-litepulse-deploy.sh checks that the two agree.
USER 65532:65532
# The data directory for `docker run`. WORKDIR creates it owned by USER.
WORKDIR /var/lib/litepulse
EXPOSE 8545 8551
STOPSIGNAL SIGTERM
# The container listens on all of its interfaces so that a published port reaches it. Publish the port on
# loopback only (as deploy/docker-compose.yml does); the listener then needs no token. Arguments after the
# image name are appended, for example `--beacon http://HOST:PORT`.
ENTRYPOINT ["/usr/local/bin/litepulse", "--listen", "0.0.0.0:8545", "--http.unauthenticated", "--datadir", "/var/lib/litepulse"]
