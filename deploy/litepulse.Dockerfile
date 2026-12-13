# syntax=docker/dockerfile:1.8
# Build with the repository root as the context. This file has its own ignore list.
FROM rust:1.97.1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
COPY third_party/ third_party/
COPY deploy/consensus/lighthouse-run.sh deploy/consensus/lighthouse-run.sh
COPY deploy/scripts/storage-kind.sh deploy/scripts/storage-kind.sh
COPY pulselite/vendor/github.com/ethereum/go-ethereum/params/bootnodes.go pulselite/vendor/github.com/ethereum/go-ethereum/params/bootnodes.go
RUN cargo build --locked --release -p litepulse && strip target/release/litepulse

FROM debian:bookworm-slim
RUN groupadd --system litepulse \
    && useradd --system --gid litepulse --home-dir /var/lib/litepulse --no-create-home litepulse \
    && install -d -o litepulse -g litepulse /var/lib/litepulse
COPY --from=build /src/target/release/litepulse /usr/local/bin/litepulse
COPY LICENSE.txt /usr/share/doc/litepulse/copyright
USER litepulse:litepulse
WORKDIR /var/lib/litepulse
EXPOSE 8546
STOPSIGNAL SIGTERM
# The container listens on all of its interfaces so that a published port reaches it. Publish the port on
# loopback only (as docker-compose.litepulse.yml does); the listener then needs no token.
ENTRYPOINT ["/usr/local/bin/litepulse", "--listen", "0.0.0.0:8546", "--http.unauthenticated", "--datadir", "/var/lib/litepulse"]
