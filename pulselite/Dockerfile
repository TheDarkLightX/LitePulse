# syntax=docker/dockerfile:1.7
# Build context: the repository root (only pulselite/ and version.json are
# sent, see /.dockerignore). All Go dependencies (including the go-pulse
# packages used) are vendored in ./vendor, so the build downloads no Go
# modules; GOPROXY=off makes any attempt fail instead of fetching.
FROM golang:1.27-trixie AS build
ENV GOFLAGS=-mod=vendor GOPROXY=off
WORKDIR /src/pulselite
COPY pulselite/ .
COPY version.json /src/version.json
# /.gitattributes keeps vendored files as their modules ship them in every git
# checkout, whatever core.autocrlf says. This step stays for build contexts
# copied some other way: CRLF in vendored .c/.h breaks the C compiler
# ("invalid digit in octal constant"). Normalize.
RUN find vendor -type f \( -name '*.c' -o -name '*.h' -o -name '*.go' \) \
      -exec sed -i 's/\r$//' {} +
RUN --mount=type=cache,target=/root/.cache/go-build \
    VERSION=$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /src/version.json) && \
    if [ -z "$VERSION" ]; then echo "no \"version\" in version.json" >&2; exit 1; fi && \
    go build -trimpath -ldflags "-s -w -X github.com/pulsechainlite/pulselite/internal/engineapi.Version=$VERSION" \
      -o /out/ ./cmd/pulselite ./cmd/litecheck

FROM debian:trixie-slim
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/pulselite /out/litecheck /usr/local/bin/
EXPOSE 8545 8551 6060 30303 30303/udp
# Liveness only; readiness to serve wallets is GET /ready (200 when ready).
HEALTHCHECK --interval=10s --timeout=5s --start-period=60s CMD ["litecheck", "health"]
ENTRYPOINT ["pulselite"]
