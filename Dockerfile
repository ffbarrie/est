# syntax=docker/dockerfile:1

# Pin to the exact Go version in go.mod; bump both together.
#
# --platform=$BUILDPLATFORM pins the build stage to the builder's native
# platform even when producing a foreign-arch image (e.g. building
# linux/arm64 on an amd64 CI runner): Go cross-compiles via GOOS/GOARCH
# below with no emulation needed, which is faster and more reliable than
# running the whole toolchain under QEMU.
FROM --platform=$BUILDPLATFORM golang:1.26.5-bookworm AS build
ARG TARGETOS
ARG TARGETARCH
# BUILD_TAGS=estddev builds the development image, with forced failures
# (never run in production): docker build --build-arg BUILD_TAGS=estddev .
ARG BUILD_TAGS=
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -tags "$BUILD_TAGS" -ldflags="-s -w" -o /out/estd ./cmd/estd

# The openssl image, for ca_backend "openssl", which runs `openssl ca`:
#   docker build --target openssl -t estd:openssl .
# Debian slim with the openssl package only, running as the same uid/gid
# 65532 as the default image. Mount the openssl CA directory read-write
# (openssl ca updates its index, serial and issued copies), e.g. at
# /var/lib/estd-ca as scripts/gen-dev-certs.sh does. Published with an
# -openssl suffix (ghcr.io/ffbarrie/est:develop-openssl).
FROM debian:bookworm-slim AS openssl
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/estd /usr/local/bin/estd
USER 65532:65532
EXPOSE 8443 8080 8090
ENTRYPOINT ["/usr/local/bin/estd"]
CMD ["-config", "/etc/estd/config.json"]

# The default image (the last stage): distroless "nonroot" runs as uid/gid
# 65532 by default, has no shell, no package manager — matches this
# project's "minimal attack surface, no unnecessary tooling" posture already
# applied to the Go code itself. It has no openssl: use the openssl image
# above for that backend.
FROM gcr.io/distroless/static-debian12:nonroot AS default
COPY --from=build /out/estd /usr/local/bin/estd
EXPOSE 8443 8080 8090
ENTRYPOINT ["/usr/local/bin/estd"]
CMD ["-config", "/etc/estd/config.json"]
