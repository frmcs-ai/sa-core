# syntax=docker/dockerfile:1.7
# Copyright (c) 2026 MakeMyTechnology. All rights reserved.
#
# Multi-stage Dockerfile shared by every MMT Studio Core NF binary.
# Selected at build time via the NF build-arg:
#
#   docker build --build-arg NF=amf -t mmtsc/amf:latest .
#
# Stage 1 (builder) compiles the requested cmd/<NF>/main.go against
# Go 1.25 with the standard project module path. Stage 2 packages the
# stripped binary onto distroless/static for a ~25 MB final image.
#
# Why a SINGLE dockerfile not one per NF: every NF shares the same
# substrate (platform/*, oam/logger, codecs/gen), so the layer cache
# pays for itself many times over. The only per-NF difference is
# which main.go to compile.

ARG GO_VERSION=1.25
ARG BASE_IMAGE=gcr.io/distroless/static-debian12:nonroot

# ────────────────────────────────────────────────────────────────────
# Builder
# ────────────────────────────────────────────────────────────────────
FROM golang:${GO_VERSION}-bookworm AS builder

ARG NF
RUN test -n "${NF}" || (echo "ERROR: --build-arg NF=<amf|nrf|nssf|udr|udm|ausf|udsf> required" && exit 1)

WORKDIR /src

# Restore the module + workspace + sub-module go.mods FIRST so the
# heavy `go mod download` layer caches across edits to non-mod files.
# The codec workspace pulls in 4 sub-modules.
COPY go.mod go.sum go.work go.work.sum ./
COPY codecs/tools/asn1go/go.mod  codecs/tools/asn1go/go.sum  codecs/tools/asn1go/
COPY codecs/tools/nasgen/go.mod  codecs/tools/nasgen/go.sum  codecs/tools/nasgen/
COPY codecs/tools/pfcpgen/go.mod codecs/tools/pfcpgen/go.sum codecs/tools/pfcpgen/
COPY codecs/tools/sbigen/go.mod  codecs/tools/sbigen/go.sum  codecs/tools/sbigen/
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod download

# Now the full source. Test files / scratch dirs are excluded by
# .dockerignore so the build context stays small.
COPY . .

# Cross-build-safe defaults; AMF additionally needs cgo=0 + linux
# build tag for the SCTP file (already //go:build linux gated).
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ENV CGO_ENABLED=0 \
    GOOS=${TARGETOS} \
    GOARCH=${TARGETARCH}

# -trimpath removes /src prefixes from runtime panics so logs are
# clean. -s -w strips DWARF + symbol table → smaller binary.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" \
        -o /out/${NF} ./cmd/${NF}

# ────────────────────────────────────────────────────────────────────
# Runtime
# ────────────────────────────────────────────────────────────────────
FROM ${BASE_IMAGE} AS runtime
ARG NF
ARG GIT_SHA=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="mmt-studio-core-${NF}" \
      org.opencontainers.image.source="https://github.com/makemytechnology/mmt-studio-core" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.description="MMT Studio Core ${NF} NF"

COPY --from=builder /out/${NF} /usr/local/bin/nf

# Default SBI/probe/metrics ports — overridden by per-NF env in the
# K8s manifests.
EXPOSE 8080 8081 9090

# distroless/static has no shell; ENTRYPOINT must be an exec-form
# array. The binary self-configures from env vars.
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/nf"]
