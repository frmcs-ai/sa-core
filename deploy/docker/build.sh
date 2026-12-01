#!/usr/bin/env bash
# Copyright (c) 2026 MakeMyTechnology. All rights reserved.
#
# Build container images for every MMT Studio Core NF binary.
#
# Usage:
#   ./deploy/docker/build.sh                 # builds + tags with git SHA + "latest"
#   ./deploy/docker/build.sh --push          # also pushes to $REGISTRY
#   REGISTRY=ghcr.io/myorg ./deploy/docker/build.sh
#
# All NFs share deploy/docker/Dockerfile and differ only in the NF
# build-arg. BuildKit cache is reused across runs so the second NF's
# build is fast.

set -euo pipefail

readonly REGISTRY="${REGISTRY:-mmtsc}"
readonly NFS=(amf nrf nssf udr udm ausf udsf pcf smf chf af gmlc lmf nwdaf smsf tsctsf tsnaf nsacf adrf dccf mfaf naif)
readonly REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

# git SHA, falling back if not in a git checkout.
GIT_SHA="$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || echo unknown)"
readonly GIT_SHA
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
readonly BUILD_DATE

push=false
for arg in "$@"; do
    case "$arg" in
        --push) push=true ;;
        -h|--help)
            echo "Usage: $0 [--push]"
            echo "  REGISTRY=<host/org> $0   (default: mmtsc)"
            exit 0
            ;;
        *) echo "unknown arg: $arg" >&2; exit 2 ;;
    esac
done

echo "==> registry: ${REGISTRY}"
echo "==> git sha:  ${GIT_SHA}"
echo "==> NFs:      ${NFS[*]}"

# Enable BuildKit for the inline mount=cache directives.
export DOCKER_BUILDKIT=1

for nf in "${NFS[@]}"; do
    image="${REGISTRY}/${nf}"
    echo
    echo "==> building ${image}:${GIT_SHA}"
    docker build \
        --build-arg "NF=${nf}" \
        --build-arg "GIT_SHA=${GIT_SHA}" \
        --build-arg "BUILD_DATE=${BUILD_DATE}" \
        -f "${REPO_ROOT}/deploy/docker/Dockerfile" \
        -t "${image}:${GIT_SHA}" \
        -t "${image}:latest" \
        "${REPO_ROOT}"

    if $push; then
        docker push "${image}:${GIT_SHA}"
        docker push "${image}:latest"
    fi
done

# UPF is the exception: a cgo + DPDK image (not the shared static
# distroless one). It builds DPDK + libupf_dp.so + the cgo binary via
# deploy/docker/Dockerfile.upf.
echo "==> building upf (cgo + DPDK) via Dockerfile.upf"
upf_image="${REGISTRY}/upf"
docker build \
    -f "${REPO_ROOT}/deploy/docker/Dockerfile.upf" \
    -t "${upf_image}:${GIT_SHA}" \
    -t "${upf_image}:latest" \
    "${REPO_ROOT}"
if $push; then
    docker push "${upf_image}:${GIT_SHA}"
    docker push "${upf_image}:latest"
fi

echo
echo "==> done. Images:"
for nf in "${NFS[@]}" upf; do
    echo "    ${REGISTRY}/${nf}:${GIT_SHA}"
done
