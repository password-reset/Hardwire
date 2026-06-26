#!/usr/bin/env bash
# build.sh — Build the agent container image
#
# Usage:
#   bash build.sh             # incremental (layer cache re-used)
#   bash build.sh --no-cache  # full rebuild from scratch
#
# All source URLs are read from sources.conf in this directory.
# Change URLs there to point at your forks or internal mirrors.
#
# Prerequisites:
#   - Podman installed (run setup_host.sh as root first)
#   - A requirements.txt in this directory (Python packages to bake into image)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCES_CONF="${SCRIPT_DIR}/sources.conf"

if [[ ! -f "$SOURCES_CONF" ]]; then
    echo "ERROR: sources.conf not found at ${SOURCES_CONF}" >&2
    exit 1
fi

# shellcheck source=./sources.conf
source "$SOURCES_CONF"

IMAGE_NAME="${AGENT_IMAGE:-localhost/agent:latest}"

if ! command -v podman &>/dev/null; then
    echo "ERROR: podman not found — run setup_host.sh as root first." >&2
    exit 1
fi

# A requirements.txt must exist to be COPY-ed into the image.
# It may be empty if you have no extra Python dependencies.
REQUIREMENTS="${SCRIPT_DIR}/requirements.txt"
if [[ ! -f "$REQUIREMENTS" ]]; then
    echo "Creating empty requirements.txt..."
    touch "$REQUIREMENTS"
fi

echo "Building ${IMAGE_NAME}"
echo "  Base image   : ${AGENT_BASE_IMAGE}"
echo "  Node.js setup: ${NODESOURCE_SETUP_URL}"
echo "  npm registry : ${NPM_REGISTRY}"
echo "  Claude Code  : ${CLAUDE_CODE_NPM_PKG}"
echo "  ffuf         : ${FFUF_RELEASES_BASE}"
echo "  httpx        : ${HTTPX_RELEASES_BASE}"
echo "  pip index    : ${PIP_INDEX_URL}"
echo ""

# Build context is this directory so Dockerfile can COPY requirements.txt
podman build \
    ${1:+--no-cache} \
    --tag  "${IMAGE_NAME}" \
    --file "${SCRIPT_DIR}/Dockerfile" \
    --build-arg "AGENT_BASE_IMAGE=${AGENT_BASE_IMAGE}" \
    --build-arg "NODESOURCE_SETUP_URL=${NODESOURCE_SETUP_URL}" \
    --build-arg "NPM_REGISTRY=${NPM_REGISTRY}" \
    --build-arg "CLAUDE_CODE_NPM_PKG=${CLAUDE_CODE_NPM_PKG}" \
    --build-arg "FFUF_API_LATEST=${FFUF_API_LATEST}" \
    --build-arg "FFUF_RELEASES_BASE=${FFUF_RELEASES_BASE}" \
    --build-arg "HTTPX_API_LATEST=${HTTPX_API_LATEST}" \
    --build-arg "HTTPX_RELEASES_BASE=${HTTPX_RELEASES_BASE}" \
    --build-arg "PIP_INDEX_URL=${PIP_INDEX_URL}" \
    "${SCRIPT_DIR}"

echo ""
echo "✓ Built ${IMAGE_NAME}"
podman images "${IMAGE_NAME}" --format "  Size: {{.Size}}"
