# Agent container — Claude Code + common agentic tooling
#
# All upstream URLs are overridable via --build-arg so you can point at
# internal mirrors or pin specific versions without modifying this file.
# Defaults are read from sources.conf and passed through by build.sh.
#
# Build:
#   bash build.sh             # incremental
#   bash build.sh --no-cache  # full rebuild

# ── Overridable sources ────────────────────────────────────────────────────
ARG AGENT_BASE_IMAGE=debian:trixie-slim
ARG NODESOURCE_SETUP_URL=https://deb.nodesource.com/setup_20.x
ARG NPM_REGISTRY=https://registry.npmjs.org
ARG CLAUDE_CODE_NPM_PKG=@anthropic-ai/claude-code
ARG FFUF_API_LATEST=https://api.github.com/repos/ffuf/ffuf/releases/latest
ARG FFUF_RELEASES_BASE=https://github.com/ffuf/ffuf/releases
ARG HTTPX_API_LATEST=https://api.github.com/repos/projectdiscovery/httpx/releases/latest
ARG HTTPX_RELEASES_BASE=https://github.com/projectdiscovery/httpx/releases
ARG PIP_INDEX_URL=https://pypi.org/simple

FROM ${AGENT_BASE_IMAGE}

# Re-declare ARGs after FROM so they are in scope for RUN steps
ARG NODESOURCE_SETUP_URL
ARG NPM_REGISTRY
ARG CLAUDE_CODE_NPM_PKG
ARG FFUF_API_LATEST
ARG FFUF_RELEASES_BASE
ARG HTTPX_API_LATEST
ARG HTTPX_RELEASES_BASE
ARG PIP_INDEX_URL

ARG DEBIAN_FRONTEND=noninteractive

# ── System packages ────────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget git unzip jq procps \
    python3 python3-pip python3-venv python3-dev \
    gcc g++ make \
    # Network / recon tools (remove any you don't need to shrink the image)
    nmap netcat-openbsd ncat dnsutils whois \
    # Virtual display — required for headless Playwright/Chromium
    xvfb \
    # Chromium/Playwright runtime dependencies
    libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 \
    libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 \
    libgbm1 libpango-1.0-0 libcairo2 libasound2 \
    libx11-6 libxext6 libxrender1 libxss1 libxtst6 \
    libx11-xcb1 libxcb1 libxcb-dri3-0 \
    fonts-liberation fonts-noto-color-emoji \
    xdg-utils \
    && rm -rf /var/lib/apt/lists/*

# ── Node.js 20 LTS ────────────────────────────────────────────────────────
RUN curl -fsSL "${NODESOURCE_SETUP_URL}" | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# ── Claude Code CLI ────────────────────────────────────────────────────────
RUN npm install -g --registry "${NPM_REGISTRY}" "${CLAUDE_CODE_NPM_PKG}"

# ── ffuf ──────────────────────────────────────────────────────────────────
RUN set -eux; \
    ARCH=$(dpkg --print-architecture); \
    GOARCH=$([ "$ARCH" = "amd64" ] && echo "amd64" || echo "arm64"); \
    FFUF_VER=$(curl -fsSL "${FFUF_API_LATEST}" \
               | python3 -c "import sys,json; print(json.load(sys.stdin)['tag_name'])"); \
    curl -fsSL \
      "${FFUF_RELEASES_BASE}/download/${FFUF_VER}/ffuf_${FFUF_VER#v}_linux_${GOARCH}.tar.gz" \
      | tar -xz -C /usr/local/bin ffuf; \
    ffuf -V

# ── httpx ─────────────────────────────────────────────────────────────────
RUN set -eux; \
    ARCH=$(dpkg --print-architecture); \
    GOARCH=$([ "$ARCH" = "amd64" ] && echo "amd64" || echo "arm64"); \
    HTTPX_VER=$(curl -fsSL "${HTTPX_API_LATEST}" \
                | python3 -c "import sys,json; print(json.load(sys.stdin)['tag_name'])"); \
    curl -fsSL \
      "${HTTPX_RELEASES_BASE}/download/${HTTPX_VER}/httpx_${HTTPX_VER#v}_linux_${GOARCH}.zip" \
      -o /tmp/httpx.zip; \
    unzip -j /tmp/httpx.zip httpx -d /usr/local/bin; \
    rm /tmp/httpx.zip; \
    httpx -version

# ── Python packages ────────────────────────────────────────────────────────
# Build context must include a requirements.txt (passed by build.sh).
# Add your project's dependencies there; the image bakes them in.
COPY requirements.txt /tmp/requirements.txt
RUN pip3 install --no-cache-dir --break-system-packages \
    --index-url "${PIP_INDEX_URL}" \
    -r /tmp/requirements.txt

# ── Playwright + Chromium ──────────────────────────────────────────────────
ENV PLAYWRIGHT_BROWSERS_PATH=/usr/share/ms-playwright
RUN playwright install chromium \
    && playwright install-deps chromium \
    && chmod -R 755 /usr/share/ms-playwright

RUN chmod 755 /usr/local/bin/ffuf /usr/local/bin/httpx 2>/dev/null || true

WORKDIR /workspace
CMD ["/bin/bash"]
