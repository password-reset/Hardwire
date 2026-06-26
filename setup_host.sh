#!/usr/bin/env bash
# setup_host.sh — One-time host setup for rootless Podman (run as root)
#
# Usage:  sudo bash setup_host.sh [username]
#
# What this does:
#   1. Installs Podman and rootless-container dependencies
#   2. Allocates subordinate UID/GID ranges for the target user
#   3. Enables systemd user-session lingering so containers survive logout
#   4. Writes a sane /etc/containers/registries.conf if not already present
#
# After this completes, switch to the target user and run:
#   bash build.sh
set -euo pipefail

TARGET_USER="${1:-$(logname 2>/dev/null || echo agent)}"

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: run this script as root: sudo bash setup_host.sh [username]" >&2
    exit 1
fi

if ! id "$TARGET_USER" &>/dev/null; then
    echo "ERROR: user '$TARGET_USER' does not exist" >&2
    exit 1
fi

echo "[1/4] Installing Podman and rootless dependencies..."
apt-get update -qq
apt-get install -y --no-install-recommends \
    podman \
    uidmap \
    slirp4netns \
    fuse-overlayfs \
    dbus-user-session

# ── Subordinate UID/GID ranges ─────────────────────────────────────────────
# Required for rootless containers: the user needs a range of UIDs/GIDs that
# can be mapped into the container namespace.
echo "[2/4] Configuring subuid/subgid for ${TARGET_USER}..."

_add_subid() {
    local file="$1" user="$2"
    if grep -q "^${user}:" "$file"; then
        echo "  ${file}: entry for ${user} already exists — skipping"
    else
        echo "${user}:100000:65536" >> "$file"
        echo "  ${file}: added ${user}:100000:65536"
    fi
}

_add_subid /etc/subuid "$TARGET_USER"
_add_subid /etc/subgid "$TARGET_USER"

# ── Systemd linger ─────────────────────────────────────────────────────────
# Without linger, the user's systemd session (and all containers) are killed
# on logout.  Linger keeps the session alive so containers run as daemons.
echo "[3/4] Enabling systemd linger for ${TARGET_USER}..."
loginctl enable-linger "$TARGET_USER"

# ── Container registries ───────────────────────────────────────────────────
echo "[4/4] Configuring container registries..."
mkdir -p /etc/containers
if [[ ! -f /etc/containers/registries.conf ]]; then
    cat > /etc/containers/registries.conf <<'EOF'
[registries.search]
registries = ["docker.io"]

[registries.insecure]
registries = []

[registries.block]
registries = []
EOF
    echo "  Written /etc/containers/registries.conf"
else
    echo "  /etc/containers/registries.conf already exists — skipping"
fi

echo ""
echo "✓ Host setup complete."
echo ""
echo "Next — run as ${TARGET_USER}:"
echo "  cd $(cd "$(dirname "$0")" && pwd)"
echo "  bash build.sh"
