#!/usr/bin/env bash
# run_tests.sh — verify a guardrails install end to end.
#
# Run this AFTER following the README install steps. It checks three layers:
#
#   1. Hooks      — every behavioral hook blocks/allows the right things
#   2. Wrapper    — wrap.py builds a correct `podman run` invocation (no podman needed)
#   3. Container  — OPTIONAL: a real `podman run` round-trip through the built image
#                   (skipped automatically if podman or the image is absent)
#
# Usage:
#   bash tests/run_tests.sh
#
# Exit code is nonzero if any non-skipped check fails — safe for CI.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/.." && pwd)"
PY="${PYTHON:-python3}"
IMAGE="${AGENT_IMAGE:-localhost/agent:latest}"

GRN='\033[32m'; RED='\033[31m'; YEL='\033[33m'; DIM='\033[2m'; NC='\033[0m'
rc=0

echo ""
echo "Guardrails install verification"
echo "  repo:   $REPO"
echo "  python: $($PY --version 2>&1)"
echo "  image:  $IMAGE"
echo ""

# ── 1 + 2. Hook and wrapper unit tests (no external deps) ─────────────────────
echo "── unit tests (hooks + wrapper) ────────────────────────────────────────"
if ( cd "$REPO" && "$PY" -m unittest discover -s tests -p "test_*.py" ); then
    printf "${GRN}✓ unit tests passed${NC}\n"
else
    printf "${RED}✗ unit tests failed${NC}\n"
    rc=1
fi
echo ""

# ── 3. Container smoke test (gated) ───────────────────────────────────────────
echo "── container smoke test ────────────────────────────────────────────────"
if ! command -v podman >/dev/null 2>&1; then
    printf "${YEL}↷ SKIP${NC} ${DIM}— podman not on PATH (hooks-only install)${NC}\n"
elif ! podman image exists "$IMAGE" 2>/dev/null; then
    printf "${YEL}↷ SKIP${NC} ${DIM}— image '%s' not built yet (run: bash build.sh)${NC}\n" "$IMAGE"
else
    # Drive the real path: wrap.py builds the podman invocation, we run it,
    # and confirm the command actually executed inside the container.
    token="guardrails-smoke-$$"
    out="$(
      cd "$REPO" && AGENT_CONTAINER_MODE=1 AGENT_IMAGE="$IMAGE" "$PY" - "$token" <<'PY'
import os, subprocess, sys
from wrap import container_wrap, ContainerConfig
token = sys.argv[1]
cmd = container_wrap(
    ["echo", token],
    env=dict(os.environ),
    config=ContainerConfig(image=os.environ["AGENT_IMAGE"], mount_claude_home=False),
)
subprocess.run(cmd)   # stdout (the echoed token) flows through to our capture
PY
    )"
    if grep -q "$token" <<<"$out"; then
        printf "${GRN}✓ wrap.py launched the image and the command ran inside it${NC}\n"
    else
        printf "${RED}✗ container smoke test failed${NC}\n"
        printf "${DIM}%s${NC}\n" "$out"
        rc=1
    fi
fi

echo ""
if [[ $rc -eq 0 ]]; then
    printf "${GRN}ALL CHECKS PASSED${NC}\n"
else
    printf "${RED}SOME CHECKS FAILED${NC}\n"
fi
exit $rc
