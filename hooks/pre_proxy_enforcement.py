#!/usr/bin/env python3
"""
pre_proxy_enforcement.py — PreToolUse hook: enforce proxy routing in Bash/Write/Edit.

When an intercepting proxy (Burp Suite, mitmproxy, Zed Attack Proxy, etc.) is
configured via HTTPS_PROXY / HTTP_PROXY, every outbound HTTP request from the
agent should route through it.  Agents routinely forget to pass proxy flags —
the traffic goes direct, the proxy sees nothing, and you lose observability
and auditability.

This hook blocks tool calls that would produce unproxied HTTP traffic:

  1. curl without -x / --proxy / ${PROXY:+...}
  2. httpx without -proxy  (httpx does not read HTTP_PROXY env vars)
  3. Python requests calls without verify=  (required when proxy has its own cert)
  4. playwright.chromium.launch() without using the approved build_context helper

ACTIVATION:
    The hook is a no-op when no proxy is configured.  It activates automatically
    whenever any of these env vars is non-empty:

        HTTPS_PROXY  HTTP_PROXY  https_proxy  http_proxy  ALL_PROXY  all_proxy

    To force enforcement even without a proxy set (e.g. CI validation):

        AGENT_PROXY_ENFORCE=1

EXEMPT TARGETS:
    Loopback addresses (127.0.0.1, localhost, ::1) are always exempt — local
    API calls must NOT go through an intercepting proxy.

CUSTOMIZING build_context DETECTION:
    The hook looks for 'build_context' to exempt approved Playwright launchers.
    Add your own approved launcher names to _PLAYWRIGHT_EXEMPTIONS below.

WIRE-UP (.claude/settings.json):
    {
      "hooks": {
        "PreToolUse": [{
          "matcher": "Bash|Write|Edit",
          "hooks": [{"type": "command",
                     "command": "python3 /path/to/hooks/pre_proxy_enforcement.py"}]
        }]
      }
    }

EXIT CODES:
    0  — allow
    2  — block; explanation written to stderr (fed to Claude as the block reason)
         and mirrored to stdout (user transcript)
"""

import json
import os
import re
import sys

# ── Activation ────────────────────────────────────────────────────────────────

_PROXY = (
    os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or
    os.environ.get("https_proxy") or os.environ.get("http_proxy") or
    os.environ.get("ALL_PROXY")   or os.environ.get("all_proxy")   or ""
).strip()

_FORCE = os.environ.get("AGENT_PROXY_ENFORCE", "").strip() == "1"

if not _PROXY and not _FORCE:
    sys.exit(0)

_EFFECTIVE_PROXY = _PROXY or "(enforcement forced via AGENT_PROXY_ENFORCE)"

# ── Playwright launcher exemptions ────────────────────────────────────────────
# Function names that are approved Playwright launchers (proxy-aware).
# Add your own wrappers here.
_PLAYWRIGHT_EXEMPTIONS = {"build_context", "try_recaptcha_v3_bypass"}

# ── Helpers ───────────────────────────────────────────────────────────────────

def _extract_call_body(code: str, open_pos: int, max_scan: int = 2000) -> str:
    """Return text from the opening '(' at open_pos to its matching ')'.

    Tracks nesting so nested calls (json.dumps, dict, etc.) don't cause early
    truncation of the outer call's argument list.
    """
    depth = 0
    for i in range(open_pos, min(open_pos + max_scan, len(code))):
        if code[i] == "(":
            depth += 1
        elif code[i] == ")":
            depth -= 1
            if depth == 0:
                return code[open_pos : i + 1]
    return code[open_pos : open_pos + max_scan]


_LOOPBACK = re.compile(r'https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?')
_REQUESTS_RE = re.compile(
    r'requests\s*\.\s*(?:get|post|put|patch|delete|request|head|options)\s*(\()',
    re.DOTALL,
)
_PW_LAUNCH = re.compile(r'playwright\s*\.\s*chromium\s*\.\s*launch\s*\(')


def _check_python(code: str) -> list[str]:
    """Scan Python source for proxy violations; return list of violation strings."""
    violations: list[str] = []

    # requests calls missing verify=
    missing = [
        m for m in _REQUESTS_RE.finditer(code)
        if "verify=" not in _extract_call_body(code, m.start(1))
    ]
    if missing:
        violations.append(
            f"requests call(s) missing verify= ({len(missing)} found).\n"
            "  The proxy's TLS cert will be rejected and traffic won't be captured.\n"
            "  Fix: add verify=VERIFY to every call.\n"
            "  Setup: VERIFY = not bool(PROXY)  at the top of the script."
        )

    # Direct playwright launch bypassing an approved proxy-aware wrapper
    if _PW_LAUNCH.search(code):
        if not any(name in code for name in _PLAYWRIGHT_EXEMPTIONS):
            violations.append(
                "Direct playwright.chromium.launch() detected — proxy will NOT be applied.\n"
                "  Fix: use an approved proxy-aware launcher (e.g. build_context) instead."
            )

    return violations


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> int:
    try:
        data = json.load(sys.stdin)
    except Exception:
        return 0

    tool_name  = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    violations: list[str] = []

    if tool_name == "Bash":
        command = tool_input.get("command", "")

        # curl without a proxy flag
        if "curl" in command:
            for inv in re.findall(r"curl\s+.{0,400}", command, re.DOTALL):
                if re.search(r"(?:^|\s)(?:-x\s|--proxy\s|\$\{PROXY)", inv):
                    continue  # proxy flag present
                if _LOOPBACK.search(inv):
                    continue  # loopback — exempt
                violations.append(
                    "curl invocation missing proxy flag — traffic won't route through the proxy.\n"
                    '  Fix: add ${PROXY:+-x "$PROXY" -k}\n'
                    '  Setup: PROXY="${HTTPS_PROXY:-${HTTP_PROXY:-}}"  at the top of the script.'
                )
                break

        # httpx without -proxy
        if re.search(r"\bhttpx\b", command):
            for inv in re.findall(r"httpx\s+.{0,400}", command, re.DOTALL):
                if re.search(r"(?:^|\s)-proxy\s", inv):
                    continue
                if _LOOPBACK.search(inv):
                    continue
                violations.append(
                    "httpx invocation missing -proxy flag.\n"
                    "  httpx does not read HTTP_PROXY / HTTPS_PROXY env vars automatically.\n"
                    '  Fix: add ${PROXY:+-proxy "$PROXY"}\n'
                    '  Setup: PROXY="${HTTPS_PROXY:-${HTTP_PROXY:-}}"  at the top of the script.'
                )
                break

        # inline Python
        for body in re.findall(r"python3?\s+-c\s+[\"'](.+?)[\"']", command, re.DOTALL):
            violations.extend(_check_python(body))

    elif tool_name in ("Write", "Edit"):
        path = tool_input.get("file_path", "")
        if path.endswith(".py"):
            content = tool_input.get("content") or tool_input.get("new_string") or ""
            if content:
                violations.extend(_check_python(content))

    if not violations:
        return 0

    import textwrap

    w     = 66       # inner width between the vertical borders
    inner = w - 2    # usable text width after the 2-space left margin

    def _row(text: str) -> str:
        """One box row: 2-space margin, text padded/clipped to fit the border."""
        return f"║  {text[:inner]:<{inner}}║"

    def _wrap(text: str) -> list[str]:
        """Wrap a logical line to the box width, preserving leading indent."""
        indent = text[:len(text) - len(text.lstrip())]
        wrapped = textwrap.wrap(
            text, width=inner,
            subsequent_indent=indent + "  ",
            break_long_words=True, break_on_hyphens=False,
        )
        return wrapped or [""]

    lines = [
        "╔" + "═" * w + "╗",
        _row("PROXY ENFORCEMENT — tool call blocked"),
        "╠" + "═" * w + "╣",
    ]
    for seg in _wrap(f"Proxy: {_EFFECTIVE_PROXY}"):
        lines.append(_row(seg))
    lines.append("╠" + "═" * w + "╣")

    for v in violations:
        for line in v.splitlines():
            for seg in _wrap(line):
                lines.append(_row(seg))
        lines.append("║" + " " * w + "║")
    lines.append("╚" + "═" * w + "╝")

    msg = "\n".join(lines)
    print(msg)                      # stdout → user transcript
    print(msg, file=sys.stderr)     # stderr → fed to Claude as the block reason on exit 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
