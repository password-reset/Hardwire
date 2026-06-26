#!/usr/bin/env python3
"""
pre_shell_safety.py — PreToolUse hook: block hazardous shell patterns in Bash calls.

Catches three classes of mistake that are silent at write-time but produce
unexpected behavior or hard-to-debug errors at runtime:

  1. Backtick inside double-quoted `<lang> -c "..."` body
     bash performs command substitution on backticks inside double quotes
     BEFORE the string is handed to the language runtime.  A narrative string
     Any backtick in a narrative string causes bash to execute its contents
     as a subshell command — silent data loss at best, unintended execution
     at worst.

  2. Invalid f-string conversion+slice  {var!r[:N]}
     Python rejects this with SyntaxError.  The slice must come before the
     conversion: {var[:N]!r} or repr(var)[:N].

  3. set()[N]  slicing
     Sets are unordered and do not support subscript access; the result is
     always a TypeError.  Convert to list first: list(set(x))[:N].

WIRE-UP (.claude/settings.json):
    {
      "hooks": {
        "PreToolUse": [{
          "matcher": "Bash",
          "hooks": [{"type": "command",
                     "command": "python3 /path/to/hooks/pre_shell_safety.py"}]
        }]
      }
    }

EXIT CODES:
    0  — allow the tool call
    2  — block the tool call; guidance is written to stderr and shown to Claude
"""

import json
import re
import sys


# ── Pattern definitions ───────────────────────────────────────────────────────

# Backtick inside double-quoted -c body
_BACKTICK = re.compile(
    r'\b(python3?|sh|bash|node|nodejs|ruby|perl|php)\s+-c\s+"([^"\\]|\\.)*`',
    re.DOTALL,
)

# {var!r[:N]} — conversion specifier followed by a slice (SyntaxError in Python)
_FSTRING_CONV_SLICE = re.compile(r'\{[^}]+![rsa]\[')

# set(...)[...] — set slicing (TypeError at runtime)
_SET_SLICE = re.compile(r'\bset\s*\([^)]*\)\s*\[')


def _c_bodies(cmd: str) -> list[str]:
    """Extract the quoted body strings from all `<lang> -c "..."` expressions."""
    return [
        m.group(1)
        for m in re.finditer(
            r'\b(?:python3?|sh|bash|node|nodejs|ruby|perl|php)\s+-c\s+"((?:[^"\\]|\\.)*)"',
            cmd, re.DOTALL,
        )
    ]


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except Exception:
        return 0

    if event.get("tool_name") != "Bash":
        return 0

    cmd = (event.get("tool_input") or {}).get("command", "")
    if not cmd:
        return 0

    # ── Check 1: backtick substitution hazard ─────────────────────────────────
    if _BACKTICK.search(cmd):
        sys.stderr.write(
            "BLOCKED — unsafe shell quoting: backtick inside double-quoted -c body.\n\n"
            "bash performs command substitution on backticks inside double quotes\n"
            "BEFORE the content is passed to the language runtime.  Any backtick\n"
            "in a narrative string (field names, header names, code identifiers)\n"
            "becomes an executed subshell command.\n\n"
            "Fix — choose any of these safe forms:\n\n"
            "  1. Single-quote the -c argument (backticks become literal):\n"
            "       python3 -c '...'\n\n"
            "  2. Heredoc with a quoted sentinel:\n"
            "       python3 <<'PY'\n"
            "       ...\n"
            "       PY\n\n"
            "  3. Write to a file (Write tool), then run it:\n"
            "       python3 /path/to/_snippet.py\n"
        )
        return 2

    # ── Checks 2 & 3: Python errors inside -c bodies ──────────────────────────
    for body in _c_bodies(cmd):
        if _FSTRING_CONV_SLICE.search(body):
            sys.stderr.write(
                "BLOCKED — invalid f-string conversion+slice: {var!r[:N]}\n\n"
                "Python requires the conversion specifier (!r/!s/!a) to be the last\n"
                "modifier before the closing brace.  Slicing after !r is a SyntaxError.\n\n"
                "Fix:\n"
                "  Slice BEFORE converting:   f'{var[:60]!r}'    ← correct\n"
                "  Or use repr() directly:    f'{repr(var)[:60]}' ← correct\n"
                "  Wrong:  f'{payload!r[:60]}'                    ← SyntaxError\n"
            )
            return 2

        if _SET_SLICE.search(body):
            sys.stderr.write(
                "BLOCKED — set() slicing raises TypeError at runtime.\n\n"
                "Sets are unordered and do not support subscript/slice access.\n\n"
                "Fix:\n"
                "  list(set(x))[:20]    ← convert to list first\n"
                "  sorted(set(x))[:20]  ← sorted list (deterministic order)\n"
            )
            return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
