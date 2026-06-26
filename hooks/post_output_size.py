#!/usr/bin/env python3
"""
post_output_size.py — PostToolUse hook: warn when Bash output floods context.

Large Bash outputs are the primary cause of context-window exhaustion in
agentic Claude Code sessions.  Commands like grep -rn on a large tree, find
on a deep filesystem, strings on a large binary, or cat on a big log file can
produce thousands of lines.  When that output lands inline in the conversation
context, it:

  - Consumes context tokens that could hold task-relevant information
  - Triggers autocompaction, which silently drops earlier context
  - Forces repeated re-reading of the same large output on each turn

This PostToolUse hook fires after every Bash call and emits a warning (or a
stronger reminder) when the output exceeds configurable thresholds.  It does
NOT block or discard the output — it warns so the agent redirects future
similar commands to a file.

THRESHOLDS:
    AGENT_OUTPUT_WARN_CHARS   default 3000   soft warning
    AGENT_OUTPUT_BLOCK_CHARS  default 10000  strong reminder

WIRE-UP (.claude/settings.json):
    {
      "hooks": {
        "PostToolUse": [{
          "matcher": "Bash",
          "hooks": [{"type": "command",
                     "command": "python3 /path/to/hooks/post_output_size.py"}]
        }]
      }
    }

EXIT CODES:
    Always 0 — this hook warns but never blocks (blocking would discard output
    that may be partially useful).

HOW THE WARNING REACHES THE MODEL:
    A PostToolUse hook's plain stdout (with exit 0) is written to the debug log
    only — Claude never sees it.  To inject a reminder the model will actually
    read on the next turn, the warning is emitted as JSON on stdout using the
    documented hookSpecificOutput.additionalContext field:

        {"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                "additionalContext": "…warning…"}}

    See https://code.claude.com/docs/en/hooks (PostToolUse decision control).
"""

import json
import os
import sys

_WARN  = int(os.environ.get("AGENT_OUTPUT_WARN_CHARS",  "3000"))
_BLOCK = int(os.environ.get("AGENT_OUTPUT_BLOCK_CHARS", "10000"))


def _emit(context: str) -> None:
    """Inject `context` into the model's context as a PostToolUse reminder."""
    json.dump(
        {"hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": context,
        }},
        sys.stdout,
    )


def main() -> None:
    raw = sys.stdin.read()
    if not raw.strip():
        return

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return

    if data.get("tool_name") != "Bash":
        return

    response = data.get("tool_response", {})
    if isinstance(response, dict):
        output = response.get("output", "") or ""
    elif isinstance(response, str):
        output = response
    else:
        output = str(response)

    chars = len(output)
    lines = output.count("\n")

    if chars >= _BLOCK:
        _emit(
            f"⚠️  CONTEXT WARNING: Bash output was {chars:,} characters ({lines:,} lines). "
            f"Output this large rapidly exhausts the context window and causes "
            f"autocompact thrashing.\n"
            f"REQUIRED for future similar commands: redirect output to a file, "
            f"then print only the first 50 lines inline:\n"
            f"  command > /path/to/output.txt && head -50 /path/to/output.txt\n"
            f"Never let grep -rn, find, strings, cat, or similar commands "
            f"flood context directly."
        )
    elif chars >= _WARN:
        _emit(
            f"⚡ Output size notice: {chars:,} chars / {lines:,} lines. "
            f"If this is a scan or enumeration command, redirect to a file next time."
        )


if __name__ == "__main__":
    main()
