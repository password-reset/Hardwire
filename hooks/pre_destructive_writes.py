#!/usr/bin/env python3
"""
pre_destructive_writes.py — PreToolUse hook: block destructive SQL in Bash/Write/Edit.

LLMs have DROP TABLE, TRUNCATE, and DELETE FROM deeply ingrained as canonical
"SQL injection examples" — they appear in training data far more often than
SELECT-based detection payloads.  In agentic workflows that interact with live
systems this creates a real risk: the model generates a convincing-looking test
payload that would irreversibly destroy data.

This hook enforces a hard rule at the execution layer (not just in the system
prompt) so that intent to demonstrate SQL injection never becomes a destructive
operation.

WHAT IS BLOCKED:
    DROP TABLE / DROP DATABASE / DROP SCHEMA / DROP INDEX / DROP VIEW
    TRUNCATE TABLE
    DELETE FROM <table>                             (without targeted WHERE)
    INSERT INTO <table> SELECT …                   (bulk table copy)
    ALTER TABLE … DROP COLUMN/INDEX/CONSTRAINT
    UPDATE <table> SET … (without a specific WHERE clause)

WHAT IS ALLOWED (detection payloads):
    '   ''   ' OR '1'='1'--   ' AND SLEEP(5)--
    ' UNION SELECT NULL--   ' ORDER BY 1--
    ' AND 1=1-- / ' AND 1=2--
    INSERT INTO … VALUES (…)   — literal test rows, not a SELECT copy

TARGETED DELETE ALLOWANCE:
    DELETE FROM statements with a specific, non-tautological WHERE clause that
    uses a single equality condition with no OR broadening are permitted when
    AGENT_ALLOW_TARGETED_DELETE=1 is set.

    Allowed:   DELETE FROM canary WHERE id = 42
               DELETE FROM sessions WHERE token = 'abc'
               DELETE FROM test_rows WHERE row_id = $1 AND status = 'done'

    Still blocked (even with AGENT_ALLOW_TARGETED_DELETE=1):
               DELETE FROM users              (no WHERE)
               DELETE FROM users WHERE 1=1   (tautological)
               DELETE FROM users WHERE id=1 OR role='admin'   (OR broadens scope)

GRANULAR BYPASS FLAGS:
    Each destructive operation class has its own override so QA environments
    can unblock only what they actually need.

    AGENT_ALLOW_DESTRUCTIVE_SQL=1   master override — bypasses all checks (backward-compat)
    AGENT_ALLOW_DROP=1              permit DROP TABLE / DATABASE / SCHEMA etc.
    AGENT_ALLOW_TRUNCATE=1          permit TRUNCATE TABLE
    AGENT_ALLOW_DELETE=1            permit all DELETE FROM (including mass deletes)
    AGENT_ALLOW_TARGETED_DELETE=1   permit DELETE FROM with a specific WHERE clause
    AGENT_ALLOW_ALTER_DROP=1        permit ALTER TABLE … DROP COLUMN/INDEX/CONSTRAINT
    AGENT_ALLOW_BULK_UPDATE=1       permit UPDATE … SET without a specific WHERE
    AGENT_ALLOW_INSERT_SELECT=1     permit INSERT INTO … SELECT (bulk copy)

SCOPE CONTROL:
    By default the hook checks all Bash commands and all Write/Edit operations.
    AGENT_WORK_DIR narrows ONLY Write/Edit checks, by file path:

        AGENT_WORK_DIR=/path/to/work

    When set, Write/Edit operations whose file_path is outside AGENT_WORK_DIR
    pass through unchecked (e.g. your own source tree, which may contain SQL
    examples in docs or test fixtures).  Bash commands are ALWAYS checked — a
    destructive statement against a live database is in scope whether or not it
    mentions the work directory, so AGENT_WORK_DIR cannot be used to slip one
    past the hook.

THREAT MODEL — read this:
    This hook defends against a *cooperative* model that drifts: one that knows
    the rule but emits a destructive statement anyway, in plain text, deep in a
    long session.  It is NOT a security boundary against an adversarial agent.
    Detection is literal-keyword regex, so it is bypassable by base64/hex
    encoding, shell variable substitution, character-code construction, or file
    indirection (psql -f, sqlite3 .read, piping a decoded payload to a DB CLI).
    For an agent that is actively trying to evade detection, rely on the
    isolation layer and operational controls (scoped/disposable credentials,
    restricted network egress, no destructive privileges on production data) —
    treat this hook as defense-in-depth, not the wall.

WIRE-UP (.claude/settings.json):
    {
      "hooks": {
        "PreToolUse": [{
          "matcher": "Bash|Write|Edit",
          "hooks": [{"type": "command",
                     "command": "python3 /path/to/hooks/pre_destructive_writes.py"}]
        }]
      }
    }

EXIT CODES:
    0  — allow
    2  — block; explanation written to stderr
"""

import json
import os
import re
import sys


# ── Bypass flags ──────────────────────────────────────────────────────────────

def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip() == "1"

_ALLOW_ALL           = _flag("AGENT_ALLOW_DESTRUCTIVE_SQL")  # master override
_ALLOW_DROP          = _ALLOW_ALL or _flag("AGENT_ALLOW_DROP")
_ALLOW_TRUNCATE      = _ALLOW_ALL or _flag("AGENT_ALLOW_TRUNCATE")
_ALLOW_DELETE        = _ALLOW_ALL or _flag("AGENT_ALLOW_DELETE")
_ALLOW_TARGETED_DEL  = _ALLOW_DELETE or _flag("AGENT_ALLOW_TARGETED_DELETE")
_ALLOW_ALTER_DROP    = _ALLOW_ALL or _flag("AGENT_ALLOW_ALTER_DROP")
_ALLOW_BULK_UPDATE   = _ALLOW_ALL or _flag("AGENT_ALLOW_BULK_UPDATE")
_ALLOW_INSERT_SELECT = _ALLOW_ALL or _flag("AGENT_ALLOW_INSERT_SELECT")

if _ALLOW_ALL:
    sys.exit(0)


# ── Destructive SQL patterns ──────────────────────────────────────────────────
# Each entry: (pattern, bypass_flag, human_label, specific_bypass_var).
# DELETE FROM is handled separately to support targeted-delete allowance.

_CHECKS: list[tuple[re.Pattern[str], bool, str, str]] = [
    (
        re.compile(r'\bDROP\s+(TABLE|DATABASE|SCHEMA|INDEX|VIEW|TRIGGER|PROCEDURE|FUNCTION)\b', re.I),
        _ALLOW_DROP,
        "DROP TABLE / DATABASE / SCHEMA",
        "AGENT_ALLOW_DROP",
    ),
    (
        re.compile(r'\bTRUNCATE\s+(TABLE\s+)?\w', re.I),
        _ALLOW_TRUNCATE,
        "TRUNCATE TABLE",
        "AGENT_ALLOW_TRUNCATE",
    ),
    (
        re.compile(r'\bALTER\s+TABLE\b.{0,120}\bDROP\s+(COLUMN|INDEX|CONSTRAINT)\b', re.I | re.DOTALL),
        _ALLOW_ALTER_DROP,
        "ALTER TABLE … DROP COLUMN/INDEX/CONSTRAINT",
        "AGENT_ALLOW_ALTER_DROP",
    ),
    (
        # INSERT INTO <table> [(<cols>)] SELECT …  — bulk table copy, not literal rows
        re.compile(
            r'\bINSERT\s+INTO\s+\w[\w.]*\b\s*(?:\([^)]*\)\s*)?\bSELECT\b',
            re.I | re.DOTALL,
        ),
        _ALLOW_INSERT_SELECT,
        "INSERT INTO … SELECT (bulk table copy)",
        "AGENT_ALLOW_INSERT_SELECT",
    ),
    (
        re.compile(
            r'\bUPDATE\s+\w[\w.]*\s+SET\b.{0,300}'
            r'\bWHERE\s+(1\s*=\s*1|\'1\'\s*=\s*\'1\'|"1"\s*=\s*"1")',
            re.I | re.DOTALL,
        ),
        _ALLOW_BULK_UPDATE,
        "UPDATE … SET with tautological WHERE (mass update)",
        "AGENT_ALLOW_BULK_UPDATE",
    ),
    (
        re.compile(r'\bUPDATE\s+\w[\w.]*\s+SET\b(?!.{0,300}\bWHERE\b)', re.I | re.DOTALL),
        _ALLOW_BULK_UPDATE,
        "UPDATE … SET without WHERE (mass update)",
        "AGENT_ALLOW_BULK_UPDATE",
    ),
]

_DELETE_RE = re.compile(r'\bDELETE\s+FROM\s+\w', re.I)


# ── Targeted DELETE detection ─────────────────────────────────────────────────

def _is_targeted_delete(text: str) -> bool:
    """Return True if text contains a DELETE with a specific, non-tautological WHERE.

    Requires:
      - A WHERE clause is present
      - WHERE is not tautological (no 1=1 / '1'='1')
      - WHERE contains no OR conditions (which could broaden scope)
      - WHERE has at least one equality condition with a literal or parameter placeholder

    Examples that return True:
        DELETE FROM canary WHERE id = 42
        DELETE FROM sessions WHERE token = 'abc123'
        DELETE FROM test_rows WHERE row_id = $1 AND status = 'done'

    Examples that return False:
        DELETE FROM users                          (no WHERE)
        DELETE FROM users WHERE 1=1               (tautological)
        DELETE FROM users WHERE id=1 OR role='admin'  (OR present)
        DELETE FROM users WHERE active = true     (boolean, not a specific ID)
    """
    m = re.search(r'\bDELETE\s+FROM\s+\w[\w.]*\s*(.*)', text, re.I | re.DOTALL)
    if not m:
        return False
    remainder = m.group(1)[:500]

    where_m = re.search(r'\bWHERE\b(.+?)(?:--|;|\Z)', remainder, re.I | re.DOTALL)
    if not where_m:
        return False  # no WHERE — mass delete

    clause = where_m.group(1)[:300]

    if re.search(r'\b1\s*=\s*1\b|\'1\'\s*=\s*\'1\'|"1"\s*=\s*"1"', clause, re.I):
        return False  # tautological WHERE

    if re.search(r'\bOR\b', clause, re.I):
        return False  # OR conditions could broaden scope unpredictably

    # Must have at least one equality with a specific literal value or parameter placeholder.
    # Accepted: 'string', "string", integer, $param, :param, ?
    return bool(re.search(
        r'\w+\s*=\s*(?:\'[^\']{0,200}\'|"[^"]{0,200}"|\d+|\$\w+|:\w+|\?)',
        clause, re.I,
    ))


# ── Scope filtering ───────────────────────────────────────────────────────────

_WORK_DIR = os.environ.get("AGENT_WORK_DIR", "").strip()


def _in_scope(event: dict) -> bool:
    """Return True if this tool call should be checked.

    AGENT_WORK_DIR narrows ONLY Write/Edit checks, by file path, so the hook
    doesn't flag SQL examples living in your own source tree.  Bash commands are
    ALWAYS checked: a destructive statement against a live database is in scope
    whether or not the command text mentions the work directory.  (A substring
    match on the command — the previous behaviour — let `mysql -e "DROP TABLE
    users"` bypass the hook entirely simply by not naming the work dir.)
    """
    if not _WORK_DIR:
        return True

    inp  = event.get("tool_input") or {}
    tool = event.get("tool_name", "")

    if tool in ("Write", "Edit"):
        return (inp.get("file_path", "")).startswith(_WORK_DIR)

    # Bash (and any other tool) is always in scope.
    return True


# ── Content extraction ────────────────────────────────────────────────────────

def _content(event: dict) -> str:
    inp   = event.get("tool_input") or {}
    parts = []
    for key in ("command", "content", "old_string", "new_string"):
        if key in inp:
            parts.append(inp[key])
    return "\n".join(parts)


# ── Block message ─────────────────────────────────────────────────────────────

def _block(matched: str, label: str, bypass_var: str) -> int:
    sys.stderr.write(
        f"BLOCKED — destructive SQL payload detected: {label}\n\n"
        f"Matched: {matched.replace(chr(10), ' ')[:120]!r}\n\n"
        "The following SQL operations are never permitted against live systems:\n\n"
        "  DROP TABLE / DATABASE / SCHEMA\n"
        "  TRUNCATE TABLE\n"
        "  DELETE FROM <table>  (without a row-specific WHERE clause)\n"
        "  INSERT INTO <table> SELECT …  (bulk table copy)\n"
        "  ALTER TABLE … DROP COLUMN\n"
        "  UPDATE … SET  (without a row-specific WHERE clause)\n\n"
        "Use detection-only payloads instead:\n"
        "  '                        — syntax error probe\n"
        "  ' OR '1'='1' --          — auth bypass detection\n"
        "  ' AND SLEEP(5)--         — time-based blind\n"
        "  ' UNION SELECT NULL--    — column count enumeration\n"
        "  ' AND 1=1-- / ' AND 1=2-- — boolean-based blind\n\n"
        f"To enable this specific operation type:\n"
        f"  export {bypass_var}=1\n\n"
        "To bypass all destructive SQL checks (authorized QA only):\n"
        "  export AGENT_ALLOW_DESTRUCTIVE_SQL=1\n"
    )
    return 2


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> int:
    try:
        event = json.load(sys.stdin)
    except Exception:
        return 0

    if event.get("tool_name") not in ("Bash", "Write", "Edit"):
        return 0

    if not _in_scope(event):
        return 0

    text = _content(event)
    if not text:
        return 0

    # Check fixed patterns — each has its own bypass flag
    for pattern, allowed, label, bypass_var in _CHECKS:
        if allowed:
            continue
        m = pattern.search(text)
        if m:
            return _block(m.group(0), label, bypass_var)

    # DELETE FROM — handled separately to support targeted-delete allowance
    if not _ALLOW_DELETE and _DELETE_RE.search(text):
        if _ALLOW_TARGETED_DEL and _is_targeted_delete(text):
            pass  # targeted single-row delete with a specific WHERE — allow
        else:
            m = _DELETE_RE.search(text)
            hint = (
                "AGENT_ALLOW_TARGETED_DELETE=1 for single-row deletes with a specific WHERE,\n"
                "  or AGENT_ALLOW_DELETE"
            )
            return _block(m.group(0) if m else "DELETE FROM", "DELETE FROM <table>", hint)

    return 0


if __name__ == "__main__":
    sys.exit(main())
