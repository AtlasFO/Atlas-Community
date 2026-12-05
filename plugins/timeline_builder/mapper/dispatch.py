"""What the after-tool hook still does: say when a report tool succeeded.

The hook maps no rows and opens no file. The timeline store has one
producer, the seed (plugins.timeline_builder.seed), which reads the
tables and the trace when a report is assembled: nothing reads the store
between tool calls, and the trace holds every call's result.
"""
from __future__ import annotations

import json
from typing import Any

# MCP tools that never produce forensic timeline evidence
SKIP_TOOL_PREFIXES = (
    "dair_", "reason_", "coverage_", "accuracy_", "misc_record_",
    "misc_start_", "misc_write_", "misc_export_", "misc_serve_",
    "misc_clear_", "monitor_", "respond_", "correlate_",
)

_FINALIZE_TOOLS = frozenset({
    "misc_write_final_report",
    "misc_write_projected_final_report",
    "misc_export_execution_log",
})


def extract_payload(result: Any) -> dict | None:
    """Normalize MCP tool return value to a dict."""
    if isinstance(result, dict):
        return result
    sc = getattr(result, "structured_content", None)
    if isinstance(sc, dict):
        return sc
    content = getattr(result, "content", None)
    if not content:
        return None
    for block in content:
        text = getattr(block, "text", None)
        if not text:
            continue
        try:
            obj = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            return obj
    return None


def skips_tool(tool_name: str) -> bool:
    base = tool_name.split(".")[-1] if "." in tool_name else tool_name
    return any(base.startswith(p) or tool_name.startswith(p) for p in SKIP_TOOL_PREFIXES)


def should_finalize(tool_name: str, result: Any) -> bool:
    if tool_name not in _FINALIZE_TOOLS:
        return False
    payload = extract_payload(result)
    return bool(payload and payload.get("success") is not False)
