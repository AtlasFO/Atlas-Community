"""Timeline Builder — addon registration.

The SDK's worked ``@hook()`` example (see docs/addons.md): one method per
event. After a tool call it only notes that a report tool succeeded; the
timeline store is seeded when core says a report is being assembled, and
the curated timeline is written once the report is.
"""
from __future__ import annotations

import sys
import traceback

from core.addons import REPORT_ASSEMBLING, REPORT_FINALIZED, Addon, hook
from plugins.timeline_builder.mapper.dispatch import should_finalize
from plugins.timeline_builder.finalize import maybe_finalize_from_tool


class TimelineBuilderAddon(Addon):
    name = "timeline_builder"

    @hook()
    def capture(self, tool_name: str, args: dict, result) -> None:
        """After a report or export tool succeeded: write the curated
        timeline. No row is mapped and no file opened per tool call; the
        store is seeded from the tables and the trace when a report is
        assembled (``prepare``). Fail-open."""
        try:
            if should_finalize(tool_name, result):
                maybe_finalize_from_tool(tool_name, args, result)
        except Exception as exc:  # noqa: BLE001 — never break investigations
            print(f"[timeline_builder WARN] {tool_name}: {exc!r}",
                  file=sys.stderr)
            traceback.print_exc(file=sys.stderr)


    @hook(REPORT_ASSEMBLING)
    def prepare(self, case_dir: str) -> dict:
        """Bring the timeline store up to date before core resolves a
        report's evidence against it. Fires several times per report; a
        pass that finds nothing changed reads no table and writes nothing."""
        from plugins.timeline_builder.seed import seed_case_timeline
        return seed_case_timeline(case_dir) if case_dir else {}

    @hook(REPORT_FINALIZED)
    def finalize(self, case_dir: str, report_path: str) -> dict:
        """Write the curated master_timeline.tsv for a report just written.

        Core dispatches this after any final report lands, whichever writer
        produced it. The addon is optional: when it is switched off nothing
        here runs and the report simply has no curated timeline — core's own
        Attack Timeline section is built from the claim graph regardless.
        """
        from plugins.timeline_builder.finalize import finalize_timeline
        # An empty case_dir means the caller did not know it; the finalizer
        # resolves the active case itself in that case.
        return finalize_timeline(case_dir=case_dir or None,
                                 report_path=report_path or None)


def register(mcp) -> None:
    """Entry point for core.plugins.register_plugins()."""
    TimelineBuilderAddon().register(mcp)
