"""The timeline store of one case: where it lies, how it is read and written.

``reports/.timeline_build/events.jsonl`` holds one normalized event per
line. One producer writes it, whole (plugins.timeline_builder.seed, under
its lock): a temp file replaces the store, so a reader sees the old store
or the new one, never a part of either.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from plugins.timeline_builder.models import NormalizedTimelineEvent

_OUTPUT_DIR = "reports"
_BUILD_DIR = ".timeline_build"
_EVENTS_FILE = "events.jsonl"
_MASTER_TIMELINE = "master_timeline.tsv"
_COVERAGE = "master_timeline.coverage.tsv"


class TimelineBuilder:
    """One global investigation timeline per case directory."""

    def __init__(self, case_dir: Path) -> None:
        self.case_dir = Path(case_dir)
        self.output_dir = self.case_dir / _OUTPUT_DIR
        self.build_dir = self.output_dir / _BUILD_DIR
        self.events_path = self.build_dir / _EVENTS_FILE
        self.master_timeline_path = self.output_dir / _MASTER_TIMELINE
        self.coverage_path = self.output_dir / _COVERAGE

    @classmethod
    def for_case(cls, case_dir: str | Path | None) -> "TimelineBuilder | None":
        return cls(Path(os.path.abspath(str(case_dir)))) if case_dir else None

    def all_events(self) -> list[NormalizedTimelineEvent]:
        """The store as it is on disk now."""
        out: list[NormalizedTimelineEvent] = []
        try:
            with open(self.events_path, encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        try:
                            out.append(NormalizedTimelineEvent.from_json(json.loads(line)))
                        except (ValueError, TypeError):
                            continue
        except OSError:
            pass
        return out

    def write(self, events: list[NormalizedTimelineEvent]) -> None:
        """Replace the store with ``events`` (a temp file, then one rename)."""
        self.build_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.events_path.with_suffix(".jsonl.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev.to_json(), ensure_ascii=False, default=str) + "\n")
        os.replace(tmp, self.events_path)

    def merged_sorted_deduped(self) -> list[NormalizedTimelineEvent]:
        """Single chronology. The store holds each event once (its
        store_key), so this only sorts."""
        return sorted(self.all_events(), key=lambda e: (e.timestamp, e.host, e.event_type))

    def clear(self) -> None:
        for path in (self.events_path, self.build_dir / "seeded.json"):
            try:
                path.unlink()
            except OSError:
                pass
