"""Export master_timeline.tsv and optional report snippet."""
from __future__ import annotations

from pathlib import Path

from plugins.timeline_builder.models import NormalizedTimelineEvent

# Line / RecordRef are optional trailing columns (backward-compatible for readers
# that only use the first six).
TSV_COLUMNS = (
    "Timestamp", "Machine", "User", "Event", "Source", "Description",
    "Line", "RecordRef",
)


def _line_from_event(ev: NormalizedTimelineEvent) -> str:
    facts = ev.facts or {}
    for key in ("line", "line_number", "Line"):
        if facts.get(key) is not None:
            return str(facts[key])
    return ""


def write_master_timeline(
    events: list[NormalizedTimelineEvent],
    output_path: Path,
) -> dict:
    """Write tab-separated master timeline. Returns summary dict."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["\t".join(TSV_COLUMNS)]
    for ev in events:
        row = [
            ev.timestamp,
            ev.host,
            ev.user,
            ev.title,
            ev.source_artifact,
            ev.description.replace("\t", " ").replace("\n", " "),
            _line_from_event(ev),
            (ev.record_ref or ev.evidence_reference or "").replace("\t", " "),
        ]
        lines.append("\t".join(row))
    tmp = output_path.with_suffix(".tsv.tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tmp.replace(output_path)
    return {
        "path": str(output_path),
        "event_count": len(events),
        "columns": list(TSV_COLUMNS),
    }


def report_snippet_markdown(summary: dict) -> str:
    n = summary.get("event_count", 0)
    path = summary.get("path", "reports/master_timeline.tsv")
    rel = Path(path).name if path else "master_timeline.tsv"
    collapse = summary.get("collapse") or {}
    curate = summary.get("curate") or {}
    omitted = collapse.get("events_omitted", 0)
    dropped = curate.get("dropped", 0)
    bits = []
    if omitted:
        bits.append(f"collapsed {omitted} repetitive events")
    if dropped:
        bits.append(f"dropped {dropped} non-relevant rows")
    extra = ""
    if bits:
        extra = (
            " (" + "; ".join(bits)
            + "; critical/finding rows always kept). "
            "This is not a raw EVTX/session dump."
        )
    # What the timeline store read of the case's tables, in sum; the
    # per-table lines are in the file beside the timeline.
    cov = summary.get("coverage") or {}
    notes = []
    if cov.get("tables"):
        notes.append(f"The timeline store holds {cov.get('held', 0)} events from {cov['tables']} tables.")
        if cov.get("left_out"):
            notes.append(f"Its bound left out {cov['left_out']} events of {cov.get('cut_tables', 0)} "
                         "tables. On each host a table's part is taken in turns by each kind of record's "
                         "nearest event (the kinds nearest the times the findings state first) and by the "
                         "events nearest those times (each time in turn), so what was left out is, around "
                         "each time, the events farther than those kept, and the nearest events of the "
                         "kinds farthest from every such time. A table's held spans name where no event "
                         "of the mapped types was left out; rows the include rules refused or that state "
                         "no time are counted apart (NotAdmitted).")
        if cov.get("no_finding_time"):
            notes.append(f"{cov['no_finding_time']} tables were ranked with no finding time in the case: "
                         "they keep the events nearest their file's own time, newest first.")
        if cov.get("not_ingested"):
            notes.append(f"{cov['not_ingested']} tables are of a kind no timeline reader reads and gave no event.")
        if cov.get("unreadable"):
            notes.append(f"{cov['unreadable']} tables could not be opened.")
        if cov.get("partial"):
            notes.append(f"{cov['partial']} tables could be read only in part: their rows after the "
                         "fault the coverage file names gave no event.")
        notes.append(f"Per table: `{Path(summary.get('coverage_path') or 'master_timeline.coverage.tsv').name}`.")
    more = ("\n\n" + " ".join(notes)) if notes else ""
    return (
        f"\n\n## Master Timeline\n\n"
        f"A curated investigation timeline ({n} relevant rows, UTC) is "
        f"available at `{rel}`.{extra}{more}\n"
    )


def put_snippet_in_report(report_path: Path, snippet: str) -> bool:
    """Put the timeline note into the report as its own section: appended
    when the report has none, else in place of the section it has (a
    report written again after more work names the timeline as it is
    now, not as it was at the first writing)."""
    if not report_path.is_file():
        return False
    try:
        text = report_path.read_text(encoding="utf-8")
    except OSError:
        return False
    head = "## Master Timeline"
    at = text.find("\n" + head)
    if at < 0 and not text.startswith(head):
        new = text.rstrip() + snippet
    else:
        at = max(at, 0)
        end = text.find("\n## ", at + len(head) + 1)
        new = text[:at].rstrip() + snippet + (("\n" + text[end:].lstrip("\n")) if end >= 0 else "")
    if new == text:
        return False
    report_path.write_text(new, encoding="utf-8")
    return True
