"""Deterministic evidence resolution for forensic report findings.

Provenance-first order (never silent heuristic as direct evidence):

1. Direct ``record_ref`` / unique event reference → exact Timeline / tool row
2. ``call_id`` → exact tool output (evidence_index / trace); Timeline only if
   the link is deterministic
3. Artifact + locator → exact normalized/raw tool output
4. Controlled correlation (host + timestamp + attributes) only when no
   explicit provenance — **labeled** ``correlated``, never as direct support
5. If unresolved: explicit note + retain source/trace refs (no nearby guess)

Representative selection is claim-aware (homogeneous vs multi-component).
Raw lines are copied from artifacts only — never invented or paraphrased.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

from core.input_kind import open_text
from core.auth_ontology import (
    WINDOWS_AUTH_BRUTE_EIDS,
    WINDOWS_AUTH_FAILURE_EIDS,
    WINDOWS_AUTH_RELATED_EIDS,
    eid_alt,
)

SCHEMA_VERSION = "1.0"

_HOMOGENEOUS_MAX_SHOW = 6
_HOMOGENEOUS_THRESHOLD = 12
_COMPONENT_MAX = 4

_RECORD_REF_RE = re.compile(
    r"(?i)\b(?:record_ref|evidence_reference|event_ref)\s*[:=]\s*"
    r"([^\s,;\"']+)"
)
_CALL_ID_RE = re.compile(r"(?i)\bcall[_ ]?id\s*[=:]?\s*(\d+)\b")
_LINE_RE = re.compile(r"(?i)\bline\s*[:=]?\s*(\d+)\b")
# Case-relative forensic paths cited in findings / supporting_evidence.
_CASE_PATH_RE = re.compile(
    r"(?i)\b((?:evidence|analysis)/[A-Za-z0-9_./\-]+\."
    r"(?:csv|tsv|txt|json|jsonl|log|evtx))\b"
)
_SOURCE_FILE_RE = re.compile(
    r"(?i)(?:Source File|artifact)\s*[:=]\s*"
    r"((?:evidence|analysis)/[A-Za-z0-9_./\-]+|"
    r"[A-Za-z0-9_.\-]+\.(?:csv|tsv|txt|json|log))"
)
# Only joiners used in compound citations — never ``/`` (path separator).
_COMPOUND_SPLIT_RE = re.compile(
    r"\s*(?:\+|\band\b)\s*",
    re.I,
)

_COMPONENT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("rdp_access", re.compile(
        r"(?i)\b(?:RDP|remote\s+desktop|logon\s+type\s*10|T1133)\b")),
    ("authentication", re.compile(
        rf"(?i)\b(?:{eid_alt(WINDOWS_AUTH_RELATED_EIDS)}|Kerberos|NTLM|logon|authenticat)\b")),
    ("lateral_movement", re.compile(
        r"(?i)\b(?:lateral|SMB|admin\s+share|T1021|network\s+logon|"
        r"logon\s+type\s*3)\b")),
    ("execution", re.compile(
        r"(?i)\b(?:execut|PowerShell|cmd\.exe|process\s+creation|T1059)\b")),
    ("malware_detection", re.compile(
        r"(?i)\b(?:Defender|malware|ransom|Trojan|detection|1116|1117)\b")),
    ("encryption", re.compile(
        r"(?i)\b(?:encrypt|ransom(?:ware)?\s+file|T1486)\b")),
    ("credential_access", re.compile(
        r"(?i)\b(?:credential|LSASS|DCSync|T1003|mimikatz)\b")),
    ("persistence", re.compile(
        r"(?i)\b(?:scheduled\s+task|persistence|Run\s+key|T1053|T1547)\b")),
    ("brute_force", re.compile(
        r"(?i)\b(?:brute.?force|password\s+spray|spray|T1110|"
        r"wrong\s+password|4776)\b")),
]

# Locator substrings that widen the artifact scan (see "3) Artifact +
# locator" below) — brute-force/auth-failure evidence needs more lines
# scanned to catch repeated failed-logon entries. EIDs sourced from
# auth_ontology, not hardcoded here, so this can't silently drift out of
# sync with the canonical list the way it once did.
_AUTH_WIDEN_LOCATOR_TOKENS: tuple[str, ...] = (
    ("spray", "brute") + WINDOWS_AUTH_FAILURE_EIDS + WINDOWS_AUTH_BRUTE_EIDS
)


@dataclass
class EvidenceEvent:
    text: str
    source: str = ""
    line: int | None = None
    record_ref: str = ""
    call_id: int | None = None
    component: str = ""
    provenance: str = "direct"  # direct | correlated | unresolved_ref | analyst_note (_prose_call)
    timestamp: str = ""
    host: str = ""
    # How much of the claim this record carries: 0 = nothing in common,
    # 1 = a date or address, ≥2 = a timestamp, identifier or event id.
    relevance: int = 0
    # A record read as data from a call's saved result (_row_event) carries
    # its own fields, so no reader takes them out of ``text`` by position
    # or by its first date: ``record`` is its place ("row 7" of the table
    # the call read, else "result row #3"), ``time_label`` the column
    # ``timestamp`` was read from, ``user`` its account column's value and
    # ``event`` the short form a timeline cell shows. A timeline-store
    # event carries ``user`` and ``event`` too, and ``fields``: the cells
    # its mapper kept, by name (each cut to the table tools' cell cap), as
    # does a line of a delimited table read with the table's header. All
    # empty on a line of text: nothing is read out of text by position.
    record: str = ""
    time_label: str = ""
    user: str = ""
    event: str = ""
    fields: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvidencePack:
    node_id: str = ""
    events: list[EvidenceEvent] = field(default_factory=list)
    observed_count: int | None = None
    timeframe_start: str = ""
    timeframe_end: str = ""
    unresolved_note: str = ""
    retained_refs: list[str] = field(default_factory=list)
    selection_mode: str = ""
    # The referenced calls whose saved result was read, and what the read
    # left out of ``events`` (records past the per-call bound, records
    # past the read bound, a call that printed no record of the claim).
    cited_calls: list[int] = field(default_factory=list)
    call_notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "node_id": self.node_id,
            "events": [e.to_dict() for e in self.events],
            "observed_count": self.observed_count,
            "timeframe_start": self.timeframe_start,
            "timeframe_end": self.timeframe_end,
            "unresolved_note": self.unresolved_note,
            "retained_refs": list(self.retained_refs),
            "selection_mode": self.selection_mode,
            "cited_calls": list(self.cited_calls),
            "call_notes": list(self.call_notes),
        }


def _case_root(case_dir: str | os.PathLike) -> Path:
    return Path(case_dir).resolve()


def _evidence_index_path(case_dir: Path) -> Path:
    return case_dir / "analysis" / "evidence_index.db"


def _trace_paths(case_dir: Path) -> list[Path]:
    analysis = case_dir / "analysis"
    if not analysis.is_dir():
        return []
    return sorted(
        analysis.glob("*_trace.json"),
        key=lambda p: p.stat().st_mtime,
    )


def _windows_for_call_id(
    case_dir: Path, call_id: int, *, limit: int = 40,
) -> list[dict[str, Any]]:
    """The index windows of ``call_id`` in the order its output was cut
    into them, the output's start first (a one-line output gives every
    window the same line_start, so the window id orders them)."""
    db = _evidence_index_path(case_dir)
    if not db.is_file():
        return []
    try:
        conn = sqlite3.connect(str(db), timeout=10.0)
        rows = conn.execute(
            "SELECT s.call_id, s.tool, s.source_path, w.line_start, "
            "w.line_end, w.event_time, w.raw_text "
            "FROM sources s JOIN windows w ON w.source_id = s.source_id "
            "WHERE s.call_id = ? ORDER BY s.source_id, w.window_id LIMIT ?",
            (int(call_id), max(1, limit)),
        ).fetchall()
        conn.close()
    except sqlite3.Error:
        return []
    return [
        {
            "call_id": r[0],
            "tool": r[1],
            "source_path": r[2],
            "line_start": r[3],
            "line_end": r[4],
            "event_time": r[5],
            "raw_text": r[6],
        }
        for r in rows
    ]


# Parsed timeline per file, keyed by path and stamped with the file's size
# and mtime. The events are read once per report: re-parsing the whole file
# for every claim's resolution is quadratic on a large events.jsonl and
# exhausts time and memory at report assembly.
_TIMELINE_CACHE: dict[str, tuple[int, int, list[dict[str, Any]]]] = {}
# Every event field the resolver reads (see _event_from_timeline,
# _find_timeline_by_record_ref and the correlation loops).
_EVENT_FIELDS = ("timestamp", "host", "user", "event_type", "title", "description",
                 "source_artifact", "source_identifier", "evidence_reference",
                 "record_ref", "facts", "line", "call_id", "call_ids", "artifacts",
                 "record_refs", "event", "machine", "source_label", "original_tool")


def _load_jsonl_cached(path: Path) -> list[dict[str, Any]]:
    try:
        st = path.stat()
    except OSError:
        return []
    key = str(path)
    hit = _TIMELINE_CACHE.get(key)
    if hit and hit[0] == st.st_mtime_ns and hit[1] == st.st_size:
        return hit[2]
    out: list[dict[str, Any]] = []
    intern: dict[str, str] = {}

    def _compact(ev: dict) -> dict:
        # Only the fields the resolver reads, with the values that repeat
        # across hundreds of thousands of events (host, user, type, source)
        # shared instead of copied; copied, they cost gigabytes.
        slim = {}
        for k in _EVENT_FIELDS:
            v = ev.get(k)
            if v is None:
                continue
            if isinstance(v, str) and len(v) <= 80:
                v = intern.setdefault(v, v)
            slim[k] = v
        return slim
    try:
        with path.open(encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(ev, dict):
                    out.append(_compact(ev))
    except OSError:
        return []
    _TIMELINE_CACHE.clear()          # one timeline per process is plenty
    _TIMELINE_CACHE[key] = (st.st_mtime_ns, st.st_size, out)
    return out


def _timeline_events_jsonl(case_dir: Path) -> list[dict[str, Any]]:
    candidates = [
        case_dir / "reports" / ".timeline_build" / "events.jsonl",
        case_dir / "analysis" / ".timeline_build" / "events.jsonl",
    ]
    reports = case_dir / "reports"
    if reports.is_dir():
        for p in reports.rglob("events.jsonl"):
            if ".timeline_build" in str(p):
                candidates.append(p)
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in candidates:
        key = str(path)
        if not path.is_file() or key in seen:
            continue
        seen.add(key)
        out = _load_jsonl_cached(path)
        if out:
            break
    if out:
        return out
    # Fallback: master_timeline.tsv (with optional Line / RecordRef columns)
    return _timeline_events_from_tsv(case_dir)


def _timeline_events_from_tsv(case_dir: Path) -> list[dict[str, Any]]:
    candidates = [
        case_dir / "analysis" / "master_timeline.tsv",
        case_dir / "reports" / "master_timeline.tsv",
        case_dir / "exports" / "master_timeline.tsv",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rows = text.splitlines()
        if len(rows) < 2:
            continue
        header = [h.strip() for h in rows[0].split("\t")]
        idx = {h.lower(): i for i, h in enumerate(header)}

        def _col(parts: list[str], *names: str) -> str:
            for name in names:
                i = idx.get(name.lower())
                if i is not None and i < len(parts):
                    return parts[i]
            return ""

        out: list[dict[str, Any]] = []
        for row in rows[1:]:
            if not row.strip():
                continue
            parts = row.split("\t")
            line_s = _col(parts, "Line", "line")
            line_n = None
            if line_s:
                try:
                    line_n = int(line_s)
                except ValueError:
                    pass
            ref = _col(parts, "RecordRef", "record_ref")
            facts: dict[str, Any] = {}
            if line_n is not None:
                facts["line"] = line_n
            out.append({
                "timestamp": _col(parts, "Timestamp", "timestamp"),
                "host": _col(parts, "Machine", "host"),
                "user": _col(parts, "User", "user"),
                "title": _col(parts, "Event", "title", "event"),
                "source_artifact": _col(parts, "Source", "source"),
                "description": _col(parts, "Description", "description"),
                "record_ref": ref,
                "facts": facts,
            })
        if out:
            return out
    return []


_REF_PLACE_RE = re.compile(r"^(/.*?)(:\d+(?::[^:/\\]*)?)$")


def _ref_form(ref: Any, case_dir: Path | None) -> str:
    """A record reference (``<path>:<row>:<id>``) with its path named as
    the store names a table (core.provenance.case_form): case-relative, or
    ``<image>::<path inside the volume>`` for a table read through a
    filesystem the access plan mounted. A reference written with the
    absolute path of the day (a claim's locator, the mount path a table
    tool was given) names the same record."""
    text = str(ref or "")
    m = _REF_PLACE_RE.match(text) if case_dir is not None else None
    if m is None:
        return text
    from core.provenance import case_form
    return case_form(m.group(1), case_dir) + m.group(2)


def _find_timeline_by_record_ref(
    events: list[dict[str, Any]], record_ref: str, case_dir: Path | None = None,
) -> dict[str, Any] | None:
    if not record_ref:
        return None
    want = _ref_form(record_ref, case_dir)
    for ev in events:
        facts = ev.get("facts") or {}
        for have in (ev.get("record_ref"), ev.get("evidence_reference"), ev.get("source_identifier"),
                     facts.get("record_ref") if isinstance(facts, dict) else None):
            if have and (have == record_ref or _ref_form(have, case_dir) == want):
                return ev
    return None


def _format_timeline_event(ev: dict[str, Any]) -> str:
    parts = [
        ev.get("timestamp") or ev.get("Timestamp") or "",
        ev.get("host") or ev.get("Machine") or "",
        ev.get("user") or ev.get("User") or "",
        ev.get("title") or ev.get("Event") or ev.get("event_type") or "",
        ev.get("source_artifact") or ev.get("Source") or "",
        (ev.get("description") or ev.get("Description") or "").replace("\n", " "),
    ]
    return "\t".join(str(p) for p in parts)


def _event_from_timeline(
    ev: dict[str, Any], *, provenance: str = "direct", component: str = "",
) -> EvidenceEvent:
    line = None
    facts = ev.get("facts") if isinstance(ev.get("facts"), dict) else {}
    if facts.get("line") is not None:
        try:
            line = int(facts["line"])
        except (TypeError, ValueError):
            pass
    src = ev.get("source_artifact") or ev.get("Source") or "master_timeline.tsv"
    ref = (
        ev.get("record_ref")
        or ev.get("RecordRef")
        or ev.get("evidence_reference")
        or ""
    )
    from tools.tabular import _CELL_CAP
    held = facts.get("fields") if isinstance(facts.get("fields"), dict) else {}
    return EvidenceEvent(
        fields={str(k): str(v)[:_CELL_CAP] for k, v in held.items()},
        text=_format_timeline_event(ev),
        source=str(src),
        line=line,
        record_ref=str(ref),
        component=component,
        provenance=provenance,
        timestamp=str(ev.get("timestamp") or ev.get("Timestamp") or ""),
        host=str(ev.get("host") or ev.get("Machine") or ""),
        user=str(ev.get("user") or ev.get("User") or ""),
        event=str(ev.get("title") or ev.get("Event") or ev.get("event_type") or ""),
    )


def _extract_refs_from_node(node: dict[str, Any]) -> dict[str, Any]:
    record_refs: list[str] = []
    call_ids: list[int] = []
    artifacts: list[dict[str, Any]] = []

    def _add_call(c: Any) -> None:
        try:
            ci = int(c)
        except (TypeError, ValueError):
            return
        if ci and ci not in call_ids:
            call_ids.append(ci)

    for cid in node.get("input_call_ids") or []:
        _add_call(cid)
    # Do NOT treat source_finding_call_id (the misc.record_finding call) as
    # evidence provenance — it never resolves to forensic events and pollutes
    # Attack Timeline readiness with empty/banner windows.

    for item in node.get("evidence") or []:
        if not isinstance(item, dict):
            continue
        if item.get("call_id"):
            _add_call(item["call_id"])
        art = str(item.get("artifact") or "")
        loc = str(item.get("locator") or "")
        blob = f"{art} {loc}"
        for m in _RECORD_REF_RE.finditer(blob):
            record_refs.append(m.group(1))
        if ":" in loc and not loc.startswith("call_id"):
            if re.search(r"\.\w{2,5}:\d+", loc) or loc.count(":") >= 2:
                if loc not in record_refs:
                    record_refs.append(loc)
        for m in _CALL_ID_RE.finditer(blob):
            _add_call(m.group(1))
        if art and art not in ("supporting_evidence", "trace_call", "timeline"):
            lm = _LINE_RE.search(loc)
            # Compound ``A.csv + B.csv`` → one artifact entry per file
            for part in split_artifact_names(art) or [art]:
                artifacts.append({
                    "artifact": part,
                    "locator": loc,
                    "call_id": item.get("call_id"),
                    "line": lm.group(1) if lm else None,
                })
        elif art == "supporting_evidence" and loc:
            for m in _RECORD_REF_RE.finditer(loc):
                record_refs.append(m.group(1))
            # Persist path citations from prose into resolvable artifact refs.
            lm = _LINE_RE.search(loc)
            for path in extract_case_paths_from_text(loc):
                artifacts.append({
                    "artifact": path,
                    "locator": loc[:500],
                    "call_id": item.get("call_id"),
                    "line": lm.group(1) if lm else None,
                })

    seen: set[str] = set()
    uniq_refs = []
    for r in record_refs:
        if r not in seen:
            seen.add(r)
            uniq_refs.append(r)

    return {
        "record_refs": uniq_refs,
        "call_ids": call_ids,
        "artifacts": artifacts,
    }


def _detect_components(node: dict[str, Any]) -> list[str]:
    text = " ".join([
        str(node.get("statement") or ""),
        str(node.get("reasoning") or ""),
    ])
    hits = [name for name, rx in _COMPONENT_PATTERNS if rx.search(text)]
    return hits or ["general"]


def _is_homogeneous(components: list[str], event_count: int) -> bool:
    if event_count < _HOMOGENEOUS_THRESHOLD:
        return False
    if components == ["brute_force"]:
        return True
    if len(components) == 1 and components[0] in (
        "brute_force", "authentication", "lateral_movement",
    ):
        return True
    return len(components) == 1


def _select_homogeneous(events: list[EvidenceEvent]) -> list[EvidenceEvent]:
    if len(events) <= _HOMOGENEOUS_MAX_SHOW:
        return events
    n = len(events)
    idxs = {0, n - 1}
    mid_count = min(4, _HOMOGENEOUS_MAX_SHOW - 2)
    for i in range(mid_count):
        idxs.add(1 + int((n - 2) * (i + 1) / (mid_count + 1)))
    return [events[i] for i in sorted(idxs)]


def _select_multi_component(
    events: list[EvidenceEvent], components: list[str],
) -> list[EvidenceEvent]:
    by_comp: dict[str, list[EvidenceEvent]] = {c: [] for c in components}
    unlabeled: list[EvidenceEvent] = []
    for ev in events:
        c = ev.component or "general"
        if c in by_comp:
            by_comp[c].append(ev)
        else:
            unlabeled.append(ev)
    out: list[EvidenceEvent] = []
    pat = dict(_COMPONENT_PATTERNS)
    for c in components:
        chunk = by_comp.get(c) or []
        if not chunk and unlabeled:
            rx = pat.get(c)
            matched = (
                [e for e in unlabeled if rx and rx.search(e.text)]
                if rx else []
            )
            chunk = matched or unlabeled[:_COMPONENT_MAX]
            used = {id(e) for e in chunk}
            unlabeled = [e for e in unlabeled if id(e) not in used]
        out.extend(chunk[:_COMPONENT_MAX])
    if not out:
        return events[:_HOMOGENEOUS_MAX_SHOW]
    seen: set[str] = set()
    deduped = []
    for e in out:
        key = e.text[:200]
        if key in seen:
            continue
        seen.add(key)
        deduped.append(e)
    return deduped


def _rel_source(case_dir: Path, path: Path) -> str:
    try:
        return str(path.relative_to(case_dir))
    except ValueError:
        return str(path)


def split_artifact_names(artifact: str) -> list[str]:
    """Split compound citations like ``A.csv + B.csv`` into path parts."""
    raw = (artifact or "").strip()
    if not raw:
        return []
    # Strip wrapper labels that are not paths
    if raw in ("supporting_evidence", "trace_call", "timeline"):
        return []
    parts = [
        p.strip().strip("'\"")
        for p in _COMPOUND_SPLIT_RE.split(raw)
        if p and p.strip()
    ]
    # Drop empty / operator-only fragments
    out = [p for p in parts if p and p not in ("+", "and", "/")]
    return out or ([raw] if raw else [])


def extract_case_paths_from_text(text: str) -> list[str]:
    """Pull ``evidence/…`` / ``analysis/…`` paths from free-form citations."""
    blob = text or ""
    found: list[str] = []
    for rx in (_CASE_PATH_RE, _SOURCE_FILE_RE):
        for m in rx.finditer(blob):
            p = m.group(1).strip().rstrip(").,;")
            if p and p not in found:
                found.append(p)
    return found


def resolve_artifact_path(case_dir: Path, artifact: str) -> Path | None:
    """Locate an artifact under the case (evidence/ + analysis/, not analysis-only)."""
    raw = (artifact or "").strip().strip("'\"")
    if not raw or raw in ("supporting_evidence", "trace_call", "timeline"):
        return None
    path = Path(raw)
    if path.is_file():
        return path
    cand = case_dir / raw
    if cand.is_file():
        return cand
    # Strip leading ./ 
    if raw.startswith("./"):
        cand = case_dir / raw[2:]
        if cand.is_file():
            return cand
    name = Path(raw).name
    if not name:
        return None
    for sub in ("evidence", "analysis"):
        root = case_dir / sub
        if not root.is_dir():
            continue
        # Prefer shallow exact relative match
        direct = root / raw.split("/", 1)[-1] if "/" in raw else root / name
        if direct.is_file():
            return direct
        try:
            hits = sorted(root.rglob(name))
        except OSError:
            hits = []
        if hits:
            # Prefer paths that contain more of the original relative hint
            hint = raw.lower().replace("\\", "/")
            hits.sort(
                key=lambda p: (
                    0 if hint in str(p).lower().replace("\\", "/") else 1,
                    len(str(p)),
                )
            )
            return hits[0]
    return None


def _delimited_header(path: Path) -> tuple[list[str], Any]:
    """``(column names, dialect)`` of a delimited table (.csv, .tsv), read
    from its head; ``([], None)`` for any other file."""
    if path.suffix.lower() not in (".csv", ".tsv"):
        return [], None
    import csv
    from core.input_kind import csv_dialect
    try:
        with open_text(path) as f:
            sample = f.read(65536)
        dialect = csv_dialect(sample)
        first = next((ln for ln in sample.splitlines() if ln.strip()), "").lstrip("\ufeff")
        header = [h.strip() for h in next(csv.reader([first], dialect), [])]
    except Exception:  # noqa: BLE001 - not readable as a table: its lines stay text
        return [], None
    return (header, dialect) if len(header) > 1 else ([], None)


def _typed_line(ev: EvidenceEvent, line: str, header: list[str], dialect: Any) -> EvidenceEvent:
    """A line of a delimited table read with the table's own header: its
    cells by name (``fields``), its account from its account cell, its
    time from its time column. The text stays the line. A search hit's
    "<file>:<line>:" prefix is taken off first. A line that does not parse
    to the header's width stays text.

    Known limit: a record whose quoted cell holds a line break is two
    lines of the file; neither parses to the header's width."""
    if not header:
        return ev
    import csv
    from core.forensic_citation import GREP_PREFIX_RE
    from core.table_rows import account_cell, record_moment_named
    from tools.tabular import _CELL_CAP
    for body in (line, GREP_PREFIX_RE.sub("", line, count=1)):
        try:
            cells = next(csv.reader([body.rstrip("\r\n")], dialect), [])
        except csv.Error:
            continue
        if len(cells) == len(header) and cells != header:
            row = dict(zip(header, cells))
            label, moment = record_moment_named(row)
            user = account_cell(row)
            ev.fields = {k: v[:_CELL_CAP] for k, v in row.items() if v}
            ev.user = user if _account_shaped(user) else ""
            ev.timestamp, ev.time_label = moment or ev.timestamp, label
            break
    return ev


def _read_one_artifact_file(
    case_dir: Path,
    path: Path,
    *,
    line_no: int | None = None,
    locator: str = "",
    max_lines: int = 20,
) -> list[EvidenceEvent]:
    header, dialect = _delimited_header(path)
    try:
        if line_no and line_no > 0:
            with open_text(path) as f:
                for i, row in enumerate(f, start=1):
                    if i == line_no:
                        return [_typed_line(EvidenceEvent(
                            text=row.rstrip("\n"),
                            source=_rel_source(case_dir, path),
                            line=i,
                            provenance="direct",
                        ), row, header, dialect)]
                    if i > line_no:
                        break
            return []

        token = (locator or "").strip()
        if not token or token.startswith("call_id"):
            return []
        tokens = [t for t in re.split(r"[\s,;|]+", token) if len(t) >= 6][:6]
        # Prefer forensic tokens (IPs, event ids, account-ish) over filler
        if not tokens:
            return []

        found: list[EvidenceEvent] = []
        with open_text(path) as f:
            for i, row in enumerate(f, start=1):
                if any(t in row for t in tokens):
                    found.append(_typed_line(EvidenceEvent(
                        text=row.rstrip("\n"),
                        source=_rel_source(case_dir, path),
                        line=i,
                        provenance="direct",
                    ), row, header, dialect))
                    if len(found) >= max_lines:
                        break
        return found
    except OSError:
        return []


def _read_artifact_lines(
    case_dir: Path,
    artifact: str,
    *,
    line_no: int | None = None,
    locator: str = "",
    max_lines: int = 20,
) -> list[EvidenceEvent]:
    names = split_artifact_names(artifact)
    if not names and artifact:
        names = extract_case_paths_from_text(artifact)
    if not names:
        return []
    out: list[EvidenceEvent] = []
    per = max(1, max_lines // max(1, len(names)))
    for name in names:
        local_line = line_no
        file_name = name
        m = re.search(r":(\d+)$", name)
        if m and local_line is None:
            try:
                local_line = int(m.group(1))
                file_name = name[: m.start()]
            except ValueError:
                pass
        path = resolve_artifact_path(case_dir, file_name)
        if path is None:
            continue
        out.extend(_read_one_artifact_file(
            case_dir, path,
            line_no=local_line,
            locator=locator,
            max_lines=per,
        ))
        if len(out) >= max_lines:
            break
    return out[:max_lines]


_TRACE_CALLS: dict[str, tuple[tuple[int, int], dict[int, dict[str, Any]]]] = {}


def _trace_calls(case_dir: Path) -> dict[int, dict[str, Any]]:
    """The case's tool calls by id: the running log's when it is writing
    this case, else the trace files', each parsed once per version of the
    file (a report resolves every claim against the same trace)."""
    try:
        from core.execution_log import log
        live = log.case_dir()
        if live and Path(str(live)).resolve() == case_dir.resolve():
            return {e["call_id"]: e for e in getattr(log, "_entries", [])
                    if isinstance(e, dict) and e.get("type") == "tool_call" and isinstance(e.get("call_id"), int)}
    except Exception:  # noqa: BLE001
        pass
    out: dict[int, dict[str, Any]] = {}
    for tp in _trace_paths(case_dir):
        try:
            st = tp.stat()
            hit = _TRACE_CALLS.get(str(tp))
            if hit is None or hit[0] != (st.st_mtime_ns, st.st_size):
                from core.indicators import spill_file
                data = json.loads(tp.read_text(encoding="utf-8"))
                calls = {e["call_id"]: e for e in data.get("entries") or []
                         if isinstance(e, dict) and e.get("type") == "tool_call"
                         and isinstance(e.get("call_id"), int)}
                for e in calls.values():
                    # A copied or moved case: the spill lies beside this
                    # trace, not where the entry was written (spill_file),
                    # and every reader of the entry opens it there.
                    if e.get("stdout_file"):
                        e["stdout_file"] = spill_file(e, case_dir)
                if len(_TRACE_CALLS) >= 4:
                    _TRACE_CALLS.clear()
                hit = _TRACE_CALLS[str(tp)] = ((st.st_mtime_ns, st.st_size), calls)
        except (OSError, ValueError, AttributeError):
            continue
        out.update(hit[1])
    return out


def _call_entry(case_dir: Path, cid: int, calls: dict[int, dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """The trace entry of call ``cid``; for a referenced call the trace does
    not hold (a trace moved or cut), a stand-in whose saved result is what
    the evidence index printed of it, read by the same reader over the only
    text there is; None when neither holds it. The index's ``tool`` names an
    MCP tool, a shell program or a job kind alike, so the stand-in cannot say
    its text is a native result: ``index_standin`` marks it, and the row
    reader keeps the text's own guidance fields (core.indicators._rows_of)."""
    entry = (calls if calls is not None else _trace_calls(case_dir)).get(int(cid))
    if entry is not None:
        return entry
    windows = _windows_for_call_id(case_dir, int(cid), limit=30)
    text = "\n".join(str(w.get("raw_text") or "") for w in windows)
    if not text.strip():
        return None
    tool = str(windows[0].get("tool") or "")
    return {"type": "tool_call", "call_id": int(cid), "cmd": f"<py>:{tool}" if tool else "",
            "mcp_tool": tool, "success": True, "stdout_excerpt": text, "index_standin": True}


def _fold(text: str) -> str:
    return " ".join(str(text or "").split())


def _row_forms(entry: dict[str, Any] | None, item: Any) -> frozenset[str]:
    """The forms a row of an index window can take among its call's printed
    rows (tools._gates.citation_support.call_view), white space folded: the
    row as an element of the result's row list, and as the output's one
    record read by the call's own rule (its request fields dropped). A
    stored citation record's row is compared in this one form, on both
    sides, before any cut for display."""
    from core.indicators import _row_text, printed_rows
    forms = {_fold(_row_text(item))}
    try:
        text = item if isinstance(item, str) else json.dumps(item, ensure_ascii=False, default=str)
        forms |= {_fold(r) for r in printed_rows(entry or {}, text=text)}
    except Exception:  # noqa: BLE001
        pass
    return frozenset(f for f in forms if f)


def _claim_records(case_dir: Path, node: dict[str, Any], call_ids, located_ids) -> dict[str, dict[int, list]]:
    """The rows a claim's citation rests on, from its stored records
    (``citation_records``: call, row span, digest; read through
    citation_support.record_rows): ``{"bind": {call: [(row index, folded
    row, shown text)]}, "value": {...}}``. "bind" rows are the records that
    show the claim; "value" rows hold one value each of a claim no record
    binds (shown_apart). A node without stored records for a status that
    rests on some, or whose stored record no longer matches the call's rows
    (its digest), gets them from the status's own computation, once
    (citation_result); no second row test runs here."""
    from tools._gates.citation_support import citation_result, record_rows
    calls = dict(_trace_calls(case_dir))
    for cid in call_ids:
        if int(cid) not in calls:
            entry = _call_entry(case_dir, int(cid), calls)
            if entry is not None:
                calls[int(cid)] = entry

    def read(records) -> dict[str, dict[int, list]] | None:
        out: dict[str, dict[int, list]] = {"bind": {}, "value": {}}
        for rec in records:
            entry = calls.get(int(rec.get("call") or 0))
            rows = record_rows(entry, rec) if entry else None
            if rows is None:
                return None
            shown = record_rows(entry, rec, display=True) or rows
            first = int(rec["span"][0])
            out["value" if rec.get("role") == "value" else "bind"].setdefault(int(rec["call"]), []).extend(
                (first + k, _fold(row), shown[k] if k < len(shown) else row) for k, row in enumerate(rows))
        return out

    stored = [r for r in node.get("citation_records") or [] if isinstance(r, dict)]
    # A status that rests on no record (not shown, own words, not
    # checkable) has none to read; any other without valid records (a graph
    # written before records were stored, a changed output) is computed.
    got = read(stored) if stored else None
    status = str(node.get("citation_status") or "")
    if got is None and status in ("", "cited", "located", "shown_apart"):
        try:
            from core.forensic_citation import known_case_hosts
            away = {int(c) for c in located_ids}
            cited = [int(c) for c in (node.get("analyst_call_ids") or []) if c] or [
                int(c) for c in call_ids if int(c) not in away]
            # A node the citation check never stamped (a conclusion without
            # kept words) is judged over the calls it references only: no
            # whole-trace locate, no value row of a call it never named.
            pool = (list(calls.values()) if status else
                    [calls[c] for c in dict.fromkeys([*map(int, call_ids), *sorted(away)]) if c in calls])
            res = citation_result(str(node.get("statement") or ""), [calls[c] for c in cited if c in calls],
                                  sorted(away), str(node.get("host") or ""), pool,
                                  hosts=known_case_hosts(case_dir), case_dir=str(case_dir))
            got = read(res["records"])
        except Exception:  # noqa: BLE001
            got = None
    return got or {"bind": {}, "value": {}}


# The note of an evidence block whose rows each hold one value of a claim
# no record binds (citation status shown_apart).
APART_NOTE = ("Each value this claim names stands in tool output; Atlas's row check found no one row or "
              "block holding them together. The rows below each hold one of them.")


# The records of the calls a report cites, decoded once per version of the
# saved result: readiness, assembly and every section resolve the claims
# against the same calls, and a claim's calls are its neighbours' too.
# Bounded by the size of the results held (decoded rows take a few times
# their text); the oldest go first.
_CALL_ROWS: dict[tuple, tuple[list[Any], int, str]] = {}
_CALL_ROWS_BYTES = 32_000_000
_ENVELOPE_PATH_RE = re.compile(r'"path"\s*:\s*("(?:[^"\\]|\\.)*")')


def _call_rows(case_dir: Path, entry: dict[str, Any]) -> tuple[list[Any], int, str]:
    """``(rows, size, path)`` of a call's saved result (its spill, else its
    excerpt): the records it holds as data, in the order and number
    tools._gates.citation_support.call_view prints them (so a stored
    citation record's row index names the same record here), the size of
    the result, and the ``path`` its envelope names before its rows ("" for
    none)."""
    from core.indicators import SPILL_READ_CHARS, _output_text, _rows_of
    sf = str(entry.get("stdout_file") or "")
    excerpt = str(entry.get("stdout_excerpt") or "")
    try:
        st = os.stat(sf) if sf else None
    except OSError:
        st = None
    key = (sf, st.st_size, st.st_mtime_ns) if st else (str(case_dir), entry.get("call_id"), len(excerpt), hash(excerpt))
    hit = _CALL_ROWS.get(key)
    if hit is None:
        raw = _output_text(entry, SPILL_READ_CHARS, case_dir)
        named = _ENVELOPE_PATH_RE.search(raw[:raw.find("[") if 0 < raw.find("[") < 4000 else 4000]) \
            if raw.lstrip()[:1] == "{" else None
        try:
            path = str(json.loads(named.group(1))) if named else ""
        except ValueError:
            path = ""
        # The rows the row view prints: every row but the blank ones (a
        # reader that counts them differently is told apart by number,
        # _resolve_call_id).
        rows = [r for r in _rows_of(entry, raw)[0] if not isinstance(r, str) or r.strip()]
        hit = _CALL_ROWS[key] = (rows, st.st_size if st else len(excerpt), path)
        held = sum(min(v[1], SPILL_READ_CHARS) for v in _CALL_ROWS.values())
        while held > _CALL_ROWS_BYTES and len(_CALL_ROWS) > 1:
            held -= min(_CALL_ROWS.pop(next(iter(_CALL_ROWS)))[1], SPILL_READ_CHARS)
    return hit


def _call_source(case_dir: Path, entry: dict[str, Any], result_path: str) -> tuple[str, str]:
    """``(source, host)`` of a call's records: the one file the call read
    (core.provenance.call_provenance), else the path its result names,
    else "", named as the case names it (core.provenance.case_form); never
    the spill the result was saved to. The
    host is the one host behind what the call read, else ""."""
    try:
        from core.provenance import call_provenance
        prov = call_provenance(entry, case_dir)
    except Exception:  # noqa: BLE001
        prov = {"paths": (), "hosts": ()}
    files = [p for p in prov["paths"] if not os.path.isdir(p)]
    hosts = sorted(str(h) for h in prov["hosts"] if h)
    source = files[0] if len(files) == 1 and len(prov["paths"]) == 1 else result_path
    if os.path.isabs(source):
        from core.provenance import case_form
        source = case_form(source, case_dir)
    return source, (hosts[0] if len(hosts) == 1 else "")


# How long a record's quoted text may get once the fields that hold the
# claim's values are in (they always are, each cut to a window around its
# value); the other fields fill what is left.
_RECORD_TEXT_CHARS = 600
_EVENT_CELL_CHARS = 80


def _account_shaped(value: str) -> bool:
    """A cell that can stand in a report's user column: short, at most two
    blanks (a display name), and no file path or program image
    (core.indicators.account_is_a_file)."""
    from core.indicators import account_is_a_file
    return bool(value) and len(value) <= 64 and value.count(" ") <= 2 and not account_is_a_file(value)


def _row_event(call_id: int, ordinal: int, row: Any, *, needles: Iterable[str], component: str,
               source: str, table_host: str, hosts: Iterable[str]) -> EvidenceEvent:
    """One record of a call's saved result as an evidence event. A mapping
    record (a table row, a JSON record) states its own fields: the fields
    that hold a value of the claim first, each as ``name=value`` with a
    long value cut to windows around the value, then its other fields while
    the text stays short; its time from its time column, named; its place
    (the table's row when the tool attached one, else its place in the
    result); its host from the table the call read, else from its one host
    column when that names a case host; its account from its account
    column. A line of text is quoted as it stands, under the call and its
    place in the result (a text line names no place in the file the call
    read), with the call's one host and no field read out of it here."""
    from tools._gates.citation_support import _visible, _witness
    needles = [n for n in needles if n]
    if not isinstance(row, dict):
        text = row if isinstance(row, str) else json.dumps(row, ensure_ascii=False, default=str)
        return EvidenceEvent(text=text[:2000] + (" …" if len(text) > 2000 else ""),
                             source=f"trace call_id={call_id}", line=ordinal + 1, call_id=call_id,
                             component=component, host=table_host)
    where = source or f"trace call_id={call_id}"
    from core.claim_graph import same_host
    from core.indicators import _HOST_COLUMNS
    from core.table_rows import account_cell, cell, record_moment_named
    label, moment = record_moment_named(row)
    timed = set(label.split(" + ")) if label else set()
    # (Atlas's own envelope flag is no field of the record: a result that
    # is one record, a hash or a status, carries it beside its payload.)
    fields = [(str(k), cell(v)) for k, v in row.items()
              if not str(k).startswith("_") and v not in (None, "", "-", [], {})
              and not (k == "success" and isinstance(v, bool))]
    holds = [(k, v) for k, v in fields if any(n in v.casefold() for n in needles)]
    rest = [(k, v) for k, v in fields if (k, v) not in holds]
    parts = [f"{k}={_witness(v, needles)}" for k, v in holds]
    for k, v in rest:
        piece = f"{k}={v if len(v) <= 120 else v[:120] + ' …'}"
        if sum(len(p) + 3 for p in parts) + len(piece) > _RECORD_TEXT_CHARS:
            parts.append("…")
            break
        parts.append(piece)
    def near(value: str) -> str:
        # The short form shows the value itself, not the head of a long cell.
        at = min((i for i in (value.casefold().find(n) for n in needles) if i >= 0), default=0)
        lo = max(0, at - 16)
        return ("…" if lo else "") + value[lo:lo + 60] + ("…" if lo + 60 < len(value) else "")

    cells = " | ".join([f"{k}={near(v)}" for k, v in holds] + [f"{k}={v}" for k, v in rest if k not in timed])
    place = str(row.get("_row") or "")
    sheet = str(row.get("_sheet") or "")
    record = (f"sheet {sheet} " if sheet and sheet != "-" and place.isdigit() else "") + (
        f"row {place}" if place.isdigit() else f"result row #{ordinal + 1}")
    named = {cell(v).strip() for k, v in row.items() if str(k).lower() in _HOST_COLUMNS and cell(v).strip()}
    one = next(iter(named)) if len(named) == 1 else ""
    host = table_host or next((str(h) for h in hosts if one and same_host(str(h), one)), "")
    user = account_cell(row)
    return EvidenceEvent(
        text=_visible(" | ".join(parts)), source=where, line=int(place) if place.isdigit() else None,
        call_id=call_id, component=component, timestamp=moment, host=host, record=record, time_label=label,
        user=user if _account_shaped(user) else "",
        event=_visible(cells[:_EVENT_CELL_CHARS] + (" …" if len(cells) > _EVENT_CELL_CHARS else "")))


def _resolve_call_id(
    case_dir: Path, call_id: int, entry: dict[str, Any] | None, *, component: str = "",
    bind: dict[int, str] | None = None, needles: Iterable[str] = (), claim: tuple[str, dict[str, Any]] | None = None,
    every: bool = False, only_bound: bool = False, limit: int = 24, hosts: Iterable[str] = (),
) -> tuple[list[tuple[EvidenceEvent, bool]], list[str], tuple | None]:
    """The records of one referenced call for a claim, from the call's saved
    result (_call_rows), as ``(event, bound)`` pairs, what was left out, as
    note lines, and, when no record of the call holds a value that was
    looked for, what the test was (below). First the records the citation
    check bound (``bind``:
    row index in call_view's rows to the stored row's shown text; bound is
    True), then, in the result's order, the records that hold a value of
    the claim, up to ``limit`` in all. Which record shows the claim is the
    citation check's verdict alone; holding a value binds nothing.

    What "holds a value" means is the citation check's test, never a second
    one here: with ``claim`` (the statement and its claim_terms) each row
    is asked for each value by citation_support.rows_holding, an entity by
    its type's rule (an account in any of its written forms, an address by
    its bounds, an event id in an event-id position), not for the entity's
    canonical text as a substring. The records holding a typed value (a
    strong entity or a minute) are listed; when the call has none and no
    bound record, the records holding what the claim says besides (a
    quotation first, then an identifier name): a call cited for a file's
    content prints the quoted lines and none of the typed values. Without
    ``claim`` (no row test applies) a record holds a value when one of
    ``needles`` stands in its text, and every record counts with ``every``
    (the claim names nothing to look for). Known limit: a name is any
    identifier-shaped word, so a path segment or a hyphenated word lists
    records that share only that word, unless most of the call's records
    print it (below); they stay within ``limit`` and are labelled
    correlated.

    The notes: how many value-holding records the bound left out, and that
    the result's end was not read (its cut record is never a record here).
    A call with no bound record, none holding a value and no such note
    returns ``(key, records, within, wordy)`` for _none_held instead of a
    line of its own, so a claim's calls that were asked for the same values
    share one line: the key is what the look was (``rows``: the row test,
    ``text``: the needles, ``none``: the call printed no row, ``banner``:
    no row of it is a record), the values looked for, the values that name
    the file it read, the values whose written text stands in a record
    although the type's rule holds them in none (a host name under the
    claim's domain, an address that starts with the claim's, an event id
    outside an event-id position, an account's user part beside its domain
    in another field), counted in ``within`` records, and the names most
    of the call's records print (below), counted in ``wordy`` records.
    The line is worded as the result of that look, never as a fact about
    the records: the text test is the value as Atlas keeps it (an account
    also with a backslash and by its user part), and a time or a quotation
    written another way (a day-first date) is found by neither test.

    A name is the output's own word, not the claim's, when most of the
    call's records print it (a column's constant, a message's wording): it
    singles no record out, so the records that hold nothing else are
    counted, not listed. Up to _FEW records are listed whatever their
    share (a short file's lines can all name the tool a claim is about).
    Limit: a share and a count, no judgment of what the word means.

    A call the citation check reads no record from gives no row here
    either: one whose output is not evidence (the run's own words restate
    the claim, an outside lookup echoes the value it was asked about;
    forensic_citation.citation_class) and one that failed (its error text
    repeats the path it was given). The key is then that kind alone.
    A result whose rows the reader counts differently from the stored
    records' (the reader before the echo-free rule) gives each bound
    record's stored text and nothing else."""
    from collections import Counter

    from core.evidence_noise import is_tool_metadata_text
    from core.forensic_citation import citation_class
    from core.indicators import CutRow
    from tools._gates.citation_support import _view
    bind = dict(bind or {})
    if not isinstance(entry, dict):
        return [], [], None
    kind = citation_class(entry)
    if kind == "evidence" and entry.get("success") is False:
        kind = "failed"
    if kind != "evidence":
        if not bind:
            return [], [], ((kind, (), (), (), ()), 0, 0, 0)
        # (A record the citation check stored before the call's class
        # changed stays its verdict; nothing else of the call is listed.)
        only_bound = True
    rows, size, result_path = _call_rows(case_dir, entry)
    try:
        view = _view(entry)
    except Exception:  # noqa: BLE001 - an output that cannot be read holds no record
        return [], [], None

    def plain(ordinal: int, text: str) -> EvidenceEvent:
        return EvidenceEvent(text=text[:2000], source=f"trace call_id={call_id}", line=ordinal + 1,
                             call_id=call_id, component=component)

    if len(view.rows) != len(rows):
        return [(plain(o, t), True) for o, t in sorted(bind.items())], [], None
    source, table_host = _call_source(case_dir, entry, result_path)
    needles = [n.casefold() for n in needles if n]
    notes: list[str] = []
    whole = sum(1 for r in rows if not isinstance(r, CutRow))
    if whole < len(rows):
        # Counted in the result's own records: a record's "row N" is its
        # table's row, never this count.
        notes.append(f"call {call_id}: records after its first {whole} record{'s' if whole != 1 else ''} not read "
                     f"(result of {size:,} characters)" if whole else
                     f"call {call_id}: cut before its first whole record (result of {size:,} characters)")

    def free(i: int) -> bool:
        return i not in bind and not isinstance(rows[i], CutRow) and not is_tool_metadata_text(view.rows[i])

    picked = [(i, True) for i in sorted(bind) if 0 <= i < len(rows)]
    looked, read, said, texts, common, wordy = sorted(needles), [], False, {}, (), 0
    if only_bound:
        held = []
    elif claim is None:
        held = [i for i in range(len(rows)) if free(i) and (every or any(n in view.rows[i] for n in needles))]
    else:
        from tools._gates.citation_support import _value_label, claim_values, rows_holding
        typed, also = claim_values(*claim)
        got = rows_holding(typed + also, entry, terms=claim[1], case_dir=str(case_dir))
        # (An account is kept folded, with a forward slash; the note shows the backslash form.)
        labels = {v: _value_label(v).replace("/", "\\") if v.startswith("account:") else _value_label(v)
                  for v in typed + also}
        read = [labels[v] for v in got["read"]]
        # Most distinct claim values first, the result's order between
        # equals: when every record of a call holds one value (a capture's
        # address), the bound below keeps the records that also hold the
        # claim's account or command, not the first ones printed.
        of_claim = set(typed)
        held = sorted((i for i, vs in got["rows"].items() if free(i) and not of_claim.isdisjoint(vs)),
                      key=lambda i: (-len(of_claim.intersection(got["rows"][i])), i))
        dense: set[str] = set()
        if not held and not picked:
            mine = {i: vs for i, vs in got["rows"].items() if free(i)}
            per = Counter(v for vs in mine.values() for v in vs if v.startswith("name:"))
            total = sum(1 for i in range(len(rows)) if free(i))
            dense = {v for v, n in per.items() if n > _FEW and 2 * n > total}
            held = sorted((i for i, vs in mine.items() if not dense.issuperset(vs)),
                          key=lambda i: (not any(v.startswith("quote:") for v in mine[i]), i))
            said, wordy = bool(held), len(mine) - len(held)
            needles = [v.partition(":")[2] for v in also if v.startswith("name:") and v not in dense]
            common = tuple(labels[v] for v in sorted(dense))
        asked = [v for v in typed + also if v not in got["read"] and v not in dense]
        looked = [labels[v] for v in asked]

        def forms(value: str) -> set[str]:
            text = value.partition(":")[2].casefold()
            # (An account's user part: a record that prints user and domain in two fields.)
            user = text.rpartition("/")[2] if value.startswith("account:") else ""
            return {text, labels[value].casefold()} | ({user} if len(user) >= 3 else set())
        texts = {labels[v]: forms(v) for v in asked if not v.startswith(("ts:", "quote:"))}
    room = max(0, limit - len(picked))
    picked += [(i, False) for i in held[:room]]
    if len(held) > room:
        more = len(held) - room
        notes.append(f"{more} more record{'s' if more != 1 else ''} of call {call_id} "
                     f"hold{'s' if more == 1 else ''} " + ("a name or quoted text of this claim" if said
                                                           else "the values"))
    none = None
    if not picked and not only_bound and not notes:
        records = [view.rows[i] for i in range(len(rows)) if free(i)]
        seen = {v: {k for k, r in enumerate(records) if any(t in r for t in fs)} for v, fs in texts.items()}
        inside = tuple(v for v in looked if seen.get(v))
        state = "none" if not rows else "banner" if not records else "rows" if claim is not None else "text"
        none = ((state, *((tuple(looked), tuple(read), inside, common) if records else ((), (), (), ()))),
                len(records), len(set().union(*seen.values())), wordy)
    elif wordy:
        # (Beside listed records or an unread end the call has no line of its own to count them in.)
        notes.append(f"{wordy} records of call {call_id} share only {', '.join(common)} with this claim, "
                     f"{'a word' if len(common) == 1 else 'words'} most of its records print: not listed")
    out: list[tuple[EvidenceEvent, bool]] = []
    table: tuple[list[str], Any] | None = None
    for i, bound in picked:
        if isinstance(rows[i], CutRow):
            # The citation check found the claim in the result's cut end:
            # its text is shown as the check stored it, never as a record.
            out.append((plain(i, bind.get(i) or str(rows[i])), bound))
            continue
        ev = _row_event(call_id, i, rows[i], needles=needles, component=component, source=source,
                        table_host=table_host, hosts=hosts)
        if isinstance(rows[i], str) and source:
            # A line a search printed of the one delimited table the call
            # read is that table's row: read with the table's header.
            if table is None:
                found = resolve_artifact_path(case_dir, source)
                table = _delimited_header(found) if found is not None else ([], None)
            _typed_line(ev, rows[i], *table)
        out.append((ev, bound))
    return out, notes, none


# How many of a kind a call note lists before it counts the rest, and how
# many records that share only a name with a claim are listed whatever
# their share of the call's records (_resolve_call_id).
_FEW = 6

# A cited call the citation check reads no record from, as the evidence
# list says it (_resolve_call_id: its class, or that it failed).
_NO_RECORDS = {
    "own_words": "{head}: Atlas's own words (its notes, records and bookkeeping), not evidence; {its} output is "
                 "not listed",
    "external_lookup": "{head}: a lookup at an outside source, which says what that source knows about a value, "
                       "not that the evidence holds it; {its} output is not listed",
    "failed": "{head} failed; {its} output is not read as records",
}


def _none_held(key: tuple, calls: list[tuple[int, int, int, int]]) -> str:
    """The one note of a claim's cited calls that give no row under one
    ``key`` (_resolve_call_id), ``calls`` as (call id, records, records
    that print a value's text, records that print only a name most records
    print). It names what was looked for (at most _FEW values and the
    number of the rest) and whose look it was (the row check, or the text
    search where no row test applies), so it says no more than the test
    did: a record that prints the claim's content in a form that was not
    looked for is not denied, a value whose text a record prints where the
    row check does not read it is said to be printed there, and a name
    most records print is said to be printed, not to be absent. The
    printed-text counts are of records that print any of the values."""
    state, looked, read, inside, common = key
    ids = [str(c[0]) for c in calls]
    many = len(ids) > 1
    head = f"calls {', '.join(ids[:-1])} and {ids[-1]}" if many else f"call {ids[0]}"
    its, this = ("their", "these calls") if many else ("its", "this call")
    if state in _NO_RECORDS:
        return _NO_RECORDS[state].format(head=head, its=its)
    if state == "none":
        return f"{head} printed no record"
    if state == "banner":
        return f"{head}: {its} output holds no record of evidence"

    def listed(values) -> str:
        return ", ".join(values[:_FEW]) + (f" and {len(values) - _FEW} more" if len(values) > _FEW else "")

    count, within, wordy = (sum(c[k] for c in calls) for k in (1, 2, 3))
    records = f"{its} one record" if count == 1 else f"{its} {count} records"
    source = f"{', '.join(read[:3])}, which the claim names, is the file {this} read" if read else ""
    if not looked and not common:
        return (f"{head}: " + (f"{source}; the claim names no other value" if source else "the claim names no value")
                + f" to look for in {its} records")
    check = "Atlas's row check" if state == "rows" else "Atlas's text search"
    rest = [v for v in looked if v not in inside]
    parts = []
    if inside:
        parts.append(f"{records if count == 1 else f'{within} of {records}'} print{'s' if within == 1 else ''} "
                     f"{'one or more of ' if len(inside) > 1 else ''}{listed(inside)} only where {check} does not "
                     f"read {'it' if len(inside) == 1 else 'them'} (in part, inside a longer value or in another field)")
    if rest:
        parts.append(f"{check} finds no {'other ' if inside else ''}value it looked for ({listed(rest)})"
                     + ("" if inside else f" in {records}"))
    if common:
        parts.append(f"{wordy} of {records} print {listed(common)}, {'a word' if len(common) == 1 else 'words'} of "
                     f"this claim that most records of {this} print, and are not listed")
    return f"{head}: " + "; ".join(parts + ([source] if source else []))


# The folded printed text of the calls the prose check read, for one state of
# the case's trace: a report checks every finding's lines against the same
# calls. One state per process, dropped when the trace changes (the
# _TIMELINE_CACHE rule); a text is at most what the printed-rows reader takes
# of a call (core.indicators.SPILL_READ_CHARS).
# Dropped whole at _PROSE_TEXT_CHARS; an eviction order when one
# report's cited calls print more than that.
_PROSE_TEXTS: dict[str, Any] = {"state": None, "texts": {}, "chars": 0}
_PROSE_TEXT_CHARS = 20_000_000


def _prose_text(case_dir: Path, cid: int, rows: list[str]) -> str:
    try:
        state = (str(case_dir), tuple((str(p), p.stat().st_mtime_ns, p.stat().st_size)
                                      for p in _trace_paths(case_dir)))
    except OSError:
        state = (str(case_dir), ())
    if _PROSE_TEXTS["state"] != state or _PROSE_TEXTS["chars"] > _PROSE_TEXT_CHARS:
        _PROSE_TEXTS.update(state=state, texts={}, chars=0)
    hit = _PROSE_TEXTS["texts"].get(cid)
    if hit is None:
        hit = _PROSE_TEXTS["texts"][cid] = " ".join("\n".join(rows).split())
        _PROSE_TEXTS["chars"] += len(hit)
    return hit


def _prose_call(case_dir: Path, chunk: str, cited: Iterable[int], hosts: Iterable[str]) -> int | None:
    """The cited call that holds a line of the analyst's evidence text, None
    when none does (the line is then the analyst's note and carries no
    call's label). A call holds the line when one of its printed rows holds
    it whole, or when every field a citation would read out of the line's
    words (core.forensic_citation.prose_fields) is in that one call: the
    file in its output or among what it was run on, the host in its output
    or behind what it read, the minute and the record (an event id, an MFT
    entry) in one row of it, since they are fields of one record. The file
    and the host only narrow the call: they say where it ran, which any
    line about that file or host repeats whatever it claims, so a line
    whose fields are only those, or that names none, is held only whole.
    Read with the row test's own readers
    (tools._gates.citation_support), so a label and a recorded citation
    agree on what a row shows."""
    from core.forensic_citation import (_FILE_TOKEN_RE, artifact_display_name, describe_record, host_mentioned,
                                        prose_fields, record_host)
    from tools._gates._citation import held_form
    from tools._gates.citation_support import _entity_in_row, _view
    hosts = [str(h) for h in hosts if h]
    fields = prose_fields(chunk, hosts, case_dir)
    whole = " ".join(chunk.split()).lower()
    minute = fields["timestamp"][:16]
    record = fields["record"]
    eid = re.match(r"Event (\d+)", record)
    calls = _trace_calls(case_dir)
    for cid in dict.fromkeys(int(c) for c in cited if c):
        entry = calls.get(cid)
        if not isinstance(entry, dict) or entry.get("success") is False:
            continue
        try:
            view = _view(entry)
        except Exception:  # noqa: BLE001 - an output that cannot be read holds nothing
            continue
        if whole and any(whole in " ".join(r.split()) for r in view.rows):
            return cid
        if not (minute or record):
            continue
        text = _prose_text(case_dir, cid, view.rows)
        asked = " ".join(str(entry.get(k) or "") for k in ("args", "cmd", "evidence_ref")).lower()
        art = fields["artifact"]
        if art and not held_form(art, text) and art.lower() not in asked and not any(
                artifact_display_name(tok).lower() == artifact_display_name(art).lower()
                for tok in _FILE_TOKEN_RE.findall(asked)):
            continue
        host = fields["host"]
        if host and not host_mentioned(host, text) and not host_mentioned(host, asked) and record_host(
                {"source": str(entry.get("evidence_ref") or "")}, hosts, case_dir).casefold() != host.casefold():
            continue
        def shows(i: int, row: str) -> bool:
            if minute and minute not in view.times(i):
                return False
            if eid:
                return _entity_in_row(f"eid:{eid.group(1)}", row, view.eid.get(i))
            return not record or describe_record(row) == record
        if any(shows(i, row) for i, row in enumerate(view.rows)):
            return cid
    return None


# "call 7 ... row #3": how a sentence names a row of a call's rendered view.
_SENTENCE_ROW_RE = re.compile(r"(?i)\bcall[_ ]?(?:id)?\s*[=:#]?\s*(\d+)\b[^\n;]*?\brow\s*#\s*(\d+)")


def _sentence_record(case_dir: Path, chunk: str, cited: Iterable[int], hosts: Iterable[str]) -> EvidenceEvent | None:
    """The record a sentence names as "call N ... row #n", when N is a cited
    call and the view's own record of its "#n" marks (incident_map.marker_rows_of)
    leads to a saved row that shares a checkable value with the sentence
    (core.entities.checkable_entities: an account, an address, a file, a
    hash, a minute). A sentence may miscount a row number, so a mark alone
    never makes the row the sentence's: without a shared value the sentence
    stays a line of text. The record is built as any record of the call
    (_row_event), so it is one row with the call's own."""
    m = _SENTENCE_ROW_RE.search(chunk)
    if m is None or int(m.group(1)) not in {int(c) for c in cited if c}:
        return None
    cid = int(m.group(1))
    entry = _trace_calls(case_dir).get(cid)
    if not isinstance(entry, dict) or entry.get("success") is False:
        return None
    from core.entities import checkable_entities
    from core.incident_map import marker_rows_of
    from core.indicators import SPILL_READ_CHARS, _output_text, _rows_of
    # (The rows as the view's record counts them, read from this case's
    # own trace entry.)
    raw = _output_text(entry, SPILL_READ_CHARS, case_dir)
    rows = _rows_of(entry, raw)[0]
    ref = marker_rows_of(cid, entry, raw, rows).get(m.group(2), ("", False))[0]
    index = int(ref.rpartition("#R")[2]) - 1 if "#R" in ref else -1
    row = rows[index] if 0 <= index < len(rows) else None
    if not isinstance(row, dict):
        return None
    result_path = _call_rows(case_dir, entry)[2]
    said = {e for e in checkable_entities(chunk) if not e.startswith("eid:")}
    shown = checkable_entities(" ".join(str(v) for k, v in row.items() if not str(k).startswith("_")))
    if said.isdisjoint(shown):
        return None
    source, table_host = _call_source(case_dir, entry, result_path)
    return _row_event(cid, index, row, needles=[e.partition(":")[2] for e in said & shown], component="general",
                      source=source, table_host=table_host, hosts=hosts)


def _supporting_evidence_prose_events(
    node: dict[str, Any],
    *,
    max_events: int = 8,
    case_dir: Path | None = None,
) -> list[EvidenceEvent]:
    """Turn supporting_evidence locator prose into cited text events.

    A line carries a call only when that call holds it (_prose_call, over
    the calls the finding cites: the item's linked call, its input calls,
    the calls Atlas located): then it is direct and labelled from its
    words. Any other line is the analyst's note: no call, and no host,
    file, record or time read out of its words. A line the finding tool
    cited itself carries a mark saying so; the finding keeps it, the
    citation a reader sees does not, and the line is checked like any other."""
    from core.forensic_citation import ANALYST_NOTE, strip_machine_citation_mark
    cited = list(_extract_refs_from_node(node)["call_ids"]) + [
        int(c) for c in (node.get("located_call_ids") or []) if str(c).isdigit()]
    hosts: list[str] = []
    if case_dir is not None:
        try:
            from core.forensic_citation import known_case_hosts
            hosts = list(known_case_hosts(case_dir))
        except Exception:  # noqa: BLE001
            hosts = []
    out: list[EvidenceEvent] = []
    for item in node.get("evidence") or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("artifact") or "") != "supporting_evidence":
            continue
        loc = strip_machine_citation_mark(str(item.get("locator") or "")).strip()
        if len(loc) < 24:
            continue
        # Keep a few substantive lines / chunks — never invent content.
        chunks = [c.strip() for c in re.split(r"[\n;]+", loc) if len(c.strip()) >= 20]
        if not chunks:
            chunks = [loc[:800]]
        linked = [item["call_id"]] if str(item.get("call_id") or "").isdigit() else []
        for ch in chunks[:max_events]:
            try:
                record = _sentence_record(case_dir, ch, [*linked, *cited], hosts) if case_dir is not None else None
            except Exception:  # noqa: BLE001 - a row that cannot be read leaves the sentence a line of text
                record = None
            if record is not None:
                out.append(record)
                continue
            try:
                held = _prose_call(case_dir, ch, [*linked, *cited], hosts) if case_dir is not None else None
            except Exception:  # noqa: BLE001 - a line that cannot be checked is a note
                held = None
            out.append(EvidenceEvent(
                text=ch[:1200],
                source="supporting_evidence",
                call_id=held,
                component="general",
                provenance="direct" if held is not None else ANALYST_NOTE,
            ))
        if out:
            break
    return out[:max_events]


def _controlled_correlation(
    case_dir: Path,
    node: dict[str, Any],
    *,
    components: list[str],
) -> list[EvidenceEvent]:
    host = (node.get("host") or "").strip().lower()
    stmt = (node.get("statement") or "") + " " + (node.get("reasoning") or "")
    ips = re.findall(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        stmt,
    )
    if not host and not ips:
        return []

    tl_events = _timeline_events_jsonl(case_dir)
    if not tl_events:
        return []

    matched: list[EvidenceEvent] = []
    pat = dict(_COMPONENT_PATTERNS)
    for ev in tl_events:
        facts = ev.get("facts")
        if isinstance(facts, dict) and facts.get("bulk"):
            # File-system churn (a change journal, a file table) its
            # producer marked as bulk: every host has thousands of such
            # rows and any of them matches a host and a component word, so
            # none is a correlation candidate. A claim that cites one
            # reaches it by its record reference or its call.
            continue
        ev_host = (ev.get("host") or "").lower()
        desc = (ev.get("description") or "") + " " + (ev.get("title") or "")
        host_ok = (not host) or (host in ev_host) or (ev_host and ev_host in host)
        ip_ok = (not ips) or any(ip in desc for ip in ips)
        if host and not host_ok:
            continue
        comp_hit = ""
        for c in components:
            rx = pat.get(c)
            if rx and rx.search(desc + " " + stmt):
                comp_hit = c
                break
        if not comp_hit and not ip_ok:
            continue
        matched.append(_event_from_timeline(
            ev, provenance="correlated", component=comp_hit or "general",
        ))
        if len(matched) >= 20:
            break
    return matched


_ANCHOR_DATE_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
_ANCHOR_TIME_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?")
_ANCHOR_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_ANCHOR_SID_RE = re.compile(r"\bS-1-5-21(?:-\d+){3,4}\b")
# "Event ID 4624", "event 4624" and the analyst's shorthand "EID 4624": the
# one cue grammar, defined beside the other extractors.
from core.entities import EVENT_ID_RE as _ANCHOR_EVENT_RE  # noqa: E402
_ANCHOR_HASH_RE = re.compile(r"\b(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})\b", re.I)
# A name introduced by what it is: "process svc.exe", "account jdoe". Cues
# chain ("the service binary svc.exe" names svc.exe, not "binary"), and a cue
# followed by grammar rather than a name ("the service were both deployed")
# names nothing - those words are stopped below, or every finding phrased
# that way rests on an "identifier" no tool output can contain.
# A malware class noun introduces a family or tool name the same way
# "account" introduces a principal ("the beacon Cobalt Strike", "trojan
# Emotet"): the name is then something a scanner or a lookup would have
# printed, and a finding that rests on it is asked to cite that output.
_ANCHOR_NAME_RE = re.compile(
    r"(?i)(?:(?:account|user|principal|named?|file|process|binary|executable|"
    r"driver|service|malware|implant|beacon|trojan|backdoor|loader|stealer|"
    r"ransomware|rootkit|toolkit|framework|family)\s+)+"
    r"['\"`]?([A-Za-z][\w.$-]{3,63}(?:\.\w{2,4})?)")
# DOMAIN\name only — a NetBIOS domain, one backslash, a principal, and no
# further path. Matching "anything after a backslash" turned every segment
# of a cited path (\shares\all\USERS\…) into an "anchor", so an MFT row
# from a share matched a finding about an account because both said USERS.
_ANCHOR_QUAL_RE = re.compile(
    r"(?<![\\\w])[A-Z][A-Z0-9-]{1,15}\\+([A-Za-z][\w.$-]{2,63})(?![\\\w.])")
# Words that name places every Windows system has, not things in this case.
_ANCHOR_STOP = frozenset({
    "users", "user", "shares", "share", "downloads", "documents", "desktop",
    "windows", "system32", "temp", "public", "programdata", "appdata",
    "local", "roaming", "microsoft", "file", "files", "folder", "directory",
    "root", "creation", "created", "account", "accounts", "logon", "host",
    # Atlas's own case layout and the signer name on every Windows binary:
    # a finding that mentions its own output path or "Microsoft Corporation"
    # is not anchored on them.
    "analysis", "exports", "reports", "evidence", "cases", "home", "mnt",
    "tool-output", "corporation", "inc",
    # Grammar that follows a name cue in prose ("the service were", "the
    # file that", "process running"): not names, so never anchors.
    "were", "been", "being", "that", "this", "these", "those", "which",
    "with", "from", "into", "onto", "over", "under", "both", "each", "also",
    "then", "than", "only", "name", "named", "names", "running", "listed",
    "shown", "found", "present", "absent", "observed", "seen", "installed",
    "started", "stopped", "launched", "executed", "executing", "deleted",
    "modified", "accessed", "hosted", "called", "known", "whose", "where",
    "when", "while", "after", "before", "during", "between", "against",
    "principal", "binary", "executable", "driver", "service", "services",
    "process", "processes", "image", "path", "entry", "record", "object",
    "throughout", "within", "across", "using", "used", "still", "already",
    "later", "earlier", "again", "itself", "themselves", "here", "there",
    # Generic nouns a malware-class cue is followed by in prose ("beacon
    # deployment", "malware family", "trojan sample"): what kind of thing
    # it is, not which one.
    "deployment", "timeline", "activity", "traffic", "sample", "samples",
    "payload", "variant", "family", "families", "campaign", "infrastructure",
    "operator", "actor", "actors", "attribution", "detected", "identified",
    "attributable", "malware", "implant", "beacon", "trojan", "backdoor",
    "loader", "stealer", "ransomware", "rootkit", "toolkit", "framework",
    "infection", "execution", "persistence", "behaviour", "behavior",
})
# An OS or product build ("6.3.9600", "10.0.19041") is as checkable as a
# date: a finding that quotes one the cited output never printed has made
# it up. Not the tail of an address: "20.30.123" inside "10.20.30.123" is
# the address, already anchored whole, and no output prints the tail alone.
_ANCHOR_VERSION_RE = re.compile(
    r"(?<![\d.])\d{1,2}\.\d{1,2}\.\d{3,6}(?:\.\d{1,6})?(?![\d.])")
# A name a tool could have printed as an identifier: it carries a digit, a
# dot, an underscore, a dollar, a hyphen, a backslash or a capital
# ("svc_update.exe", "Administrator", "S-1-5-..."). A plain lower-case word
# after a cue ("process migration", "account throughout") is prose the cue
# grammar could not tell from a name; it may still satisfy a citation when
# the output happens to print it, but its absence is no ground to refuse
# one - nothing forensic ever prints "throughout".
_IDENTIFIER_SHAPE_RE = re.compile(r"[\d._$\\-]|^[A-Z]")


def _case_path_words() -> set[str]:
    """Segments of the active case's own path (its name, its parents)."""
    try:
        from core.paths import active_case_dir
        case = active_case_dir()
    except Exception:  # noqa: BLE001
        return set()
    if not case:
        return set()
    return {p.lower() for p in str(case).replace("\\", "/").split("/") if len(p) >= 3}


def _claim_anchors(node: dict[str, Any], *, demanding: bool = False) -> set[str]:
    """Identifiers a claim rests on: dates, IPs, SIDs, event ids, hashes,
    builds, named accounts/files. Lower-cased.

    With ``demanding`` only the identifiers whose absence from a cited
    output can count against the citation: the typed ones and the names
    shaped like identifiers (_IDENTIFIER_SHAPE_RE). Every anchor can still
    satisfy a citation; a plain word after a name cue cannot demand one.
    """
    text = " ".join(str(node.get(k) or "") for k in ("statement", "reasoning"))
    out: set[str] = set()
    for rx in (_ANCHOR_DATE_RE, _ANCHOR_IP_RE, _ANCHOR_SID_RE, _ANCHOR_HASH_RE,
               _ANCHOR_VERSION_RE):
        out.update(m.group(0).lower() for m in rx.finditer(text))
    # "2031-02-04T10:54:25" and "2031-02-04 10:54:25" are one moment.
    out.update(m.group(0).lower().replace("t", " ")
               for m in _ANCHOR_TIME_RE.finditer(text))
    out.update(m.group(1) for m in _ANCHOR_EVENT_RE.finditer(text))
    for rx in (_ANCHOR_NAME_RE, _ANCHOR_QUAL_RE):
        for m in rx.finditer(text):
            name = m.group(1).rstrip(".,;:")
            if demanding and not _IDENTIFIER_SHAPE_RE.search(name):
                continue
            out.add(name.lower())
    stop = _ANCHOR_STOP | _case_path_words()
    return {a for a in out if len(a) >= 3 and a not in stop}


def _shares_anchor(text: str, anchors: set[str]) -> bool:
    low = (text or "").lower()
    return any(a in low for a in anchors)


def resolve_claim_evidence(
    case_dir: str | os.PathLike,
    node: dict[str, Any],
    *,
    max_events: int = 24,
) -> EvidencePack:
    """Resolve supporting evidence for one claim/conclusion node."""
    root = _case_root(case_dir)
    pack = EvidencePack(node_id=str(node.get("id") or ""))
    refs = _extract_refs_from_node(node)
    components = _detect_components(node)

    retained: list[str] = []
    for r in refs["record_refs"]:
        retained.append(f"record_ref={r}")
    for c in refs["call_ids"]:
        retained.append(f"call_id={c}")
    for a in refs["artifacts"]:
        bit = f"artifact={a.get('artifact')}"
        if a.get("locator"):
            bit += f" locator={a.get('locator')}"
        retained.append(bit)
    pack.retained_refs = retained

    collected: list[EvidenceEvent] = []
    tl_events = _timeline_events_jsonl(root)
    pat = dict(_COMPONENT_PATTERNS)
    anchors = _claim_anchors(node)
    bystanders: list[EvidenceEvent] = []
    # Which rows of a cited or located call are the claim's records is what
    # the citation check stored with its status (_claim_records: the rows
    # the row test bound, ATLAS_CITATION_ROWS); with the anchor test an
    # l2tcsv row that shows the claim was demoted to "correlated" and a
    # same-day row promoted. Records of a call Atlas located are labelled
    # so; the value rows of a claim no record binds are labelled "shown
    # apart".
    row_terms = None
    located_ids = {int(c) for c in (node.get("located_call_ids") or []) if c}
    located_ids |= {int(e.get("call_id")) for e in (node.get("evidence") or [])
                    if isinstance(e, dict) and e.get("located") and e.get("call_id")}
    # The hosts the claim names (its own and the case hosts its text
    # names): a record read from another host's evidence is that host's,
    # a bystander here, as the record gate's call_shows judges it.
    named: dict[str, str] = {}
    try:
        from core.forensic_citation import known_case_hosts
        case_hosts = list(known_case_hosts(root))
    except Exception:  # noqa: BLE001
        case_hosts = []
    try:
        from tools._gates.citation_support import _rows_on, claim_terms
        if _rows_on():
            row_terms = claim_terms(str(node.get("statement") or ""), case_hosts,
                                    host=str(node.get("host") or ""))
            named = {h.casefold(): h for h in row_terms["hosts"] if h}
            if not row_terms["strong"] and not (row_terms["names"] and row_terms["times"]):
                row_terms = None
    except Exception:  # noqa: BLE001
        row_terms = None
    stamps = node.get("call_hosts") if isinstance(node.get("call_hosts"), dict) else {}
    foreign: set[str] = set()
    host_demoted = 0
    records = (_claim_records(root, node, refs["call_ids"], located_ids) if row_terms is not None
               else {"bind": {}, "value": {}})

    # 0) What the analyst cited when recording the finding, when it names
    #    a record (a timestamp or an event id). It outranks call windows,
    #    which can match mid-field CSV fragments from a grep spill.
    try:
        from core.forensic_citation import normalize_timestamp as _nts
        for ev in _supporting_evidence_prose_events(node, max_events=4, case_dir=root):
            if ev.record or _nts(ev.text) or _ANCHOR_EVENT_RE.search(ev.text):
                collected.append(ev)
    except Exception:  # noqa: BLE001
        pass

    # 1) Direct record_ref
    for ref in refs["record_refs"]:
        ev = _find_timeline_by_record_ref(tl_events, ref, root)
        if not ev:
            continue
        comp = "general"
        blob = (ev.get("description") or "") + " " + (ev.get("title") or "")
        for c in components:
            rx = pat.get(c)
            if rx and rx.search(blob):
                comp = c
                break
        collected.append(_event_from_timeline(
            ev, provenance="direct", component=comp,
        ))

    # 2) call_id → the call's saved result, read as records by the reader
    #    the citation check used (_resolve_call_id). input_call_ids are
    #    lineage (every recent call, inferred), not evidence for this
    #    statement: a record is the claim's only when the citation check
    #    bound it (the stored records, _claim_records); a record that holds
    #    a value of the claim and is not bound is kept as a labelled
    #    correlation, never as a cited record. Where no row test applies
    #    (the row check off, a claim that names nothing checkable), a
    #    record that shares an identifier with the claim is cited, as
    #    before.
    calls = _trace_calls(root)
    # (With a row test the needles only mark the witness cells of a listed
    # record; which record holds a value is asked of the citation check.)
    needles = ({e.split(":", 1)[1].lower() for e in row_terms["strong"]} or set(row_terms["names"])
               if row_terms is not None else set(anchors))
    claim = (str(node.get("statement") or ""), row_terms) if row_terms is not None else None
    nothing: dict[tuple, list[tuple[int, int, int, int]]] = {}
    for cid in refs["call_ids"]:
        cid = int(cid)
        entry = _call_entry(root, cid, calls)
        if entry is None:
            continue
        pack.cited_calls.append(cid)
        read = [str(h) for h in (stamps.get(str(cid)) or []) if h]
        # A call the claim's stamps say read another host's evidence has
        # no record of this claim, whatever its rows hold.
        call_away = bool(named and read and not ({h.casefold() for h in read} & set(named)))
        bound = {} if call_away else {ordinal: shown for ordinal, _folded, shown in records["bind"].get(cid, [])}
        label = "located by Atlas" if cid in located_ids else "direct"
        found, left, none = _resolve_call_id(root, cid, entry, component=components[0], bind=bound, needles=needles,
                                             claim=claim, every=row_terms is None and not anchors,
                                             limit=max_events, hosts=case_hosts)
        pack.call_notes.extend(left)
        if none:
            nothing.setdefault(none[0], []).append((cid, *none[1:]))
        for ev, is_bound in found:
            if not ev.host and len(read) == 1:
                ev.host = read[0]
            if named and (call_away or (ev.host and ev.host.casefold() not in named)):
                ev.provenance = "correlated"
                bystanders.append(ev)
                foreign.add(ev.host or ", ".join(read))
                host_demoted += 1
                continue
            if row_terms is not None and not is_bound:
                ev.provenance = "correlated"
                bystanders.append(ev)
                continue
            ev.provenance = label
            collected.append(ev)
    pack.call_notes.extend(_none_held(key, got) for key, got in nothing.items())
    apart_events: list[EvidenceEvent] = []
    for call, value_rows in records["value"].items():
        found, _left, _none = _resolve_call_id(
            root, int(call), _call_entry(root, int(call), calls), component=components[0],
            bind={ordinal: shown for ordinal, _folded, shown in value_rows}, needles=needles, only_bound=True,
            limit=max_events, hosts=case_hosts)
        for ev, _is_bound in found:
            ev.provenance = "shown apart"
            apart_events.append(ev)

    # 3) Artifact + locator
    for art in refs["artifacts"]:
        line_no = None
        if art.get("line"):
            try:
                line_no = int(art["line"])
            except (TypeError, ValueError):
                pass
        scan_limit = 8
        if "brute_force" in components or any(
            t in (art.get("locator") or "").lower()
            for t in _AUTH_WIDEN_LOCATOR_TOKENS
        ):
            scan_limit = 40
        collected.extend(_read_artifact_lines(
            root,
            str(art.get("artifact") or ""),
            line_no=line_no,
            locator=str(art.get("locator") or ""),
            max_lines=scan_limit,
        ))

    def _strength(e: EvidenceEvent) -> int:
        low = (e.text or "").lower()
        score = 0
        for a in anchors:
            if a in low:
                # a full timestamp or an identifier says more than a date
                score += 3 if (":" in a or a.startswith("s-1-5") or len(a) >= 32) \
                    else 1
        return score

    if anchors:
        for e in collected:
            e.relevance = _strength(e)
        collected.sort(key=_strength, reverse=True)
    seen: set[str] = set()
    unique: list[EvidenceEvent] = []
    for e in collected:
        # (A record is its source and place, however its text was cut: the
        # record a sentence names and the same record of its call are one.)
        key = f"{e.source}|{e.record}" if e.record else e.text[:240]
        if not key or key in seen:
            continue
        seen.add(key)
        unique.append(e)

    if unique:
        pack.observed_count = len(unique)
        stamps = [e.timestamp for e in unique if e.timestamp]
        if stamps:
            pack.timeframe_start = min(stamps)
            pack.timeframe_end = max(stamps)
        if _is_homogeneous(components, len(unique)):
            pack.selection_mode = "homogeneous"
            pack.events = _select_homogeneous(unique)[:max_events]
        elif len(components) > 1:
            pack.selection_mode = "multi_component"
            pack.events = _select_multi_component(unique, components)[:max_events]
        else:
            pack.selection_mode = "exact"
            pack.events = unique[:max_events]
        return pack

    if apart_events:
        pack.selection_mode = "correlated"
        pack.observed_count = len(apart_events)
        pack.events = apart_events[:max_events]
        pack.unresolved_note = APART_NOTE
        return pack

    if bystanders:
        pack.selection_mode = "correlated"
        pack.observed_count = len(bystanders)
        pack.events = bystanders[:max_events]
        away = (f"Records read from evidence of {', '.join(sorted(foreign))}, not of "
                f"{', '.join(sorted(named.values()))}, the host{'s' if len(named) > 1 else ''} this claim "
                "names, are labelled "
                "*correlated*; they are not direct supporting evidence.") if host_demoted else ""
        # A record of another host was set aside before its values were
        # compared, and the others are here because they hold a value of
        # the claim the citation check did not bind: beside the host
        # sentence each kind is described by what was tested on it.
        pack.unresolved_note = away if host_demoted == len(bystanders) else (
            away + " The other records hold a value, a name or quoted text of this claim but do not show "
            "the claim; they are labelled *correlated* too."
        ) if away else (
            "The records below hold a value, a name or quoted text of this claim but do not show the claim "
            "as Atlas's row check reads it; they are labelled *correlated* and are not direct supporting evidence."
        )
        return pack

    # 3b) Analyst supporting_evidence prose when call_id/artifact failed —
    # prefer cited prose over a correlated RAW EVENT flood.
    prose = _supporting_evidence_prose_events(node, max_events=max_events, case_dir=root)
    if prose:
        pack.selection_mode = "supporting_evidence_prose"
        pack.observed_count = len(prose)
        pack.events = prose
        pack.unresolved_note = (
            "Tool call_id / artifact paths did not resolve to raw rows; "
            "showing analyst supporting_evidence prose as cited text "
            "(not host/time heuristic RAW EVENTs)."
        )
        return pack

    # 4) Controlled correlation — labeled only
    correlated = _controlled_correlation(root, node, components=components)
    if correlated:
        pack.selection_mode = "correlated"
        pack.observed_count = len(correlated)
        selected = (
            _select_homogeneous(correlated)
            if _is_homogeneous(components, len(correlated))
            else correlated[:max_events]
        )
        for e in selected:
            e.provenance = "correlated"
        pack.events = selected
        pack.unresolved_note = (
            "No explicit provenance (record_ref / call_id / artifact+locator) "
            "resolved to an exact event. The events below are labeled "
            "*correlated* (host/time/attribute match) and must not be treated "
            "as direct supporting evidence without analyst verification."
        )
        return pack

    # 5) Unresolved
    pack.selection_mode = "empty"
    pack.unresolved_note = (
        "Supporting raw event(s) could not be deterministically resolved "
        "from Current Investigation State evidence references. "
        "Retained source/trace references are listed below; no nearby or "
        "heuristic event was selected."
    )
    return pack


# Heading for a rendered evidence block: what follows is a list of
# citations, not a per-event dump.
EVIDENCE_BLOCK_MARKER = "**Cited records**"


def format_evidence_markdown(
    pack: EvidencePack | dict[str, Any],
    *,
    compact: bool = False,
    limit: int = 8,
    known_hosts: Iterable[str] = (),
    case_dir: Any = None,
    language: str = "en",
) -> str:
    """Render an EvidencePack as Markdown citations with provenance.

    Never invents line numbers or RecordRefs — only renders fields present
    on the resolved event. ``compact`` renders just the citation bullets
    (no marker, no event counts) for the finding block of a report.
    """
    if isinstance(pack, dict):
        events = pack.get("events") or []
        note = pack.get("unresolved_note") or ""
        observed = pack.get("observed_count")
        t0 = pack.get("timeframe_start") or ""
        t1 = pack.get("timeframe_end") or ""
        mode = pack.get("selection_mode") or ""
        retained = pack.get("retained_refs") or []
        left = pack.get("call_notes") or []
    else:
        events = [e.to_dict() for e in pack.events]
        note = pack.unresolved_note
        observed = pack.observed_count
        t0 = pack.timeframe_start
        t1 = pack.timeframe_end
        mode = pack.selection_mode
        retained = pack.retained_refs
        left = pack.call_notes

    lines: list[str] = []
    if observed and observed > len(events) and not compact:
        lines.append(f"**Observed Events:** {observed}")
        if t0 or t1:
            lines.append(f"**Timeframe:** {t0 or '?'} → {t1 or '?'}")
        if mode == "homogeneous":
            lines.append(
                "**Representative Evidence:** (first / samples / last)"
            )
        lines.append("")

    if note:
        lines.append(f"*{note}*")
        lines.append("")

    if not events:
        for ln in left:
            lines.append(f"- {ln}")
        if retained:
            lines.append("Retained references:")
            for r in retained[:20]:
                lines.append(f"- `{r}`")
        elif left:
            pass
        else:
            lines.append(
                "*Supporting raw event(s) could not be deterministically "
                "resolved; no invented events are shown.*"
            )
        return "\n".join(lines).rstrip() + "\n"

    # Rendered as citations, not as a transcript of tool output. The old
    # per-event field template assigned meaning by column position and
    # published whatever landed in each slot — "Timestamp: d/d 1234-128-1",
    # "Machine: Documents and Settings" — and pasted hexdumps in as
    # descriptions. core.forensic_citation only labels a field once the
    # value has been validated as that kind of thing, and degrades to a
    # quoted excerpt otherwise.
    from core.forensic_citation import render_citations

    event_dicts = [ev for ev in events if isinstance(ev, dict)]
    body = render_citations(event_dicts, known_hosts=known_hosts, limit=limit, case_dir=case_dir,
                            language=language)
    # What the read of the cited calls left out of the list above.
    body = "\n".join([body] * bool(body) + [f"- {ln}" for ln in left])
    if compact:
        out = []
        if note and mode == "correlated":
            out.append(f"*{note}*")
        if body:
            out.append(body)
        return "\n".join(out).rstrip() + "\n" if out else ""
    if body:
        lines.append(EVIDENCE_BLOCK_MARKER)
        lines.append("")
        lines.append(body)
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _parse_tsv_event_fields(text: str) -> dict[str, str]:
    """Best-effort parse of tab-separated timeline row → display fields."""
    if not text or "\t" not in text:
        return {}
    parts = text.split("\t")
    # Skip header-like rows
    if parts and parts[0].strip().lower() in ("timestamp", "datetime"):
        return {}
    out: dict[str, str] = {}
    if len(parts) >= 1 and parts[0].strip():
        out["timestamp"] = parts[0].strip()
    if len(parts) >= 2 and parts[1].strip():
        out["machine"] = parts[1].strip()
    if len(parts) >= 3 and parts[2].strip():
        out["user"] = parts[2].strip()
    if len(parts) >= 4 and parts[3].strip():
        out["event"] = parts[3].strip()
    if len(parts) >= 5 and parts[4].strip():
        out["source_label"] = parts[4].strip()
    if len(parts) >= 6 and parts[5].strip():
        out["description"] = parts[5].strip()
    return out


def resolve_nodes_evidence(
    case_dir: str | os.PathLike,
    nodes: Iterable[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Batch-resolve evidence. Returns node_id → pack dict. Every
    report-time read of resolved evidence comes through here (readiness,
    assembly, the section writer's projection), so this is where core says
    a report is being assembled: an addon that keeps a store the resolver
    reads (the timeline store) brings it up to date first."""
    try:
        from core.addons import REPORT_ASSEMBLING
        from core.plugins import dispatch_event
        dispatch_event(REPORT_ASSEMBLING, case_dir=str(_case_root(case_dir)))
    except Exception:  # noqa: BLE001 - an addon's problem is never the report's
        pass
    out: dict[str, dict[str, Any]] = {}
    for n in nodes:
        nid = str(n.get("id") or "")
        if not nid:
            continue
        out[nid] = resolve_claim_evidence(case_dir, n).to_dict()
    return out
