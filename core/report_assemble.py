"""Client-facing forensic report assembler.

Separates responsibilities:

* **LLM** (optional): Executive Summary narrative; per-finding Summary /
  Assessment; Gaps / Recommendations narrative prose stored in section bodies.
* **Deterministic code**: TOC, section order, F-IDs, Key Findings table,
  Supporting Evidence (via Evidence Resolver), Attack Timeline rows, Trace,
  Confidence, MITRE tags, Appendix artifact references.

``render_markdown`` / ``assemble_report`` call ``assemble_client_report`` so
future reports always follow the standard spine regardless of how section
prose was generated.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Any

from core.report_projection import (
    GENERATOR_VERSION,
    SECTION_ORDER,
    _load_section_body,
    load_manifest,
)
from core.tier_words import BELIEF_ID_RE, above

_FINDING_HDR_RE = re.compile(
    r"(?m)^#{2,4}\s*(F-\d+)\s*[—\-:\[]\s*(.*)$"
)
# A narrative label: bold, then a line break, or a colon inside or after the
# bold with the text on the same line or below; the label may be a list
# item at a line start (a bullet or a number of up to three digits, so a
# year does not read as one). The text runs to the next bold line, the next
# label (as a list item, or later on the same line) or heading, and a
# list-item label's text to the next item at its indent that starts bold.
# It may itself start bold (an account, a host), and a label followed
# directly by the next label is an empty block (the possessive whitespace
# keeps it from reading as text that starts there).
_NARR_NAMES = "Summary|Zusammenfassung|Assessment|Bewertung"
_NARR_ITEM = r"(?:[-*+]|\d{{1,3}}[.)])"
_NARR_LABEL = (r"(?is)(?:(?<![^\n])(?P<i>[ \t]*)(?P<b>" + _NARR_ITEM + r")[ \t]+)?\*\*(?:{})"
               r"(?:\*\*[ \t]*:|[ \t]*:[ \t]*\*\*|\*\*[ \t\r]*(?=\n))\s*+"
               r"(?!(?:" + _NARR_ITEM + r"[ \t]+)?\*\*(?:" + _NARR_NAMES + r")\b)(?P<t>.*?)"
               r"(?=\n\*\*|\n[ \t]*" + _NARR_ITEM + r"[ \t]+\*\*(?:" + _NARR_NAMES + r")\b|\n#{{2,4}}\s|\Z"
               r"|[ \t]+\*\*(?:" + _NARR_NAMES + r")(?:\*\*[ \t]*:|[ \t]*:)"
               r"|(?(b)\n(?P=i)" + _NARR_ITEM + r"[ \t]+\*\*|(?!)))")
_SUMMARY_RE = re.compile(_NARR_LABEL.format("Summary|Zusammenfassung"))
_ASSESSMENT_RE = re.compile(_NARR_LABEL.format("Assessment|Bewertung"))


def _exec_open_points(case_dir, language: str, *, scope: str = "case", host: str = "") -> list[str]:
    """The review points still open, by code under the summary (the summary
    is told to state none as established): each in the reviewer's words
    with the review that raised it, its host's own in a host report, at
    most five with "+N more" (core.work_order.open_points); none when no
    point is open or blocker items are off."""
    try:
        from core.deferred_intents import blocker_items_on
        if not blocker_items_on():
            return []
        from core.execution_log import log as _plog
        from core.work_order import _quoted, open_points, over_note
        rows = open_points(_plog, str(case_dir), host=host if scope == "host" else "")
    except Exception:  # noqa: BLE001 - no point is no line
        return []
    if not rows:
        return []
    from core.report_i18n import t
    out = ["", f"**{t('exec_open_points', language)}**", ""]
    for p in rows[:5]:
        where = ", ".join(x for x in (p["host"], p["label"]) if x)
        out.append(f"- {_md_inline(_quoted(p['text'], 200) + over_note(p.get('over') or []))}"
                   + (f" ({_md_inline(where)})" if where else "")
                   + f" (review, call {p['call_id']})")
    if len(rows) > 5:
        out.append(f"- {t('exec_more_points', language).format(n=len(rows) - 5)}")
    return out


def _exec_next_steps(case_dir, language: str, *, scope: str = "case", host: str = "") -> list[str]:
    """The summary's next steps, by code from the recorded response plan:
    the open rows that rest on a finding (a prior-knowledge precaution
    rests on none and is not a next step of this case), in the lifecycle
    order of the engagement (core.recommendations.grouped: an examination
    investigates first and contains last, an incident the reverse), at most
    three with "+N more" for the rest; "no step recorded" when the plan
    holds none. The model writes none: a step it would add rests on nothing
    the plan records."""
    from core.report_i18n import t
    try:
        from core.recommendations import build_catalog, grouped
        catalog = build_catalog(case_dir)
        rows = [r for r in (catalog.get("recommendations") or [])
                if r.get("state") == "open" and not r.get("basis_lost")
                and r.get("source") != "prior_knowledge"]
        rows = [r for _phase, prow in grouped({**catalog, "recommendations": rows}) for r in prow]
    except Exception:  # noqa: BLE001 - no plan is no step
        rows = []
    if scope == "host" and host:
        from core.recommendations import applies_to_host
        rows = [r for r in rows if applies_to_host(r, host)]
    out = ["", f"**{t('exec_next_steps', language)}**", ""]
    if not rows:
        out.append(f"- {t('exec_no_step', language)}")
        return out
    for r in rows[:3]:
        phase = t("response_phase_" + str(r.get("phase") or "investigate"), language)
        urgency = t("response_urgency_" + str(r.get("urgency") or "soon"), language)
        out.append(f"- {_md_inline(str(r.get('action') or ''))} ({phase}, {urgency}) — {r.get('id')}")
    if len(rows) > 3:
        out.append(f"- {t('exec_more_steps', language).format(n=len(rows) - 3)}")
    return out


def _host_lead(root: Path, host: str, findings: list[dict[str, Any]], language: str, answers_title: str) -> list[str]:
    """A host report's first lines, by code: the host, how many findings
    are recorded for it and at which tiers, and where the questions of the
    case are answered (the Answers section below it, composed from every
    host's findings, and the case report by its file name). The summary
    under it is about this host alone."""
    from collections import Counter
    from core.report_exit import case_report_path
    from core.report_i18n import t
    tiers = Counter(str(f.get("confidence") or "UNCONFIRMED").upper() for f in findings)
    said = ", ".join(f"{tiers[k]} {k}" for k in ("CONFIRMED", "LIKELY", "SUSPECTED", "UNCONFIRMED") if tiers.get(k))
    return [t("host_report_lead", language).format(
        host=host, n=len(findings), tiers=f" ({said})" if said else "", answers=answers_title,
        file=case_report_path(root).name), ""]


class _Refs:
    """Every reference the report prints to a belief, resolved in one place
    (core.finding_index.ref_label) against what this document prints: its
    findings, the beliefs folded under them and the open questions listed
    under the gaps (``printed``). A superseded id names its successor (in
    free text its own number, anchored there: ref_label ``written``), a
    retired number prints only with its retire word, a finding of another
    host's report with "(case report)", an observation as that word, and a
    token the graph does not hold is left as written. Built from a plain
    {id: F-id} mapping it knows only those ids."""

    def __init__(self, root: Path | None, printed: Iterable[dict[str, Any]] = (), language: str = "en",
                 shown: dict | None = None):
        self.language = language
        self.nodes: dict[str, Any] = {}
        self.numbers: dict[str, str] = {}
        by_f: dict[str, str] = {}
        if root is not None:
            try:
                from core.claim_graph import load_graph
                from core.finding_index import load_index
                self.nodes = load_graph(root).get("nodes") or {}
                idx = load_index(root)
                self.numbers = dict(idx.get("by_node_id") or {})
                by_f = dict(idx.get("by_f_id") or {})
            except Exception:  # noqa: BLE001 - no graph: only the printed set resolves
                pass
        self.shown: dict[str, str] = {str(k): str(v) for k, v in (shown or {}).items() if v}
        printed = [f for f in printed if f.get("id") and f.get("finding_id")]
        for f in printed:
            self.shown[str(f["id"])] = str(f["finding_id"])
        for f in printed:
            # A belief folded under this finding (a promoted claim, a twin)
            # is anchored at it and prints its number.
            for twin in (str(x) for x in f.get("also_recorded_as") or []):
                self.shown[by_f.get(twin, twin)] = str(f["finding_id"])
                for nid in [k for k, v in self.shown.items() if v == twin]:
                    self.shown[nid] = str(f["finding_id"])

    def ref(self, nid: object, written: bool = False) -> tuple[str, str] | None:
        nid = str(nid or "")
        if nid in self.shown and nid not in self.nodes:
            return self.shown[nid], ""
        from core.finding_index import ref_label
        return ref_label(self.nodes, self.numbers, nid, self.shown, written=written)

    def label(self, nid: object) -> str:
        """The reference as printed, "" when it has no printable form. A
        retired belief the index never numbered prints as its retire word
        alone: a part answered through it still says what became of it."""
        from core.finding_index import ref_text
        return ref_text(self.ref(nid), self.language)

    def standing(self, nid: object) -> str:
        """label, "" for a retired reference."""
        from core.finding_index import RETIRE_WORDS
        ref = self.ref(nid)
        return "" if ref is None or ref[1] in RETIRE_WORDS else self.label(nid)

    def listed(self, ids: Iterable[object], *, retired: bool = True) -> list[str]:
        """The labels of a list of references, each once (two ids of one
        finding print one number): the standing ones; when none stands and
        ``retired``, the retired ones with their word, so a part answered
        through a withdrawn finding says so. An id with no printable form
        is dropped."""
        ids = list(ids or ())
        live = [x for x in (self.standing(c) for c in ids) if x]
        if not live and retired:
            live = [x for x in (self.label(c) for c in ids) if x]
        return list(dict.fromkeys(live))

    def in_text(self, text: str) -> str:
        """Free text with its claim and conclusion ids as the report names
        them (core.finding_index.refs_in_text: an id with no number, or one
        in a quote or backticks that holds more than it, stays as written)."""
        from core.finding_index import refs_in_text
        return refs_in_text(text, lambda nid: self.ref(nid, written=True), self.language)


def _refs_of(fids, language: str) -> "_Refs":
    return fids if isinstance(fids, _Refs) else _Refs(None, language=language, shown=fids)


def _part_lines(task: dict, fid_of, language: str, *, value: bool = True) -> list[str]:
    """One line per part of the request: the value found and the finding it
    came from, a limitation with its basis, or open. Values come from the
    part itself, never from a headline. With ``value`` off the line gives
    the status and the finding only: under a composed report the binder's
    value is never printed (the composer reads the belief), also not by
    the scaffold that replaces a failed composition."""
    from core.report_i18n import t
    refs_of = _refs_of(fid_of, language)
    parts = [p for p in (task.get("parts") or []) if isinstance(p, dict)]
    # One part is itemised too when it was limited, or answered on the
    # analyst's link rather than a read value: the reader has to see that.
    if len(parts) < 2 and not any(p.get("status") == "limited" or p.get("bound_by") == "analyst"
                                  for p in parts):
        return []
    out = ["", f"*{t('answer_parts_heading', language)}:*", ""]
    for p in parts:
        st = p.get("status")
        text = _md_inline(str(p.get("text") or ""))
        if st == "answered":
            refs = refs_of.listed(p.get("claim_ids"))
            val = f" {_md_inline(str(p.get('value')))}" if value and p.get("value") else ""
            state = t("answer_part_linked" if p.get("bound_by") == "analyst" else "answer_part_answered", language)
            out.append(f"- {text}: {state}{val}"
                       + (f" ({', '.join(str(r) for r in refs)})" if refs else ""))
        elif st == "limited":
            lim = p.get("limitation") or {}
            out.append(f"- {text}: {t('answer_part_limited', language)} — {lim.get('basis', '')}: "
                       f"{_md_inline(str(lim.get('reason') or ''))}")
        else:
            out.append(f"- {text}: {t('answer_part_open', language)}")
    out.append("")
    return out


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")

def _anchors(f: dict[str, Any]) -> list[str]:
    """The anchors of a printed belief: its number, a folded twin's number
    and every number it replaces (nodes_for_report), so a reference to any of
    them lands where the belief prints. One list for Detailed Findings and
    for the open questions under Evidence Gaps."""
    ids = [f.get("finding_id") or f.get("id"), *(f.get("also_recorded_as") or []), *(f.get("replaces") or [])]
    return [f'<a id="{_slug(i)}"></a>' for i in dict.fromkeys(str(i) for i in ids if i)]


def _strip_outer_heading(prose: str) -> str:
    """``prose`` without a section heading on its first line. A first line
    that heads a finding is content, not the section's heading: stripping
    it (twice on the way to the narratives: the stored body, then the
    parse) drops the first finding's narrative."""
    lines = (prose or "").splitlines()
    if lines and lines[0].lstrip().startswith("#") and not re.match(r"\s*#{2,4}\s*F-\d+", lines[0]):
        return "\n".join(lines[1:]).lstrip()
    return (prose or "").strip()


# A tier written into the heading — "F-001 [SUSPECTED]: …", "F-001 (LIKELY) —",
# "F-001 · CONFIRMED: …", or trailing "[SUSPECTED]" — is not part of the title;
# the assembler prints the tier itself. Left in, the deterministic stub's
# headings came out as "SUSPECTED]: Firewall log …".
_TITLE_TIER_RE = re.compile(
    r"(?i)^[\s—\-:·]*[\[(]?\s*(?:CONFIRMED|LIKELY|SUSPECTED|UNCONFIRMED|REFUTED|"
    r"WITHDRAWN|POSSIBLE|PROBABLE)\s*[\])]?\s*[:—\-·]?\s*"
    r"|\s*[\[(]\s*(?:CONFIRMED|LIKELY|SUSPECTED|UNCONFIRMED|REFUTED|WITHDRAWN|"
    r"POSSIBLE|PROBABLE)\s*[\])]\s*$")


def parse_finding_narratives(prose: str) -> dict[str, dict[str, str]]:
    """Extract per-F-id Summary/Assessment from LLM detailed_findings prose."""
    text = _strip_outer_heading(prose or "")
    if not text.strip():
        return {}
    # Split on finding headers
    parts = re.split(r"(?m)(?=^#{2,4}\s*F-\d+)", text)
    out: dict[str, dict[str, str]] = {}
    for part in parts:
        m = re.match(r"(?m)^#{2,4}\s*(F-\d+)\b([^\n]*)\n?(.*)$", part, re.S)
        if not m:
            continue
        fid = m.group(1)
        title = _TITLE_TIER_RE.sub("", m.group(2) or "")
        title = re.sub(r"^[\s—\-:·\[]+", "", title).strip().rstrip("]").strip()
        body = m.group(3) or ""
        # Stop before dumped evidence appendix
        if "Supporting Evidence (deterministic)" in body:
            body = body.split("Supporting Evidence (deterministic)", 1)[0]
        sm = _SUMMARY_RE.search(body)
        am = _ASSESSMENT_RE.search(body)
        summary = (sm.group("t").strip() if sm else "")
        assessment = (am.group("t").strip() if am else "")
        if summary or assessment or title:
            # A finding headed twice (its block asked alone after a whole
            # reply that only titled it) is merged per field: its first
            # title, and each of summary and assessment from the last part
            # that holds one, so a part with less never blanks an earlier.
            prev = out.get(fid) or {}
            out[fid] = {"summary": summary or prev.get("summary", ""),
                        "assessment": assessment or prev.get("assessment", ""),
                        "title": prev.get("title") or title}
    return out


def _narrative_section(case_dir: Path, section_id: str) -> str:
    body = _load_section_body(case_dir, section_id)
    return _strip_outer_heading(body.get("prose") or "")


def _hosts_of(f: dict[str, Any]) -> list[str]:
    """The hosts a printed finding is about: the set its assembly read
    (``report_hosts``, _set_report_hosts), else its one stored host."""
    if "report_hosts" in f:
        return list(f["report_hosts"])
    host = str(f.get("host") or "").strip()
    return [host] if host else []


def _hosts_from_nodes(nodes: list[dict]) -> list[str]:
    out: list[str] = []
    for n in nodes:
        for h in _hosts_of(n):
            _add_host(out, h)
    return out


def _scope_hosts(root: Path, findings: list[dict]) -> list[tuple[str, bool]]:
    """The estate report's hosts as (host, a delivered item is labelled
    with it): first the hosts of the delivered items (core.evidence_items
    .delivered_hosts, the item table's path order), so a host whose
    evidence produced no finding is still named; then the hosts current
    beliefs name that no item's label matches (core.claim_graph.same_host,
    so a short written form is its item's host), in belief order."""
    try:
        from core.evidence_items import delivered_hosts
        own = delivered_hosts(root)
    except Exception:  # noqa: BLE001 - no ledger: the belief hosts alone
        own = []
    from core.claim_graph import same_host
    return [(h, True) for h in own] + [(h, False) for h in _hosts_from_nodes(findings)
                                       if not any(same_host(h, o) for o in own)]


def _mitre_from_node(node: dict) -> list[str]:
    tactics = list(node.get("tactics") or [])
    stmt = (node.get("statement") or "") + " " + (node.get("reasoning") or "")
    techs = re.findall(r"\bT\d{4}(?:\.\d{3})?\b", stmt)
    out: list[str] = []
    for x in tactics + techs:
        if x not in out:
            out.append(x)
    return out


def _trace_bits(node: dict) -> list[str]:
    bits: list[str] = []
    nid = node.get("id") or ""
    kind = node.get("kind") or ""
    if nid:
        if kind == "conclusion":
            bits.append(f"Conclusions: {nid}")
        else:
            bits.append(f"Claims: {nid}")
    for e in node.get("evidence") or []:
        if isinstance(e, dict) and e.get("call_id") is not None:
            bits.append(f"Calls: call_{e['call_id']}")
    # de-dupe preserving order
    return list(dict.fromkeys(bits))


def _valid_timestamp(value: Any) -> str:
    """A timestamp that parses as one, normalised — or ""."""
    try:
        from core.forensic_citation import normalize_timestamp
        return normalize_timestamp(value)
    except Exception:  # noqa: BLE001
        return ""


_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][\w ./()-]*$")
_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")


def _looks_like_header(text: str) -> bool:
    """A delimited row whose every field is a column *name*.

    Column names may contain digits (``SHA1``) and a row may start with a
    byte-order mark, so neither "has a digit" nor "starts with a letter"
    separates a header from a record. What does: a header has no field that
    is a number, a date, or empty, and at least four fields that read as
    identifiers.
    """
    first = next((ln.strip() for ln in (text or "").splitlines() if ln.strip()), "")
    first = first.lstrip("\ufeff")
    for delim in (",", ";", "\t"):
        fields = [f.strip().strip('"') for f in first.rstrip(delim).split(delim)]
        if len(fields) < 4:
            continue
        if any(not f or _NUMERIC_RE.match(f) or _valid_timestamp(f) for f in fields):
            return False
        if all(_FIELD_NAME_RE.match(f) for f in fields):
            return True
    return False


def _short_event_label(ev: dict) -> str:
    """What a timeline cell says of an evidence event: the event's own
    short form when it carries one (a record read as data, a timeline-store
    event), else its text's first line. No cell of a delimited line is
    taken by its position: a line states no column names."""
    if str(ev.get("event") or "").strip():
        return str(ev["event"]).strip()[:80 + 2]
    text = (ev.get("text") or "").strip()
    # A record from a known exporter is named by what it is, not quoted.
    try:
        from core.forensic_citation import describe_record, evtxecmd_fields
        cols = evtxecmd_fields(text)
        if cols:
            label = describe_record(text) or f"Event {cols['event_id']}"
            if cols.get("description"):
                label += f" — {cols['description']}"
            elif cols.get("user"):
                label += f" — {cols['user']}"
            return label[:80]
    except Exception:  # noqa: BLE001
        pass
    # Prefer first non-header data line
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.lower().startswith("timestamp") or line.lower().startswith("datetime"):
            continue
        one = re.sub(r"\s+", " ", line)[:80]
        if one.lower() not in ("timestamp", "machine", "user", "event"):
            return one
    return "event"


_WHEN_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2})(?::\d{2})?)?")


def _when_of(statement: str) -> str:
    """First date (and time, when written) a statement mentions."""
    m = _WHEN_RE.search(statement or "")
    if not m:
        return ""
    return f"{m.group(1)} {m.group(2)} UTC" if m.group(2) else m.group(1)


_MD_STRUCT_RE = re.compile(r"(?m)^(\s*)(#{1,6}\s|[-*+]\s|\d+\.\s|>\s|```)")


def _md_inline(text: str) -> str:
    """Belief text rendered *inside* the report, never *as* the report.

    A statement is whatever a model wrote: it can contain a newline and a
    "## heading", a table pipe, a code fence. Placed raw into Markdown that
    became a new section, a broken table, an unterminated fence. One line,
    structural prefixes neutralised, pipes made literal.
    """
    t = " ".join(str(text or "").split())
    t = t.replace("|", "\\|")
    if _MD_STRUCT_RE.match(t):
        t = "\u200b" + t              # a zero-width space defuses the prefix
    return t


def _short_title(f: dict[str, Any], narrative: dict[str, str], *,
                 with_host: bool = True) -> str:
    """The headline of a finding: what, where, when — never the statement.

    The report used the first 120 characters of the claim as the heading,
    which cut "…containing scanTime=1927972800 (Unix tim" mid-word
    and repeated the whole summary above itself. The model is asked for a
    short title; it is used when it wrote one, otherwise the statement is
    reduced to its headline.
    """
    stmt = _md_inline(f.get("statement") or "")
    # Resolved once per assembly (_resolve_titles), so the contents, the
    # table and the heading name a finding alike.
    title = str(f.get("report_title") or "")
    if not title:
        title = _md_inline(narrative.get("title") or "")
        if not _usable_title(title, stmt):
            title = _headline_title(stmt)
    # The host is part of the name only when the finding is about one.
    hosts = _hosts_of(f)
    if with_host and len(hosts) == 1 and hosts[0].lower() not in title.lower():
        title += f" — {hosts[0]}"
    return title


def _usable_title(title: str, stmt: str) -> bool:
    """Whether a written title names a finding: of a heading's length, not
    the statement's own opening copied at length, and naming no finding (a
    finding's title names no other one; a reference in it is resolved for
    one scope, "F-005 (case report)", and is kept for every scope)."""
    from core.finding_index import node_ref_re
    return (8 <= len(title) <= 140 and not (stmt.lower().startswith(title.lower()[:40]) and len(title) > 100)
            and not re.search(r"\bF-\d{3,}\b", title) and not node_ref_re().search(title))


def _headline_title(stmt: str) -> str:
    try:
        from core.answer_synthesis import headline
        return headline(stmt, limit=110)
    except Exception:  # noqa: BLE001
        return stmt[:110]


def _load_titles(root: Path) -> dict[str, Any]:
    from core.report_projection import projection_dir
    try:
        data = json.loads((projection_dir(root) / "finding_titles.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _drop_stale_narratives(root: Path, findings: list[dict[str, Any]],
                           narratives: dict[str, dict[str, str]]) -> set[str]:
    """Take out of ``narratives`` the block of each finding the stored body
    records as written for another statement (``statement_digests`` of the
    node differs from the statement of now, or names no digest for it):
    its title, summary and assessment tell words the finding no longer
    says, so the finding prints its statement and reasoning, as under the
    stub, and counts as not asked (_narrative_gaps). A body that records
    nothing is taken as written. Returns the F-ids taken out."""
    from core.report_projection import statement_digest
    written_for = _load_section_body(root, "detailed_findings").get("statement_digests")
    if not isinstance(written_for, dict):
        return set()
    stale = {fid for f in findings
             if (fid := str(f.get("finding_id") or f.get("id") or "")) in narratives
             and written_for.get(str(f.get("id") or "")) != statement_digest(f.get("statement"))}
    for fid in stale:
        del narratives[fid]
    return stale


def _resolve_titles(root: Path, findings: list[dict[str, Any]], narratives: dict[str, dict[str, str]],
                    manifest: dict[str, Any], language: str) -> None:
    """``report_title`` on each finding: the one name every part of this
    report prints for it.

    A finding has no title of its own in the graph; the report role writes
    one as the heading of its block in the Detailed Findings body, and that
    body is overwritten by every scope's projection. So the title is kept
    beside it (``finding_titles.json``: node id to title, the digest of the
    statement it was written for, the report language) and read back when
    a later body holds none: after a call that was declined or not made,
    under the stub, in another scope's report.

    In order: the section's title when the model wrote it for this very
    statement; else the kept title of this statement and language; else
    the statement's headline. A body written by code (``generator`` is
    ``deterministic_fallback``) holds headlines, never titles. A body that
    records what each block was written for (``statement_digests``) gives
    a title only where that equals the statement of now; one that records
    nothing is shown as written and never kept. Kept is only what the
    manifest says the model wrote (``generator`` is ``llm``).
    Entries of beliefs since withdrawn stay in the file (one
    small row per belief ever titled); prune on the graph's ids if it
    ever matters."""
    from core.report_projection import projection_dir, statement_digest
    written_for = _load_section_body(root, "detailed_findings").get("statement_digests")
    bound = isinstance(written_for, dict)
    generator = ((manifest.get("sections") or {}).get("detailed_findings") or {}).get("generator")
    lang = (language or "en").lower()
    kept = _load_titles(root)
    new: dict[str, dict[str, str]] = {}
    for f in findings:
        nid, fid = str(f.get("id") or ""), str(f.get("finding_id") or f.get("id") or "")
        stmt = _md_inline(f.get("statement") or "")
        digest = statement_digest(f.get("statement"))
        title = ""
        if generator != "deterministic_fallback":
            title = _md_inline((narratives.get(fid) or {}).get("title") or "")
            if not _usable_title(title, stmt) or (bound and written_for.get(nid) != digest):
                title = ""
            elif bound and generator == "llm" and nid:
                new[nid] = {"title": title, "statement_sha256": digest, "language": lang}
        if not title:
            row = kept.get(nid) if nid else None
            if (isinstance(row, dict) and row.get("statement_sha256") == digest and row.get("language") == lang
                    and _usable_title(str(row.get("title") or ""), stmt)):
                title = str(row["title"])
        f["report_title"] = title or _headline_title(stmt)
    if any(kept.get(nid) != row for nid, row in new.items()):
        try:
            from core.store_lock import STORE_LOCK, write_atomic
            path = projection_dir(root) / "finding_titles.json"
            with STORE_LOCK:
                path.parent.mkdir(parents=True, exist_ok=True)
                write_atomic(path, json.dumps({**_load_titles(root), **new}, ensure_ascii=False, indent=2) + "\n")
        except OSError:  # the report stands without the kept titles
            pass


def _call_ids_of(f: dict[str, Any], *, limit: int = 8) -> list[int]:
    ids: list[int] = []
    for c in list(f.get("input_call_ids") or []) + [
            e.get("call_id") for e in (f.get("evidence") or [])
            if isinstance(e, dict)]:
        try:
            ci = int(c)
        except (TypeError, ValueError):
            continue
        if ci and ci not in ids:
            ids.append(ci)
    return sorted(ids)[:limit]


def _is_open_question_claim(f: dict[str, Any]) -> bool:
    """An UNCONFIRMED belief whose statement says the matter is undecided
    belongs under Evidence Gaps, not among the findings."""
    if (f.get("confidence") or "").upper() != "UNCONFIRMED":
        return False
    try:
        from core.answer_synthesis import GAP, classify_statement
        return classify_statement(f.get("statement") or "") == GAP
    except Exception:  # noqa: BLE001
        return False


def _demote_headings(prose: str, *, below: int = 2) -> str:
    """LLM prose may not out-rank the section it sits in."""
    out = []
    for line in (prose or "").splitlines():
        m = re.match(r"^(#{1,6})\s+(.*)$", line)
        if m and len(m.group(1)) <= below:
            line = "#" * (below + 1) + " " + m.group(2)
        out.append(line)
    return "\n".join(out)


def _evidence_source_lines(root: Path) -> list[str]:
    """One bullet per evidence class the case's inventory found, with an
    example path — what this case holds, not a fixed list of tool names."""
    lines: list[str] = []
    try:
        inv = json.loads((root / ".atlas" / "evidence_inventory.json").read_text(encoding="utf-8"))
        what = (inv.get("assessment") or {}).get("what_exists") or {}
        counts = what.get("counts") or {}
        samples = what.get("sample_paths") or {}
        for cls in sorted(counts, key=lambda c: (-int(counts[c] or 0), c)):
            n = int(counts[cls] or 0)
            ex = [str(p) for p in (samples.get(cls) or [])][:2]
            tail = f" (e.g. {', '.join(f'`{p}`' for p in ex)})" if ex else ""
            lines.append(f"- {cls}: {n} file{'s' if n != 1 else ''}{tail}")
    except Exception:  # noqa: BLE001
        lines = []
    if not lines:
        lines.append("- Files under `evidence/` and the tool outputs derived from them under `analysis/` and `exports/`")
    if (root / "analysis" / "master_timeline.tsv").is_file():
        lines.append("- Curated `analysis/master_timeline.tsv` (claim-relevant events)")
    return lines


def _integrity_lines(root: Path) -> list[str]:
    """One bullet per disk image with what the run established about its
    integrity: the digest the acquisition tool stored and whether the data
    still hashes to it, else the custody hash of the file as received. The
    first thing an examiner states, read from the mount plan's preflight."""
    try:
        plan = json.loads((root / ".atlas" / "mount_plan.json").read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return []
    lines: list[str] = []
    for img in plan.get("images") or []:
        if not isinstance(img, dict):
            continue
        base = img.get("basename") or Path(str(img.get("path") or "")).name
        lines += _repaired_view_line(base, img.get("repair_served"))
        pre = img.get("hash_preflight") or {}
        if not isinstance(pre, dict) or not pre.get("success"):
            continue
        acq = pre.get("acquisition_hashes") or {}
        if acq:
            algo, digest = next(iter(sorted(acq.items())))
            verdict = {True: "verified by ewfverify", False: "MISMATCH on ewfverify",
                       None: "stored digest, not re-verified"}[pre.get("acquisition_verified")]
            lines.append(f"- `{base}`: acquisition {algo.upper()} `{digest}` ({verdict})")
        elif pre.get("md5"):
            kind = ("custody hash of the file as received" if pre.get("full_hash")
                    else "sampled fingerprint, full hash deferred")
            lines.append(f"- `{base}`: {kind} `{pre['md5']}`")
    return lines


def _repaired_view_line(base: str, served: Any) -> list[str]:
    """The bullet of an image whose repaired view was served (core.raw_views):
    the view differs from the hashed image in two bytes per repaired boot
    sector, so an examiner who opens the image itself is told which sectors
    and that the file was not written. ``served`` is the entry's
    ``repair_served``: the byte offsets a daemon over the repair overlay
    restored. A repair found, or an overlay built, with no such daemon on
    record gives no line (nothing was read through it). The key is the
    case's record (the plan outlives a fresh start and a plan build) and says
    a view was served, not which run read through it: the sentence speaks of
    the case's analysis, never of one run or of every read."""
    try:
        sectors = [int(o) // 512 for o in (served if isinstance(served, list) else [])]
    except (TypeError, ValueError):
        sectors = []
    if not sectors:
        return []
    where = (f"NTFS boot sector at sector {sectors[0]} lacks" if len(sectors) == 1
             else f"NTFS boot sectors at sectors {', '.join(str(s) for s in sectors)} lack")
    return [f"- `{base}`: its {where} the 0x55AA end marker (bytes 510-511), and the Sleuth Kit opens no "
            "file system there on the image as it is; in the analysis of this case Atlas served its tools a "
            "read-only view that restores those two bytes per sector and nothing else. The image file was not "
            "written: its hash is that of the file as received."]

def _composed_part_lines(task: dict, fids, language: str, unaddressed: list[str]) -> list[str]:
    """The part lines under a composed answer: status and citations, never
    the binder's value (it can be wrong; the composer read the belief), the
    part ids printed so the sentences' part citations resolve, and one
    deterministic line per part the written answer did not address."""
    from core.report_i18n import t
    parts = [p for p in (task.get("parts") or []) if isinstance(p, dict)]
    if len(parts) < 2 and not any(p.get("status") == "limited" or p.get("bound_by") == "analyst" for p in parts):
        parts = []
    out: list[str] = []
    if parts:
        out += ["", f"*{t('answer_parts_heading', language)}:*", ""]
    for p in parts:
        st = p.get("status")
        pid = str(p.get("id") or "")
        text = _md_inline(str(p.get("text") or ""))
        if st == "answered":
            refs = _refs_of(fids, language).listed(p.get("claim_ids"))
            state = t("answer_part_linked" if p.get("bound_by") == "analyst" else "answer_part_answered", language)
            out.append(f"- {pid} {text}: {state}" + (f" ({', '.join(str(r) for r in refs)})" if refs else ""))
        elif st == "limited":
            lim = p.get("limitation") or {}
            out.append(f"- {pid} {text}: {t('answer_part_limited', language)} — {lim.get('basis', '')}: "
                       f"{_md_inline(str(lim.get('reason') or ''))}")
        else:
            out.append(f"- {pid} {text}: {t('answer_part_open', language)}")
    by_id = {str(p.get("id") or "").lower(): p for p in (task.get("parts") or []) if isinstance(p, dict)}
    omitted = [by_id[pid] for pid in unaddressed if pid in by_id]
    if omitted:
        if not parts:
            out += [""]
        for p in omitted:
            out.append(f"- {p.get('id')} {_md_inline(str(p.get('text') or ''))}: {t('answer_part_unaddressed', language)}")
    if out:
        out.append("")
    return out


def _composed_text_lines(composed: dict, fids, language: str) -> str:
    """The composed sentences with their citation groups as the report prints
    them: belief ids become the report's names for them (_Refs: a claim
    folded under its conclusion prints the conclusion's id, a superseded one
    its successor's, each number once; a group whose every belief is retired
    names them with their retire word), part ids stay, a part-only group
    reads as the analyst's note, a none group as not established. A group
    none of whose ids prints reads as not established, never as "[]"."""
    from core.answer_synthesis import sheet_id_kind
    from core.report_i18n import t
    refs = _refs_of(fids, language)
    pieces = []
    for s in composed["sentences"]:
        body = str(s["text"]).rstrip()
        end = body[-1] if body and body[-1] in ".!?" else "."
        if body and body[-1] in ".!?":
            body = body[:-1].rstrip()
        if s["none"]:
            cite = f"[{t('answer_none_cite', language)}]"
        else:
            # Beliefs are picked by their own id form, every sheet line by
            # its kind (SHEET_ID_FORMS): an id of neither prints nowhere.
            kinds = {c: sheet_id_kind(c) for c in s["ids"]}
            beliefs = [c for c in s["ids"] if _COMPOSE_ID_RE.fullmatch(c)]
            parts = [c for c in s["ids"] if kinds[c] == "part"]
            # A work order read prints as its item; a VALUES, WINDOW or
            # VIEW line as what it comes from.
            others = [f"#{c[1:]}" for c in s["ids"] if kinds[c] == "read"]
            others += [t(f"answer_{kind}_cite", language) for kind in ("value", "window", "view")
                       if kind in kinds.values()]
            named = refs.listed(beliefs)
            if named:
                cite = "[" + ", ".join(parts + others + named) + "]"
            elif parts:
                cite = f"[{t('answer_part_cite', language)}, {', '.join(parts + others)}]"
            elif others:
                cite = "[" + ", ".join(others) + "]"
            else:
                cite = f"[{t('answer_none_cite', language)}]"
        body = refs.in_text(body)
        pieces.append(f"{_md_inline(body)} {cite}{end}")
    return " ".join(pieces)


_COMPOSE_ID_RE = BELIEF_ID_RE       # one pattern for a belief id (core.tier_words)


def _limited_by(by: str, shown: Iterable[str], fids, language: str) -> str:
    """The pill's suffix naming the finding its tier comes from: only when
    that belief has an F-id and it is none of the F-ids the text beside the
    pill already shows (a basis folded under its conclusion carries the
    conclusion's F-id; a belief with no F-id is never named by a raw id)."""
    from core.report_i18n import t
    refs = _refs_of(fids, language)
    fid = refs.standing(by) if by else ""
    if not fid or fid in {refs.label(c) for c in shown}:
        return ""
    return ", " + t("tier_limited_by", language).format(fid=fid)


def _wording_line(words: Iterable[str], tier: str, language: str) -> str:
    """The line under a printed text that asserts a scale word above the
    tier recorded beside it (core.tier_words.above): the words and the
    tier, so the reader takes the tier and not the word. "" for no word."""
    from core.report_i18n import t
    said = ", ".join(f'"{w}"' for w in dict.fromkeys(words))
    return f"*{t('tier_wording', language).format(words=said, tier=tier)}*" if said else ""


def _answers_section(root: Path, findings: list[dict[str, Any]], language: str,
                     narratives: dict[str, dict[str, str]] | None = None, *,
                     compose: bool = True, answers_stats: dict | None = None,
                     refs: "_Refs | None" = None) -> list[str]:
    """Answers to the investigation questions, from the beliefs linked to
    each — the same projection the dashboard's Questions tab shows. With
    ATLAS_ANSWER_COMPOSE on the text is the composed answer (core.answer_synthesis
    .compose_answer): the questions of one assembly are composed by a pool of
    workers sharing one breaker, taken in question order; a fallback prints
    the scaffold under a marker. ``compose=False`` makes no call: cached
    composed answers are used, else the scaffold (the prose pass is skipped
    on that path too)."""
    from core.report_i18n import t
    lines: list[str] = []
    try:
        from core.answer_synthesis import answer_for_task
        from core.claim_graph import load_graph
        from core.investigation_tasks import list_tasks, tasks_path
        if tasks_path(root).is_file():
            tasks = [x for x in list_tasks(root) if x.get("status") != "dropped"]
            for task in tasks:
                # A host-wide question carries its depth per host beside the
                # answer, read live (core.evidence_depth), never stored.
                try:
                    from core.evidence_depth import report_words, task_depth
                    task["_depth"] = task_depth(root, task, report_words(language))[1]
                except Exception:  # noqa: BLE001
                    task["_depth"] = ""
        else:
            # The store is written when a run starts; a report rendered
            # before that (or for a case that never ran) still owes the
            # reader the questions CASE.md asked.
            from core.investigation_tasks import parse_case_requests, read_case_markdown
            tasks = [{"id": f"task-{i:04d}", "text": q, "status": "open",
                      "related_claim_ids": []}
                     for i, q in enumerate(parse_case_requests(read_case_markdown(root)), 1)]
        graph = load_graph(root)
    except Exception:  # noqa: BLE001
        return [t("no_questions", language), ""]
    if not tasks:
        return [t("no_questions", language), ""]
    fid_of = {f.get("id"): f.get("finding_id") for f in findings}
    summaries = {nid: (narratives or {}).get(str(fid), {}).get("summary", "")
                 for nid, fid in fid_of.items() if fid}
    # An answer is case-level: every belief it names goes through the one
    # resolver, whichever findings this document prints.
    refs = refs or _Refs(root, findings, language)
    from core.answer_synthesis import competing_questions, compose_on
    questions = competing_questions(tasks)
    composing = compose_on()
    composed_by_task: dict[str, dict] = {}
    if composing:
        composed_by_task = _compose_all(root, tasks, graph, questions, language, allow_calls=compose)
        if answers_stats is not None:
            outcomes = [c.get("outcome") for c in composed_by_task.values()]
            answers_stats.update({
                "composed": outcomes.count("composed"), "cached": outcomes.count("cached"),
                "fallback": outcomes.count("fallback"),
                "fallback_reasons": sorted({str(c.get("reason") or "") for c in composed_by_task.values()
                                            if c.get("outcome") == "fallback"}),
                # Which question each fallback is, with its reason: the run's
                # label reads it (core.investigation_exit.fallback_answers).
                # An answer is case-level in every assembly, so the record is
                # the case's whichever deliverable wrote it.
                "fallback_tasks": {tid: str(c.get("reason") or "") for tid, c in composed_by_task.items()
                                   if c.get("outcome") == "fallback"},
                # Those the provider's side ended (compose_answer's
                # ``uncomposed``): disclosed, never decisive.
                "fallback_uncomposed": sorted(tid for tid, c in composed_by_task.items()
                                              if c.get("outcome") == "fallback" and c.get("uncomposed")),
            })
    for i, task in enumerate(tasks, start=1):
        text = (task.get("text") or "").strip()
        if text.lower().startswith("[derived]"):
            text = text[len("[derived]"):].strip()
        ans = answer_for_task(task, graph, summaries, language=language, questions=questions)
        composed = composed_by_task.get(str(task.get("id") or "")) if composing else None
        if composed and composed.get("outcome") in ("composed", "cached"):
            lines.extend(_composed_answer_lines(i, text, task, ans, composed, refs, language))
            continue
        if ans.get("has_answer") and compose and not composing:
            from core.answer_synthesis import synthesize_answer_text
            ans["text"] = synthesize_answer_text(
                root, task.get("id") or f"task-{i:04d}", text, ans, language=language)
        # A composition that fell back prints the scaffold text with one marker
        # line under it, the way the narrative sections mark their stubs.
        fallback = bool(composed and composed.get("outcome") == "fallback" and ans.get("has_answer"))
        conf = ""
        if ans.get("confidence"):
            conf = (f" [{ans['confidence']}" + _limited_by(
                str(ans.get("confidence_by") or ""), ans.get("lead_ids") or [], refs, language) + "]")
        lines.append(f"### Q{i} · {_md_inline(text)}{conf}")
        lines.append("")
        if ans["has_answer"]:
            lines.append(_md_inline(ans["text"]))
            # A text the conclusions lead is held to the pill whole; a lead a
            # finding writes to the lower of the pill and that finding's tier
            # (hold_tier, named by its F-id when below the pill); a later
            # point carries its own finding's tier, under Detailed Findings.
            held = str(ans.get("hold_tier") or ans.get("confidence") or "")
            worded = _wording_line(above(ans["text"] if ans.get("conclusion_lead") else str(ans.get("lead") or ""),
                                         held),
                                   held + _limited_by(str(ans.get("hold_by") or ""), [], refs, language), language)
            if worded:
                lines += ["", worded]
            if fallback:
                lines.append("")
                lines.append(f"*{t('answer_fallback', language)}*")
            lines.extend(_part_lines(task, refs, language, value=not composing))
            if task.get("_depth"):
                # The scaffold answer carries the depth as the composed one does.
                lines += ["", f"*{t('answer_depth', language)}: {_md_inline(str(task['_depth']))}*"]
            if ans.get("shape_gap"):
                lines.append("")
                lines.append(f"*{t('shape_' + ans['shape_gap'], language)}*")
            if ans.get("overview"):
                lines.append("")
                lines.append(f"*{t('overview_answer', language)}*")
            elif ans.get("by_relevance"):
                lines.append("")
                lines.append(f"*{t('relevance_answer', language)}*")
            # A belief retired since it was linked supports nothing.
            fids = refs.listed((n.get("id") for n in ans["supporting"]), retired=False)
            if fids:
                lines.append("")
                lines.append(f"{t('supported_by', language)} " + " · ".join(fids))
        else:
            lines.append(f"*{t('not_answered', language)}*")
        lines.append("")
    return lines


def printed_findings(case_dir: str | os.PathLike, scope: str = "case",
                     host: str = "") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(findings, open questions) of a deliverable: the beliefs Detailed
    Findings prints, in its order (_in_report_order), each with the hosts
    it is about, and those read under Evidence Gaps. One
    selection for the assembler and for whoever asks the model for the
    narratives (core.report_projection._narrative_units), so a narrative
    is asked for, and counted as missing, only where one is printed."""
    from core.finding_index import nodes_for_report
    root = Path(case_dir)
    findings = nodes_for_report(root, scope="host" if (scope or "").lower() == "host" else "case",
                                host=(host or "").strip())
    # A belief that says "this cannot be determined" is an open question,
    # not a finding — it reads under Evidence Gaps, where a reader expects
    # it, instead of as a numbered finding that says it is unconfirmed.
    open_questions = [f for f in findings if _is_open_question_claim(f)]
    findings = [f for f in findings if not _is_open_question_claim(f)]
    findings = _fill_hosts(root, findings)
    known = _case_hosts(root)
    _set_report_hosts(root, findings, known)
    return _in_report_order(_fold_twins(findings, known)), open_questions


def _narrative_gaps(manifest: dict[str, Any], findings: list[dict[str, Any]], scope: str,
                    host: str, narratives: dict[str, dict[str, str]],
                    stale: Iterable[str] = ()) -> dict[str, Any]:
    """What the model did not write of this deliverable, from what the
    section generator left on the manifest (``unwritten``): the printed
    findings without a narrative (``of`` = the findings printed) and the
    narrative sections not written, each with why and the detail. The
    record names the deliverable: every assembly overwrites it.

    A section stored for another deliverable (an assembly over the store a
    host's projection left) was not asked for this one: every finding its
    ``unwritten`` names (the stored text is the stub for it, which parses
    as written) and every printed finding the stored prose holds no
    narrative for is ``not_asked``, and so is a section stored as the stub. So is a
    finding in ``stale`` (_drop_stale_narratives: its block was written
    for another statement), unless the manifest says more of it; its gap
    is marked ``stale``, since no later write asks for it again
    (narrative_gap_note leaves it out)."""
    secs = manifest.get("sections") or {}
    scope = (scope or "case").lower()

    def _other(sid: str) -> str:
        sec = secs.get(sid) or {}
        s, h = str(sec.get("report_scope") or "").lower(), str(sec.get("report_host") or "")
        if not s or (s, h.lower()) == (scope, (host or "").lower()):   # never generated: no claim
            return ""
        return f"the stored narratives were written for the {'report of host ' + h if s == 'host' and h else s + ' report'}"

    def _left(sid: str) -> dict:
        left = (secs.get(sid) or {}).get("unwritten")
        if not isinstance(left, dict):
            return {}
        other = _other(sid)
        return {k: {"why": "not_asked", "detail": other} for k in left} if other else left

    printed = [str(f.get("finding_id") or "") for f in findings]
    detailed = _left("detailed_findings")
    if _other("detailed_findings"):
        detailed = {**detailed, **{fid: {"why": "not_asked", "detail": _other("detailed_findings")} for fid in printed
                    if not ((narratives.get(fid) or {}).get("summary") or (narratives.get(fid) or {}).get("assessment"))}}
    detailed = {**{fid: {"why": "not_asked", "detail": "the stored narrative was written for another statement",
                         "stale": True} for fid in stale}, **detailed}
    return {"scope": scope, "host": host, "of": len(printed),
            "unwritten": {fid: detailed[fid] for fid in printed if isinstance(detailed.get(fid), dict)},
            "sections": {sid: _left(sid)["*"] for sid in ("exec_summary", "gaps")
                         if isinstance(_left(sid).get("*"), dict)}}


def _narrative_gap_line(gaps: dict[str, Any], section_id: str, language: str) -> list[str]:
    """The line under a section head that says the model did not write it,
    or not for every finding, and what is printed instead: the class of
    why in the report's language, never the provider's or a failure's own
    text. [] when the section was written."""
    from core.report_i18n import t
    from core.report_projection import NARRATIVE_WHYS

    def _why(gap: dict) -> str:
        why = str(gap.get("why") or "")
        return t(f"narr_why_{why if why in NARRATIVE_WHYS else 'not_completed'}", language)

    if section_id != "detailed_findings":
        gap = (gaps.get("sections") or {}).get(section_id)
        return [f"*{t('narr_section_unwritten', language).format(why=_why(gap))}*", ""] if gap else []
    unwritten = gaps.get("unwritten") or {}
    if not unwritten:
        return []
    groups: dict[str, list[str]] = {}
    for fid, gap in unwritten.items():
        groups.setdefault(_why(gap), []).append(fid)
    if len(unwritten) == gaps.get("of") and len(groups) == 1:
        return [f"*{t('narr_findings_all_unwritten', language).format(m=gaps.get('of'), why=next(iter(groups)))}*", ""]
    return ["*" + t("narr_findings_unwritten", language).format(
        n=len(unwritten), m=gaps.get("of"),
        groups="; ".join(f"{', '.join(fids)}: {why}" for why, fids in groups.items())) + "*", ""]


def _write_answers_stats(root: Path, stats: dict[str, Any], narratives: dict[str, Any] | None = None) -> None:
    """The assembly's answer counts (composed, cached, fallback with its
    reasons, and when) beside the report in the projection state, so the
    run status record, the dashboard and the audit see them without the
    trace and know which assembly they describe. With them, written by
    every assembly that passes it (a case with no question has no counts),
    ``narratives``: what the model did not write of the deliverable
    assembled (_narrative_gaps). Best effort."""
    if not stats and narratives is None:
        return
    if narratives is not None:
        stats = {**stats, "narratives": narratives}
    try:
        import json as _json
        from datetime import datetime, timezone
        from core.report_projection import projection_dir
        path = projection_dir(root) / "answers.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {**stats, "assembled_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        path.write_text(_json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass


def compose_at_stop(case_dir: str | os.PathLike) -> dict[str, Any]:
    """The answers a stopped run owes, composed before its report: the
    composer for every question (one call each, as the close-out makes;
    a question with no current belief makes none), its results cached, so
    the report written next reads them. Returns the outcome counts and
    whether the composer could be reached at all."""
    root = Path(case_dir)
    from core.answer_synthesis import competing_questions, compose_on
    from core.claim_graph import load_graph
    from core.investigation_tasks import list_tasks, tasks_path
    if not compose_on() or not tasks_path(root).is_file():
        return {"questions": 0, "outcomes": {}, "reached": True}
    try:
        from core.case_config import get_report_language
        language = get_report_language(root)
    except Exception:  # noqa: BLE001
        language = "en"
    tasks = [x for x in list_tasks(root) if x.get("status") != "dropped"]
    composed = _compose_all(root, tasks, load_graph(root), competing_questions(tasks), language, allow_calls=True)
    outcomes: dict[str, int] = {}
    for res in composed.values():
        outcomes[str(res.get("outcome") or "none")] = outcomes.get(str(res.get("outcome") or "none"), 0) + 1
    # A fallback is an answer the composer did not give: it prints as a
    # projection. A question with no current belief ("none") needs no call.
    from core.report_projection import HURRY
    return {"questions": len(tasks), "outcomes": outcomes, "reached": not outcomes.get("fallback"),
            "hurried": HURRY.is_set()}


def _compose_all(root: Path, tasks: list[dict], graph: dict, questions: list[str], language: str, *,
                 allow_calls: bool) -> dict[str, dict]:
    """compose_answer for every question of one assembly: a pool of
    COMPOSE_WORKERS threads sharing one breaker when calls are allowed (one
    client per worker thread), the lexicon built once, results by task id.
    Without calls every question reads its cache or falls back, in order."""
    import time
    from concurrent.futures import ThreadPoolExecutor
    from core.answer_synthesis import (COMPOSE_WORKERS, ComposeBreaker, case_name_lexicon, compose_answer,
                                       trace_composed)
    lexicon = case_name_lexicon(graph) if allow_calls else frozenset()
    breaker = ComposeBreaker()

    def one(task: dict) -> tuple[str, dict]:
        t0 = time.monotonic()
        try:
            res = compose_answer(root, task, graph, questions, language=language, allow_calls=allow_calls,
                                 breaker=breaker, lexicon=lexicon)
        except Exception as exc:  # noqa: BLE001 - a question never costs the section
            res = {"outcome": "fallback", "reason": f"error: {type(exc).__name__}", "sheet": {}, "sentences": [],
                   "uncomposed": True}
        trace_composed(res, time.monotonic() - t0)
        return str(task.get("id") or ""), res

    if not allow_calls or len(tasks) <= 1:
        return dict(one(t) for t in tasks)
    with ThreadPoolExecutor(max_workers=COMPOSE_WORKERS, thread_name_prefix="atlas-compose") as pool:
        return dict(pool.map(one, tasks))


def _composed_answer_lines(i: int, text: str, task: dict, ans: dict, composed: dict, fids,
                           language: str) -> list[str]:
    """One composed answer as the report prints it (3.9 of the design): the
    heading with the lowest tier among the lead's cited beliefs and the
    question's verdict conclusions (lead_limit) and the open state for a
    task never closed, the sentences with their citations, the
    part lines without values, the relevance or overview note, Supported-by
    with the cited beliefs first, then the analyst's other links, and the
    also-cited line for a closed task's unlinked citations."""
    from core.report_i18n import t
    sheet = composed.get("sheet") or {}
    tier = composed.get("lead_tier")
    closed = str(task.get("status") or "") in ("answered", "partial", "blocked_missing_evidence")
    pill = (tier or "").upper()
    if pill:
        lead = (composed.get("sentences") or [{}])[0]
        pill += _limited_by(str(composed.get("lead_by") or ""), lead.get("ids") or [], fids, language)
    if not closed and not sheet.get("overview"):
        pill = (pill + " · " if pill else "") + t("answer_open_state", language)
    lines = [f"### Q{i} · {_md_inline(text)}" + (f" [{pill}]" if pill else ""), ""]
    lines.append(_composed_text_lines(composed, fids, language))
    # A sentence still worded above its beliefs after the repair round, as
    # the graph stands now (compose_answer's tier_words): one line a tier.
    worded: dict[str, list[str]] = {}
    for d in composed.get("tier_words") or []:
        worded.setdefault(str(d.get("tier") or ""), []).extend(d.get("words") or [])
    for wtier, words in worded.items():
        lines += ["", _wording_line(words, wtier, language)]
    lines.extend(_composed_part_lines(task, fids, language, list(composed.get("parts_unaddressed") or [])))
    if task.get("_depth"):
        lines += ["", f"*{t('answer_depth', language)}: {_md_inline(str(task['_depth']))}*"]
    if not sheet.get("overview"):
        from core.answer_synthesis import answer_shape_gap
        gap = answer_shape_gap(text, [str(s.get("text") or "") for s in composed.get("sentences") or []
                                      if not s.get("none")], language)
        if gap:
            lines += ["", f"*{t('shape_' + gap, language)}*"]
    if sheet.get("overview"):
        lines += ["", f"*{t('overview_answer', language)}*"]
    elif not closed:
        lines += ["", f"*{t('relevance_answer', language)}*"]
    cited: list[str] = []
    for s in composed.get("sentences") or []:
        for c in s.get("ids") or []:
            # Only a belief is a finding; every other id is a sheet line.
            if _COMPOSE_ID_RE.fullmatch(c) and c not in cited:
                cited.append(c)
    # In link order; the store keeps a superseded id beside its successor
    # (core.investigation_tasks.carry_links_on_supersede), and the lists
    # below print each finding once and no belief that is gone.
    attached = [str(c) for c, how in sheet.get("beliefs") or [] if str(how).startswith("linked")]
    attached += [str(c) for c in sheet.get("linked_dropped") or []]
    if closed:
        attached += [str(c) for c in (task.get("related_claim_ids") or [])]
        for p in task.get("parts") or []:
            if isinstance(p, dict) and p.get("closed_by") == "analyst":
                attached += [str(c) for c in (p.get("claim_ids") or [])]
    refs = _refs_of(fids, language)
    supported = refs.listed([*cited, *(c for c in dict.fromkeys(attached) if c not in cited)], retired=False)
    if supported:
        lines += ["", f"{t('supported_by', language)} " + " · ".join(supported)]
    if closed:
        linked = set(refs.listed(attached, retired=False))
        also = [x for x in refs.listed((c for c in cited if c not in attached), retired=False)
                if x not in linked]
        if also:
            lines.append(f"{t('answer_also_cited', language)} " + " · ".join(also))
    lines.append("")
    return lines


def _sighted_indicator_lines(cat: dict[str, Any], language: str, report_scope: str,
                             report_host: str, refs: "_Refs | None" = None) -> list[str]:
    """The report's Indicators section under the sighted catalogue: the
    block rows inline with where each was seen (a host report lists the rows
    seen on that host), then one line counting the hunt, scope, review,
    role-not-stated and context rows."""
    from core.ioc_catalog import _seen_cell, sighted_lists
    from core.report_i18n import t
    lists = sighted_lists(cat)
    seen = lists["seen"]
    block = [r for r in seen if "block" in (r.get("use") or [])]
    disputed = lists["disputed"]
    if (report_scope or "") == "host" and report_host:
        here = report_host.lower()
        block = [r for r in block if any(str(x.get("host") or "").lower() == here
                                         for x in r.get("sightings") or [])]
        disputed = [r for r in disputed if here in {str(h or "").lower() for h in r.get("hosts") or []}
                    or any(str(x.get("host") or "").lower() == here for x in r.get("sightings") or [])]
    out: list[str] = []
    if block:
        out += [t("ind_block_head", language), "",
                f"| {t('ind_col_value', language)} | {t('ind_col_type', language)} | "
                f"{t('ind_col_seen', language)} | {t('ind_col_finding', language)} |", "|---|---|---|---|"]
        for r in block:
            out.append("| " + " | ".join(str(c).replace("|", "\\|") for c in (
                r.get("value"), r.get("category"), _seen_cell(r),
                ", ".join(refs.listed(r.get("claim_ids")) if refs else r.get("claim_ids") or []))) + " |")
        out.append("")
    else:
        out.append(t("ind_block_none", language))
    review, named = lists["review_typed"], lists["named"]
    context = cat.get("context") or []
    brief = sum(1 for r in context if "brief" in (r.get("named_by") or []))
    marked = sum(1 for r in seen if r.get("mark"))
    out.append(t("ind_sighted_counts", language).format(
        hunt=sum(1 for r in seen if "hunt" in (r.get("use") or [])),
        scope=len(lists["scope"]),
        review=len(review), named=len(named), context=len(context),
        brief=t("ind_sighted_brief", language).format(n=brief) if brief else "", marked=marked))
    if disputed:
        # A value whose side the findings dispute is on no block list: the
        # report names it, so its absence from the table above is read. Each
        # finding prints as the report numbers it; one with no printable
        # form leaves its side alone, as the table drops such an id.
        def who(claim: str, side: str) -> str:
            label = (refs.listed([claim]) if refs else [claim]) or [""]
            return f"{label[0]} {side}".strip()
        out.append(t("ind_disputed", language).format(values=", ".join(
            f"{r.get('value')} ({', '.join(who(*d) for d in r.get('dispute') or [])})"
            for r in disputed)))
    return out


def _fill_hosts(root: Path, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Beliefs recorded without a host get it from their own statement."""
    try:
        from core.claim_graph import infer_host_from_text
    except Exception:  # noqa: BLE001
        return findings
    for f in findings:
        if not (f.get("host") or "").strip():
            host, mentioned = infer_host_from_text(root, f.get("statement") or "")
            if host:
                f["host"] = host
            elif len(mentioned) > 1:
                f["scope"] = "estate"
    return findings


def _fold_twins(findings: list[dict[str, Any]], known=None) -> list[dict[str, Any]]:
    """One finding, once — a graph written before anchor-merging existed
    can still hold the same event twice; the report shows the stronger
    and notes the other id. Host by core.claim_graph._hosts_meet, ``known``
    the case's labels."""
    try:
        from core.claim_graph import (
            _hosts_meet,
            _merge_call_hosts,
            _merge_counted_hosts,
            anchors_agree,
            statement_anchor_kinds,
        )
    except Exception:  # noqa: BLE001
        return findings
    rank = {"UNCONFIRMED": 0, "SUSPECTED": 1, "LIKELY": 2, "CONFIRMED": 3}
    kept: list[dict[str, Any]] = []
    for f in findings:
        mine = statement_anchor_kinds(f.get("statement") or "")
        twin = None
        if len(mine) >= 2:
            for k in kept:
                if f.get("refines") == k.get("id") or k.get("refines") == f.get("id"):
                    continue   # a linked refinement is reported beside its base
                if _hosts_meet(f, k, known) and anchors_agree(
                        mine, statement_anchor_kinds(k.get("statement") or "")):
                    twin = k
                    break
        if twin is None:
            kept.append(f)
            continue
        weaker, stronger = sorted(
            (twin, f), key=lambda x: rank.get(str(x.get("confidence")).upper(), 0))
        if stronger is f:
            kept[kept.index(twin)] = f
        stronger.setdefault("also_recorded_as", []).append(
            str(weaker.get("finding_id") or weaker.get("id")))
        if weaker.get("replaces"):
            stronger["replaces"] = list(dict.fromkeys([*(stronger.get("replaces") or []), *weaker["replaces"]]))
        # the weaker twin's lineage still belongs to the finding
        stronger["input_call_ids"] = list(dict.fromkeys(
            list(stronger.get("input_call_ids") or []) +
            list(weaker.get("input_call_ids") or [])))
        _merge_call_hosts(stronger, weaker.get("call_hosts"))
        _merge_counted_hosts(stronger, weaker.get("counted_hosts"))
        if "report_hosts" in stronger or "report_hosts" in weaker:
            hosts = _hosts_of(stronger)
            for h in _hosts_of(weaker):
                _add_host(hosts, h)
            stronger["report_hosts"] = hosts
    return kept


def _add_host(names: list[str], name: object) -> None:
    """``name`` put on the list unless it holds that machine already
    (core.claim_graph.same_host: a short written form is its host)."""
    from core.claim_graph import same_host
    name = str(name or "").strip()
    if name and not any(n.casefold() == name.casefold() or same_host(n, name) for n in names):
        names.append(name)


def _set_report_hosts(root: Path, findings: list[dict[str, Any]], known: list[str]) -> None:
    """``report_hosts`` on each finding: the hosts it is about, own host
    first, spelled as the case writes them. The set is
    core.claim_graph.belief_hosts over the finding as it stands here (so
    the host _fill_hosts read from its statement counts): its own host,
    the one host of each cited read, and for a conclusion the hosts of the
    current beliefs it rests on. The stored ``host`` is one string, for a
    conclusion that of its first basis; a finding drawn from three hosts
    is about three. Read when the report is built, never stored: a basis
    that is superseded later takes its host with it. No graph: no key, and
    every reader falls back to the stored host (_hosts_of)."""
    try:
        from core.claim_graph import _norm_text, belief_hosts, load_graph
        graph = load_graph(root)
    except Exception:  # noqa: BLE001
        return
    written: dict[str, str] = {}
    for n in [*findings, *(graph.get("nodes") or {}).values()]:
        h = str(n.get("host") or "").strip() if isinstance(n, dict) else ""
        if h:
            written.setdefault(_norm_text(h), h)
    for k in known:
        written.setdefault(_norm_text(str(k)), str(k))
    for f in findings:
        names: list[str] = []
        own = str(f.get("host") or "").strip()
        # The own host too through ``written``: one machine is spelled
        # one way in the whole report, the first spelling met.
        _add_host(names, written.get(_norm_text(own), own))
        for h in sorted(belief_hosts(f, graph, known or None)):
            _add_host(names, written.get(h, h))
        f["report_hosts"] = names


def _in_report_order(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The one order a report lists its findings in (contents, Key
    Findings, Detailed Findings): the conclusions first, by number; then
    the single findings by the first date and time each statement gives
    (_WHEN_RE's groups, what the When column shows), those that give none
    last, by number; equal times by number too. The number alone is the
    order of recording, which a reader cannot use."""
    def key(f: dict[str, Any]) -> tuple:
        num = re.search(r"\d+", str(f.get("finding_id") or ""))
        num = int(num.group(0)) if num else 10 ** 9
        if f.get("kind") == "conclusion":
            return (0, "", "", num)
        m = _WHEN_RE.search(f.get("statement") or "")
        return (1, m.group(1), m.group(2) or "", num) if m else (2, "", "", num)
    return sorted(findings, key=key)


def _host_cell(f: dict[str, Any], language: str) -> str:
    """The Host cell of a Key Findings row: the hosts the finding is about.
    Up to three names (what the column holds beside a title without
    wrapping to a paragraph), above that their count, the names being
    listed under the finding's heading; with none, the scope word of a
    finding recorded for the whole estate, else a dash."""
    from core.report_i18n import t
    hosts = _hosts_of(f)
    if not hosts:
        return t("hosts_estate", language) if str(f.get("scope") or "").lower() == "estate" else "—"
    cell = ", ".join(hosts) if len(hosts) <= 3 else t("hosts_n", language).format(n=len(hosts))
    return cell.replace("|", "/")


def _case_hosts(root) -> list[str]:
    """The case's known hosts, [] when they cannot be read."""
    try:
        from core.forensic_citation import known_case_hosts
        return list(known_case_hosts(root))
    except Exception:  # noqa: BLE001
        return []


def _build_attack_timeline_rows(
    findings: list[dict[str, Any]],
    packs: dict[str, dict[str, Any]],
    *,
    max_rows: int = 120,
    max_rows_per_finding: int = 12,
    known_hosts: Iterable[str] = (),
    case_dir: Any = None,
    language: str = "en",
) -> list[dict[str, str]]:
    """Curated timeline rows from resolved evidence (not full master timeline).

    Keeps multiple artifact perspectives per finding (different sources /
    producers) instead of a single global type allow/deny list. Caps per
    finding so one noisy claim cannot crowd out the rest of the attack story.
    ``known_hosts``: the case's hosts beside the findings', so a record of a
    host no finding is about is still credited to that host. A line of the
    analyst's text no cited call holds (provenance analyst_note) keeps its
    row: its host is the claim's, never one read out of its words, and its
    source cell says what it is.

    Every cell is the event's own field. A record read as data (its
    ``record`` names its place) gives its time, host, account and short
    form; a timeline-store event its own; a line of text its text, a time
    only when it states one, the host of the call it came from, and no
    account. A host the event does not have is the finding's, marked
    "(finding)". One record is one row (its source and place), whichever
    findings cite it.
    """
    from core.evidence_noise import (
        envelope_rows,
        is_tool_metadata_text,
        is_weak_timeline_event_text,
        looks_like_evidence_gap_statement,
    )

    rows: list[dict[str, str]] = []
    case_hosts = sorted({str(f.get("host") or "") for f in findings if f.get("host")}
                        | {str(h) for h in known_hosts if h})
    for f in findings:
        nid = f.get("id") or ""
        fid = f.get("finding_id") or nid
        stmt = (f.get("statement") or "") + " " + (f.get("description") or "")
        if looks_like_evidence_gap_statement(stmt) and (
                (f.get("confidence") or "").upper() == "UNCONFIRMED"):
            continue
        pack = packs.get(nid) or {}
        events = pack.get("events") or []
        mode = pack.get("selection_mode") or ""
        if mode == "correlated":
            continue
        # The claim's own host, else the one host its cited calls read
        # (core.claim_graph.claim_hosts), else none: a record of no named
        # host is not filed under a host the claim was never about.
        claim_host = (f.get("host") or "").strip()
        if not claim_host:
            from core.claim_graph import claim_hosts
            _read = claim_hosts(f, case_hosts)
            _one = next(iter(_read)) if len(_read) == 1 else ""
            claim_host = next((h for h in case_hosts if h.casefold() == _one), _one) if _one else ""
        per_finding: list[dict[str, str]] = []
        producer_counts: dict[str, int] = {}
        # The attack timeline is the story told to the exact minute: once a
        # finding has a record that shares an identifier or a timestamp with
        # it (relevance ≥ 3), rows that merely fall on the same day and
        # mention the same domain are not part of that story.
        best = max((int(ev.get("relevance") or 0)
                    for ev in events if isinstance(ev, dict)), default=0)
        floor = 3 if best >= 3 else (1 if best >= 1 else 0)
        for ev in events:
            if not isinstance(ev, dict):
                continue
            prov = ev.get("provenance") or "direct"
            if prov == "correlated":
                continue
            if int(ev.get("relevance") or 0) < floor:
                continue
            text = ev.get("text") or ""
            if is_tool_metadata_text(text) or is_weak_timeline_event_text(text):
                continue
            if envelope_rows(text) is not None:
                # Atlas's own result envelope is no event: its first date is
                # as often a tool's start time as a record's, and the
                # resolver already cites the rows inside it.
                continue
            typed = bool(ev.get("record"))
            # "++++ r/r 1234-128-4:" is not a time and a CSV header is not
            # an event; both reached the attack timeline as rows. A record
            # states its time in its time column or not at all; a line of
            # text states it in its words.
            ts = _valid_timestamp(ev.get("timestamp") or "") or ("" if typed else _valid_timestamp(text))
            # The record's host (its source path, then its own host field:
            # core.forensic_citation.record_host without its text), else the
            # claim's, marked as the finding's: a record of one host cited
            # by a finding about another is that host's row, and a row no
            # record places is not passed off as placed. Only a line of the
            # analyst's text that a cited call was found to hold is placed
            # by the host its words name: that host was checked against
            # the call (core.evidence_resolver._prose_call).
            from core.forensic_citation import ANALYST_NOTE, record_host
            note = prov == ANALYST_NOTE
            held_line = (ev.get("source") or "") == "supporting_evidence"
            own = "" if note else record_host(ev if held_line else {**ev, "text": ""}, case_hosts, case_dir).strip()
            user = "" if note else str(ev.get("user") or "").strip()
            try:
                # A line of an EvtxECmd CSV (a search hit over the export)
                # is that exporter's row: its account and computer are read
                # by the exporter's published shape, validated.
                from core.forensic_citation import evtxecmd_fields, host_mentioned
                cols = {} if typed or note else evtxecmd_fields(text)
                if cols:
                    if cols.get("user") and not user:
                        user = cols["user"]
                    if cols.get("computer"):
                        own = next((h for h in case_hosts if host_mentioned(h, cols["computer"])), "") or own
            except Exception:  # noqa: BLE001
                pass
            if claim_host and not own:
                from core.report_i18n import t as _t
                own = f"{claim_host} ({_t('host_of_finding', language)})"
            host = own
            if not ts or _looks_like_header(text):
                continue
            ref = (ev.get("record_ref") or "").strip()
            line = ev.get("line")
            src = (ev.get("source") or "").strip()
            source_file = ""
            if ref and ("/" in ref or "\\" in ref):
                source_file = ref.split(":")[0]
            elif src and ("/" in src or src.endswith(
                    (".csv", ".tsv", ".evtx", ".json", ".log", ".txt"))):
                source_file = src
            elif src and not src.startswith("evidence_index"):
                source_file = src
            provenance = ""
            if note:
                from core.report_i18n import t as _t
                provenance = _t(ANALYST_NOTE, language)
            elif source_file or line is not None or ref:
                bits = []
                if source_file:
                    bits.append(
                        Path(source_file).name
                        if "/" in source_file or "\\" in source_file
                        else source_file)
                if line is not None:
                    bits.append(f"L{line}")
                if ref:
                    bits.append(ref[:80])
                provenance = " · ".join(bits)
            elif src.startswith("evidence_index") and line is not None:
                provenance = f"{src} · L{line}"
            # Producer diversity: keep up to 3 rows per distinct source file
            producer = (
                Path(source_file).name if source_file else ""
            ) or (src[:60] if src else "") or _short_event_label(ev)[:40]
            if producer_counts.get(producer, 0) >= 3:
                continue
            producer_counts[producer] = producer_counts.get(producer, 0) + 1
            per_finding.append({
                "timestamp": ts or "—",
                "host": host or "—",
                "user": user or "—",
                "event": _short_event_label(ev).replace("|", "/"),
                "finding": fid,
                "provenance": provenance.replace("|", "/"),
                "sort_key": ts or "",
                "direct": "1",
                # One record is one row: its source and place. A line of
                # text has no place: the cells a reader sees tell two apart.
                "_record": f"{src}|{ev.get('record')}" if typed else "",
            })
            if len(per_finding) >= max_rows_per_finding:
                break
        rows.extend(per_finding)

    rows.sort(key=lambda r: (r["sort_key"], r["finding"]))
    merged: dict[str, dict[str, str]] = {}
    for r in rows:
        key = r.pop("_record") or f"{r['timestamp']}|{r['host']}|{r['event'][:40]}"
        if key in merged:
            have = merged[key]["finding"].split(", ")
            if r["finding"] not in have:
                merged[key]["finding"] = ", ".join(have + [r["finding"]])
            continue
        merged[key] = dict(r)
        if len(merged) >= max_rows:
            break
    return list(merged.values())


def _confidence_label(f: dict[str, Any], language: str) -> str:
    """A finding's confidence as the report shows it; a finding Atlas has put
    under review says so, so it is not read as a settled one."""
    conf = str(f.get("confidence") or "UNCONFIRMED")
    if f.get("status") == "needs_review":
        from core.report_i18n import t
        conf += f", {t('under_review', language)}"
    return conf


def _is_gap_only_finding(f: dict[str, Any]) -> bool:
    from core.evidence_noise import looks_like_evidence_gap_statement
    stmt = (f.get("statement") or "") + " " + (f.get("description") or "")
    return looks_like_evidence_gap_statement(stmt)


def attack_timeline_readiness(
    case_dir: str | os.PathLike,
    *,
    report_scope: str = "case",
    report_host: str = "",
) -> dict[str, Any]:
    """Whether a curated Attack Timeline can be built from resolved evidence.

    Returns ``ok`` True when an attack finding rests on something cited: a
    timeline row that is no analyst's note, a resolved record or file line
    without a time, or a call the analyst cited, Atlas located or an
    evidence item names that the trace holds (a call whose saved result
    holds no record of the claim, a status result, is still a cited call;
    the input_call_ids record_finding infers are not). OR when every finding is an evidence-gap/absence finding
    (no attack events expected). Findings whose only evidence is the
    analyst's own text, with neither a call nor a record locator behind
    it, cannot produce a report.
    """
    from core.evidence_resolver import resolve_nodes_evidence
    from core.finding_index import ensure_finding_ids, nodes_for_report
    from core.report_projection import bind_claims_to_sections

    root = Path(case_dir).resolve()
    scope = (report_scope or "case").lower()
    host = (report_host or "").strip()
    bind_kw: dict[str, str] = {}
    if scope == "host":
        bind_kw["scope"] = "host"
        if host:
            bind_kw["host"] = host
    bind_claims_to_sections(root, **bind_kw)
    ensure_finding_ids(root)
    findings = nodes_for_report(
        root,
        scope="host" if scope == "host" else "case",
        host=host,
    )
    packs = resolve_nodes_evidence(root, findings)
    rows = _build_attack_timeline_rows(findings, packs, known_hosts=_case_hosts(root), case_dir=root)
    findings_on_timeline = {r.get("finding") for r in rows}
    findings_without_direct = []
    findings_with_refs_but_no_rows = []
    findings_missing_timeline_row = []
    for f in findings:
        nid = f.get("id") or ""
        pack = packs.get(nid) or {}
        mode = pack.get("selection_mode") or ""
        events = pack.get("events") or []
        direct = [
            e for e in events
            if isinstance(e, dict) and (e.get("provenance") or "direct") != "correlated"
        ]
        fid = f.get("finding_id") or nid
        if _is_gap_only_finding(f):
            continue
        if mode == "correlated" or not direct:
            findings_without_direct.append(fid)
        elif fid not in findings_on_timeline:
            # Had resolved blobs but none survived timeline curation (banners
            # / weak text / missing timestamps).
            findings_with_refs_but_no_rows.append(fid)
            findings_missing_timeline_row.append(fid)
    attack_findings = [f for f in findings if not _is_gap_only_finding(f)]
    from core.forensic_citation import ANALYST_NOTE

    def cited(f: dict[str, Any]) -> bool:
        # A call the analyst cited, Atlas located or an evidence item names,
        # and the trace holds; never the input_call_ids record_finding
        # infers when the analyst cites none (lineage, not evidence).
        pack = packs.get(f.get("id") or "") or {}
        own = {str(c) for c in [*(f.get("analyst_call_ids") or []), *(f.get("located_call_ids") or [])]}
        own |= {str(e.get("call_id")) for e in f.get("evidence") or [] if isinstance(e, dict) and e.get("call_id")}
        return bool(own & {str(c) for c in pack.get("cited_calls") or []}) or any(
            isinstance(e, dict) and (e.get("provenance") or "direct") not in ("correlated", ANALYST_NOTE)
            for e in pack.get("events") or [] if pack.get("selection_mode") != "correlated")

    from core.report_i18n import t as _t
    note_label = _t(ANALYST_NOTE, "en")
    record_rows = [r for r in rows if r.get("provenance") != note_label]
    ok = bool(findings) and (not attack_findings or bool(record_rows) or any(cited(f) for f in attack_findings))
    # The timeline may hold rows of the analyst's text alone: then it is not
    # empty, and the error says what is missing.
    head = "No Attack Timeline row rests on a cited call" if rows else "Attack Timeline is empty"
    error = ""
    if not findings:
        error = (
            "No current findings in Current Investigation State — "
            "promote claims/conclusions before writing a report."
        )
    elif not ok and not findings_without_direct and not findings_with_refs_but_no_rows:
        error = (
            f"{head}: the attack findings rest on the "
            "analyst's own text alone; no cited call and no record locator "
            "stands behind them. Cite the call that printed the record "
            "(input_call_ids) or attach a record locator on the claims, then "
            "retry misc.write_projected_final_report. Affected findings: "
            f"{', '.join(str(f.get('finding_id') or f.get('id')) for f in attack_findings[:12])}."
        )
    elif not ok:
        if findings_without_direct and not findings_with_refs_but_no_rows:
            error = (
                f"{head}: attack findings lack resolvable "
                "evidence refs (record_ref / call_id / artifact+locator). "
                "Attach those on claims (not the record_finding call_id), "
                "then retry misc.write_projected_final_report. "
                f"Findings lacking direct evidence: "
                f"{', '.join(str(x) for x in findings_without_direct[:12])}."
            )
        else:
            error = (
                f"{head}: evidence refs resolved only to "
                "tool banners/metadata or non-event lines (e.g. a parser's "
                "version banner). Re-attach locators that quote the forensic row "
                "(EventID/line/quote), or point call_ids at the tool that "
                "emitted the real event — then retry. "
                f"Affected findings: "
                f"{', '.join(str(x) for x in (findings_with_refs_but_no_rows or findings_without_direct)[:12])}."
            )
    return {
        "ok": ok,
        "finding_count": len(findings),
        "timeline_row_count": len(rows),
        "findings_without_direct_evidence": findings_without_direct,
        "findings_resolved_but_not_timeline_shaped": findings_with_refs_but_no_rows,
        "findings_missing_timeline_row": findings_missing_timeline_row,
        "error": error,
    }


def assemble_client_report(
    case_dir: str | os.PathLike,
    *,
    report_scope: str = "case",
    report_host: str = "",
    compose: bool = True,
) -> str:
    """Build the full client Markdown report with deterministic structure.
    ``compose=False`` makes no model call for the answers (the no-model
    paths: the exit report, the deterministic fallback)."""
    from core.case_config import get_report_language
    from core.evidence_resolver import (
        format_evidence_markdown,
        resolve_nodes_evidence,
    )
    from core.finding_index import ensure_finding_ids
    from core.paths import detect_case_id
    from core.report_i18n import section_title, t
    from core.report_projection import bind_claims_to_sections

    root = Path(case_dir).resolve()
    from core.report_projection import prepare_report_inputs, report_inputs_at_render
    if report_inputs_at_render():
        # The next steps and the indicator files this report shows, prepared
        # here where every writer path assembles its report.
        prepare_report_inputs(root)
    language = get_report_language(root)
    case_id = detect_case_id(root) or root.name
    scope = (report_scope or "case").lower()
    host = (report_host or "").strip()

    # Ensure bindings + F-ids
    bind_kw: dict[str, str] = {}
    if scope == "host":
        bind_kw["scope"] = "host"
        if host:
            bind_kw["host"] = host
    bind_claims_to_sections(root, **bind_kw)
    ensure_finding_ids(root)
    findings, open_questions = printed_findings(root, scope, host)
    # The one resolver of the references this document prints (_Refs): its
    # findings and the open questions listed under the gaps are what it shows.
    refs = _Refs(root, [*findings, *open_questions], language)
    # Prefer conclusions ahead of claims already handled in nodes_for_report
    packs = resolve_nodes_evidence(root, findings)

    # Narratives from LLM section store (if any). Read once, here, with the
    # graph ids the model or the fallback wrote named as this document
    # names them (refs.in_text), so every place that prints a body, a
    # finding's summary, assessment or title prints them resolved.
    detailed_prose = _narrative_section(root, "detailed_findings")
    narratives = {fid: {k: refs.in_text(v) for k, v in nar.items()}
                  for fid, nar in parse_finding_narratives(detailed_prose).items()}
    exec_prose = refs.in_text(_narrative_section(root, "exec_summary"))
    gaps_prose = refs.in_text(_narrative_section(root, "gaps"))

    # Manifest titles (i18n)
    manifest = load_manifest(root)
    titles = {
        s["id"]: (manifest.get("sections") or {}).get(s["id"], {}).get("title")
        or section_title(s["id"], language)
        for s in SECTION_ORDER
    }
    # What the model did not write of this deliverable: said under each
    # section head and recorded beside the answer counts.
    stale = _drop_stale_narratives(root, [*findings, *open_questions], narratives)
    narrative_gaps = _narrative_gaps(manifest, findings, scope, host, narratives, stale)
    _resolve_titles(root, [*findings, *open_questions], narratives, manifest, language)

    # ---- TOC ----
    toc: list[str] = [f"## {t('toc', language)}", ""]
    answers_title = t("answers", language)
    for s in SECTION_ORDER:
        sid = s["id"]
        title = titles[sid]
        toc.append(f"- [{title}](#{_slug(title)})")
        if sid == "exec_summary":
            toc.append(f"- [{answers_title}](#{_slug(answers_title)})")
        if sid == "detailed_findings" and findings:
            # The per-finding index belongs to its section's entry, as an
            # indented sub-list. Emitted after the whole table with its own
            # "### 4. Detailed Findings" heading, it read as the section
            # itself: on a case with many findings the report opened with a
            # heading called Detailed Findings and pushed the Executive
            # Summary far down the page.
            for f in findings:
                fid = f.get("finding_id") or f.get("id")
                short = _short_title(f, narratives.get(str(fid)) or {})
                toc.append(f"  - [{fid} · {short}](#{_slug(str(fid))})")
    toc.append("")

    parts: list[str] = [
        f"# {t('report_title', language)}: {case_id}",
        "",
        f"*{t('projection_note', language)} "
        f"(generated {_utcnow()}).*",
        "",
        *toc,
    ]

    # ---- 1. Executive Summary (narrative) ----
    parts.append(f"## {titles['exec_summary']}")
    parts.append("")
    if scope == "host" and host:
        parts.extend(_host_lead(root, host, findings, language, answers_title))
    parts.extend(_narrative_gap_line(narrative_gaps, "exec_summary", language))
    if exec_prose and not exec_prose.startswith("*No current"):
        # Prefer LLM narrative; drop trailing recommendation dumps if huge
        parts.append(_demote_headings(exec_prose).strip())
    else:
        # Deterministic narrative fallback — real paragraphs, not only bullets
        hosts = (_hosts_from_nodes(findings) if scope == "host"
                 else [h for h, _own in _scope_hosts(root, findings)])
        host_bit = (
            f" spanning {', '.join(hosts[:8])}"
            + ("…" if len(hosts) > 8 else "")
            if hosts else ""
        )
        parts.append(
            # A host report's paragraph speaks of its host: the lead above
            # it gives the count, and the slice is not the investigation.
            (f"The findings recorded for host `{host}` in case `{case_id}` are listed below"
             if findings else f"No current finding is recorded for host `{host}` in case `{case_id}`")
            + ". Supporting Evidence for each finding appears only in Detailed Findings."
            if scope == "host" and host else
            f"This investigation examined case `{case_id}`{host_bit}. "
            f"Current Investigation State currently holds {len(findings)} "
            f"active finding(s) (stable F-IDs). The following summarizes the "
            f"most material conclusions based on validated claims and evidence "
            f"references — Supporting Evidence for each finding appears only "
            f"in Detailed Findings."
        )
        parts.append("")
        for f in findings[:8]:
            fid = f.get("finding_id") or f.get("id")
            conf = f.get("confidence") or "UNCONFIRMED"
            stmt = _md_inline(f.get("statement") or "")
            parts.append(f"{fid} ({conf}): {stmt}")
            parts.append("")
        if len(findings) > 8:
            parts.append(
                f"Additional findings ({len(findings) - 8}) are listed in "
                f"Key Findings and Detailed Findings."
            )
            parts.append("")
    parts.extend(_exec_open_points(root, language, scope=scope, host=host))
    parts.extend(_exec_next_steps(root, language, scope=scope, host=host))
    parts.append("")

    # ---- Answers to the Investigation Questions ----
    parts.append(f"## {answers_title}")
    parts.append("")
    answers_stats: dict[str, Any] = {}
    parts.extend(_answers_section(root, findings, language, narratives, compose=compose,
                                  answers_stats=answers_stats, refs=refs))
    _write_answers_stats(root, answers_stats, narrative_gaps)

    # ---- 2. Scope and Evidence ----
    parts.append(f"## {titles['scope_evidence']}")
    parts.append("")
    hosts = _hosts_from_nodes(findings)
    if scope == "host" and host:
        parts.append(f"**Investigation scope:** host `{host}`.")
    else:
        parts.append("**Investigation scope:** estate / case-level synthesis.")
    parts.append("")
    # The estate report names the hosts of the delivered items and the hosts
    # the beliefs name beside them; with no item labelled with a host (and
    # in a host's own report) the belief hosts alone, as their heading says.
    estate_hosts = [] if scope == "host" else _scope_hosts(root, findings)
    if any(own for _h, own in estate_hosts):
        parts.append("**Hosts (delivered evidence and current beliefs):**")
        parts.append("")
        for h, own in estate_hosts:
            parts.append(f"- `{h}`" + ("" if own else " (from findings; no delivered item is labelled with it)"))
        parts.append("")
    elif hosts and scope != "host":
        # A host report names its host in the scope line above; the hosts
        # its beliefs were filed under are not a list of what it analyzed.
        parts.append("**Analyzed hosts (from current beliefs):**")
        parts.append("")
        for h in hosts:
            parts.append(f"- `{h}`")
        parts.append("")
    parts.append("**Evidence sources (classes):**")
    parts.append("")
    parts.extend(_evidence_source_lines(root))
    # The last bullet of the source list: the lines below (system
    # identification or the time zone line, a handling stop) are blocks of
    # their own.
    parts.append(
        "- Claim Graph evidence references (`artifact` / `locator` / "
        "`call_id` / `record_ref`)"
    )
    try:
        from core.baseline import report_lines as _baseline_lines
        _bl = _baseline_lines(root, language)
        if _bl:
            parts.append("")
            parts.extend(_bl)
    except Exception:  # noqa: BLE001 - the report stands without the baseline
        pass
    try:
        from core.handling_stop import report_lines as _handling_lines
        _hl = _handling_lines(root, language)
        if _hl:
            parts.append("")
            parts.extend(_hl)
    except Exception:  # noqa: BLE001 - the report stands without the section
        pass
    parts.append("")
    integrity = _integrity_lines(root)
    if integrity:
        parts.append("**Image integrity:**")
        parts.append("")
        parts.extend(integrity)
        parts.append("")
    # Every delivered piece of evidence and whether the run read it.
    try:
        from core.evidence_items import report_lines as _item_lines
        _il = _item_lines(root, findings, language)
        if _il:
            parts.extend(_il)
            parts.append("")
    except Exception:  # noqa: BLE001 - the report stands without the table
        pass
    # The operator's threat context: sources, rows, the sweep and what it
    # could not see.
    try:
        from core.threat_context import report_lines as _intel_lines
        _tl = _intel_lines(root, findings, language)
        if _tl:
            parts.extend(_tl)
            parts.append("")
    except Exception:  # noqa: BLE001 - the report stands without the block
        pass
    # The analyst's prior knowledge: each statement with the findings
    # that name what it names.
    try:
        from core.analyst_context import report_lines as _context_lines
        _verdicts = None
        try:
            # What the reviews ruled of each statement (core.review_rulings),
            # once a review ruled any; before that the block is the join.
            from core.deferred_intents import blocker_items_on as _bio
            from core.execution_log import log as _plog
            from core import review_rulings as _rulings
            if _bio() and _rulings.reviewed(_plog):
                _verdicts = _rulings.standing(_plog, root)
        except Exception:  # noqa: BLE001 - the block stands without the rulings
            _verdicts = None
        _cl = _context_lines(root, findings, language, verdicts=_verdicts, scope=scope)
        if _cl:
            parts.extend(_cl)
            parts.append("")
    except Exception:  # noqa: BLE001 - the report stands without the block
        pass

    # ---- 3. Key Findings (table only) ----
    # Process/hypothesis diary claims stay out of Key Findings (report_role).
    try:
        from core.evidence_noise import claim_report_role
        key_findings = [
            f for f in findings
            if (f.get("report_role") or claim_report_role(
                f.get("statement") or f.get("description") or ""
            )) == "evidence"
        ]
    except Exception:
        key_findings = list(findings)
    parts.append(f"## {titles['key_findings']}")
    parts.append("")
    parts.append(
        "Concise overview only. Full analysis and Supporting Evidence are in "
        "Detailed Findings."
    )
    parts.append("")
    if not key_findings:
        parts.append("*No current evidence findings.*")
        parts.append("")
    else:
        from core.claim_graph import CURRENT_BELIEF_STATUSES

        def _rests_on(f: dict[str, Any]) -> str:
            """The current beliefs a conclusion rests on, as this report
            names them: the number of the finding each is printed under
            (a basis folded into another finding is that finding), linked;
            one outside this report with its word, an observation (no
            number) as that word, each kind once. The claim the
            conclusion itself stands for (its own number) is not a basis
            beside it."""
            own, out = str(f.get("finding_id") or ""), []
            for b in [*(f.get("basis_ids") or []), f.get("promoted_from_claim_id")]:
                node = refs.nodes.get(str(b or ""))
                if not isinstance(node, dict) or node.get("status") not in CURRENT_BELIEF_STATUSES | {"needs_review"}:
                    continue
                ref = refs.ref(b)
                if not ref or (ref[0] and ref[0] == own):
                    continue
                out.append(f"[{ref[0]}](#{_slug(ref[0])})" if ref[0] and not ref[1] else refs.label(b))
            return ", ".join(x for x in dict.fromkeys(out) if x) or "—"

        # Two groups, each said in a line of its own: a conclusion is drawn
        # from findings and names them; the findings follow in the order
        # the line states. A group with no row prints nothing.
        for label, rests, rows in (
                ("kf_conclusions", True, [f for f in key_findings if f.get("kind") == "conclusion"]),
                ("kf_findings", False, [f for f in key_findings if f.get("kind") != "conclusion"])):
            if not rows:
                continue
            parts += [f"*{t(label, language)}*", ""]
            parts.append(
                f"| ID | {t('finding_title', language)} | {t('host', language)} | "
                f"{t('when', language)} | {t('confidence', language)} |"
                + (f" {t('rests_on', language)} |" if rests else ""))
            parts.append("|----|---------|------|------|------------|" + ("----------|" if rests else ""))
            for f in rows:
                fid = f.get("finding_id") or f.get("id") or "?"
                title = _short_title(f, narratives.get(str(fid)) or {}, with_host=False)
                conf = _confidence_label(f, language)
                when = _when_of(f.get("statement") or "") or "—"
                parts.append(
                    f"| [{fid}](#{_slug(str(fid))}) | {title} | {_host_cell(f, language)} | {when} | {conf} |"
                    + (f" {_rests_on(f)} |" if rests else ""))
            parts.append("")

    # ---- 4. Detailed Findings ----
    parts.append(f"## {titles['detailed_findings']}")
    parts.append("")
    parts.extend(_narrative_gap_line(narrative_gaps, "detailed_findings", language))
    if not findings:
        parts.append(
            "*No bound beliefs for Detailed Findings in Current Investigation State.*"
        )
        parts.append("")
    try:
        from core.forensic_citation import known_case_hosts
        case_hosts = known_case_hosts(root)
    except Exception:  # noqa: BLE001
        case_hosts = []
    by_fid = {str(x.get("finding_id")): x for x in findings if x.get("finding_id")}

    def _printed_as(node_id) -> dict | None:
        ref = refs.ref(node_id) if node_id else None
        return by_fid.get(ref[0]) if ref and not ref[1] else None

    def _fid_tier(x: dict) -> str:
        return f"{x.get('finding_id') or x.get('id')} [{_confidence_label(x, language)}]"

    for f in findings:
        fid = str(f.get("finding_id") or f.get("id") or "?")
        nid = f.get("id") or ""
        conf = _confidence_label(f, language)
        stmt = (f.get("statement") or "").strip()
        nar = narratives.get(fid) or {}
        summary = _md_inline(nar.get("summary") or "") or _md_inline(stmt)
        assessment = _md_inline(nar.get("assessment") or "") or _md_inline(
            f.get("reasoning") or "")

        parts += _anchors(f)
        parts.append("")
        parts.append(f"### {fid} · {_short_title(f, nar)} [{conf}]")
        parts.append("")
        if len(_hosts_of(f)) > 1:
            # The heading names a host only for a finding about one.
            parts += [f"**{t('hosts_line', language)}.** " + ", ".join(_md_inline(h) for h in _hosts_of(f)), ""]
        parts.append(f"**{t('what_happened', language)}.** {summary}")
        parts.append("")
        if assessment:
            parts.append(f"**{t('why_it_matters', language)}.** {assessment}")
            parts.append("")
        # The printed body (title, summary, assessment; the statement and
        # the reasoning where no narrative stands) against the finding's
        # tier, which moves after the text was written.
        worded = _wording_line(above(" . ".join(str(x) for x in (
            _short_title(f, nar), nar.get("summary") or stmt, nar.get("assessment") or f.get("reasoning")) if x),
            str(f.get("confidence") or ""), fid), str(f.get("confidence") or ""), language)
        if worded:
            parts += [worded, ""]
        parts.append(f"**{t('evidence', language)}.**")
        parts.append("")
        pack = packs.get(nid) if nid else None
        body = ""
        if pack:
            body = format_evidence_markdown(
                pack, compact=True, limit=3, known_hosts=case_hosts, case_dir=root, language=language,
            ).rstrip()
        parts.append(body or "*No record could be resolved for this "
                             "finding; the trace references below remain.*")
        parts.append("")
        footer: list[str] = []
        mitre = _mitre_from_node(f)
        if mitre:
            footer.append("MITRE " + ", ".join(mitre))
        if nid:
            footer.append(f"Claim {nid}")
        if f.get("also_recorded_as"):
            footer.append("also recorded as " + ", ".join(f["also_recorded_as"]))
        if f.get("replaces"):
            footer.append(f"{t('replaces_finding', language)} " + ", ".join(f["replaces"]))
        # A refinement names the finding its base stands under now (the
        # base's successor, the finding it was folded under).
        base = _printed_as(f.get("refines"))
        if base is not None and base is not f:
            footer.append(f"{t('refines_finding', language)} {_fid_tier(base)}")
        finer = [x for x in findings if nid and x is not f and _printed_as(x.get("refines")) is f]
        if finer:
            footer.append(f"{t('refined_by_finding', language)} "
                          + ", ".join(_fid_tier(x) for x in finer))
        calls = _call_ids_of(f)
        if calls:
            footer.append("Trace calls " + ", ".join(str(c) for c in calls))
        if footer:
            parts.append("*" + " · ".join(footer) + "*")
            parts.append("")

    # ---- 5. Attack Timeline (deterministic curated table) ----
    parts.append(f"## {titles['timeline']}")
    parts.append("")
    parts.append(
        "Curated attack timeline derived from resolved evidence records "
        "linked to findings. Supporting claim-relevant detail is also in "
        "`master_timeline.tsv` (see Appendix) — that file is curated, not a "
        "raw EVTX/session dump."
    )
    parts.append("")
    tl_rows = _build_attack_timeline_rows(findings, packs, known_hosts=_case_hosts(root), case_dir=root,
                                          language=language)
    if not tl_rows:
        parts.append(
            "*No timestamped evidence events could be deterministically "
            "resolved for a curated Attack Timeline. See Detailed Findings "
            "Supporting Evidence and `master_timeline.tsv`.*"
        )
        parts.append("")
    else:
        parts.append(
            "| Timestamp | Host | User | Event | Finding | Evidence Ref |"
        )
        parts.append(
            "|-----------|------|------|-------|---------|--------------|"
        )
        for r in tl_rows:
            parts.append(
                f"| {r['timestamp']} | {r['host']} | {r['user']} | "
                f"{r['event']} | {r['finding']} | "
                f"{r['provenance'] or '—'} |"
            )
        parts.append("")

    # ---- 6. Gaps ----
    parts.append(f"## {titles['gaps']}")
    # An open question carried as a belief is listed here under its number:
    # its anchors, so a reference to it or to a number it replaces resolves.
    for f in open_questions:
        parts += _anchors(f)
    parts.append("")
    parts.extend(_narrative_gap_line(narrative_gaps, "gaps", language))
    from core.evidence_noise import (
        is_contradictory_empty_gaps_prose,
        looks_like_evidence_gap_statement,
    )

    def _deterministic_gap_lines() -> list[str]:
        from core.dependency_index import COVERAGE_REVIEW_NOTE, coverage_corrected
        gap_lines: list[str] = []
        for f in findings:
            fid = f.get("finding_id") or f.get("id")
            if coverage_corrected(f):
                # The coverage it states is what the recount corrected: not
                # a standing gap.
                gap_lines.append(f"- **{fid}**: {COVERAGE_REVIEW_NOTE}")
                continue
            for g in f.get("gaps") or []:
                gap_lines.append(f"- **{fid}**: {_md_inline(g)}")
            if f.get("status") == "needs_review":
                gap_lines.append(
                    f"- **{fid}**: needs_review — re-validate against current evidence"
                )
            stmt = _md_inline(f.get("statement") or "")
            if looks_like_evidence_gap_statement(stmt):
                snippet = stmt[:240] + ("…" if len(stmt) > 240 else "")
                gap_lines.append(f"- **{fid}**: {snippet}")
            elif (f.get("confidence") or "").upper() == "UNCONFIRMED":
                gap_lines.append(
                    f"- **{fid}**: UNCONFIRMED — "
                    f"{stmt[:200]}{'…' if len(stmt) > 200 else ''}"
                )
        # de-dupe
        return list(dict.fromkeys(gap_lines))

    try:
        from core.evidence_items import gap_lines as _item_gap_lines
        item_gaps = _item_gap_lines(root, language)
    except Exception:  # noqa: BLE001
        item_gaps = []
    # High-value artifacts the case lists that nobody read, each with the
    # reason the run recorded, the read that failed, or that there is
    # neither (core.artifact_value.gap_lines).
    try:
        from core.artifact_value import gap_lines as _artifact_gap_lines
        item_gaps += _artifact_gap_lines(root, language, named="\n".join(item_gaps),
                                         host=host if scope == "host" else "")
    except Exception:  # noqa: BLE001
        pass
    # Indicators the findings name that were not searched for in every
    # relevant source (core.ioc_pivots.gap_lines).
    try:
        from core.ioc_pivots import gap_lines as _pivot_gap_lines
        item_gaps += _pivot_gap_lines(root, language, host=host if scope == "host" else "")
    except Exception:  # noqa: BLE001
        pass
    # Internal addresses no source binds to a host, with the names their
    # authentication rows give (core.ioc_pivots.address_gap_lines).
    try:
        if scope != "host":
            from core.ioc_pivots import address_gap_lines
            item_gaps += address_gap_lines(root, language)
    except Exception:  # noqa: BLE001
        pass
    # What code states whatever a model wrote: the report gate's issues a
    # run ended with and the window's residual risk (hosts with attacker
    # activity and no stated start).
    try:
        from core.investigation_exit import open_limit_lines
        if scope != "host":
            item_gaps += [f"- {line}" for line in open_limit_lines(root)]
    except Exception:  # noqa: BLE001
        pass
    # The work order's planned reads not done: due, failed, moot and
    # proposals never adopted (core.work_order.report_lines).
    try:
        from core.deferred_intents import work_order_on
        if work_order_on():
            from core.execution_log import log as _wlog
            from core.work_order import report_lines as _order_lines
            item_gaps += _order_lines(_wlog, str(root), host=host if scope == "host" else "")
    except Exception:  # noqa: BLE001
        pass
    # Findings a gate refused that were never recorded again, and those the
    # analyst withdrew with a reason (core.work_order.refused_report_lines).
    try:
        if scope != "host":
            from core.execution_log import log as _rlog
            from core.work_order import refused_report_lines
            item_gaps += refused_report_lines(_rlog, str(root))
    except Exception:  # noqa: BLE001
        pass
    # The extracted outputs with files no call read, from the trace
    # (core.coverage_ledger.extracted_outputs): one line per host over its
    # outputs, a host's only output with its own line (extracted_report_lines).
    try:
        if scope != "host":
            from core.coverage_ledger import extracted_outputs, extracted_report_lines
            item_gaps += extracted_report_lines(root, extracted_outputs(root))
    except Exception:  # noqa: BLE001
        pass
    # The pictures a vision model described (tools.images, the case switch on):
    # named here so the reader knows which descriptions came from a model.
    try:
        if scope != "host":
            item_gaps += described_picture_lines(root)
    except Exception:  # noqa: BLE001
        pass
    # The pictures no model could identify by their content, and why.
    try:
        if scope != "host":
            item_gaps += undescribed_picture_lines(root)
    except Exception:  # noqa: BLE001
        pass
    use_llm_gaps = (
        gaps_prose
        and "Supporting Evidence (deterministic)" not in gaps_prose
        and not is_contradictory_empty_gaps_prose(
            gaps_prose, finding_count=len(findings))
    )
    if use_llm_gaps:
        parts.append(_demote_headings(gaps_prose).strip())
        parts.append("")
        missing = [f for f in open_questions
                   if str(f.get("finding_id") or "") not in gaps_prose]
        if missing:
            parts.append("Open questions carried as beliefs:")
            parts.append("")
            for f in missing:
                parts.append(f"- **{f.get('finding_id') or f.get('id')}**: "
                             f"{_short_title(f, {})}")
            parts.append("")
        if item_gaps:
            parts.extend(item_gaps)
            parts.append("")
    else:
        gap_lines = _deterministic_gap_lines()
        for f in open_questions:
            gap_lines.append(f"- **{f.get('finding_id') or f.get('id')}**: "
                             f"{_short_title(f, {})}")
        gap_lines += item_gaps
        if gap_lines:
            parts.extend(gap_lines)
            parts.append("")
        else:
            parts.append(t("no_gaps", language))
            parts.append("")
    # Every handed-over item and class left or partly read, with its checked
    # reason (core.evidence_disposition), under the gaps.
    try:
        from core.evidence_disposition import disposition_on, report_lines as _ed_lines
        if disposition_on():
            parts.extend(_ed_lines(root, language, host=host if scope == "host" else ""))
    except Exception:  # noqa: BLE001
        pass

    # Observations the incident map keeps: facts with their basis that serve
    # no question and take no side. Their own section, never the answers.
    try:
        from core import incident_map as _im
        _m = _im.open(root)
        _obs = [o for o in (_m.observations() if _m is not None else [])
                if o["text"] and (scope != "host" or str(o["host"]).casefold() == host.casefold())]
    except Exception:  # noqa: BLE001
        _obs = []
    if _obs:
        parts.append(f"## {t('observations_title', language)}")
        parts.append("")
        for o in _obs:
            where = " ".join(x for x in (o["host"], o["time"]) if x)
            calls = f" (calls {', '.join(str(c) for c in o['call_ids'][:6])})" if o["call_ids"] else ""
            # The rows the observation rests on, beside the model's words:
            # an observation passes no finding gate, so its basis is shown.
            rows = "; ".join(f'"{_md_inline(q)}"' for q in o.get("quotes") or [])
            rows = f" ({t('observation_rows', language)}: {rows})" if rows else ""
            parts.append(f"- {where + ': ' if where else ''}{_md_inline(o['text'])}{calls}{rows}")
        parts.append("")

    # ---- 7. Recommendations ----
    parts.append(f"## {titles['recommendations']}")
    parts.append("")
    # The response plan the run recorded, read now: the section's stored body
    # is the same projection (core.report_projection keeps it mechanical) as
    # of its last regeneration, which a stopped or resumed run has outgrown.
    # Every line names its basis; nothing here is advice written for the
    # occasion.
    from core.recommendations import (build_catalog as _plan_catalog,
                                      hardening_references,
                                      render_markdown as _render_plan)
    parts.extend(_render_plan(_plan_catalog(root), language, host=host,
                              report_scope=scope, refs=refs.ref))
    parts.extend(hardening_references(root, language))
    parts.append("")

    # ---- Indicators (a pointer: the list itself is its own deliverable) ----
    try:
        from core.ioc_catalog import build_catalog as _ioc_catalog, frame_line as _frame_line
        _cat = _ioc_catalog(root)
        _cid = detect_case_id(root) or "case"
        parts.append(f"## {t('indicators', language)}")
        parts.append("")
        parts.append(_frame_line(_cat, language))
        _uses = ", ".join(f"{n} {t('use_' + u, language)}" for u, n in sorted((_cat.get("by_use") or {}).items()))
        if _cat.get("sighted"):
            parts.extend(_sighted_indicator_lines(_cat, language, report_scope, report_host, refs))
        elif _cat.get("total"):
            parts.append(t("ind_counts", language).format(
                total=_cat["total"], uses=_uses, affected=_cat.get("affected_total") or 0,
                review=_cat.get("review_total") or 0))
        else:
            parts.append(t("ind_none", language).format(review=_cat.get("review_total") or 0))
        if (root / "reports" / f"{_cid}_iocs.md").is_file():
            parts.append(t("ind_see", language).format(
                md=f"reports/{_cid}_iocs.md", csv=f"reports/{_cid}_iocs.csv"))
        else:
            parts.append(t("ind_files_missing", language))
        parts.append("")
    except Exception:  # noqa: BLE001 - the report stands without the pointer
        pass

    # ---- 8. Appendix ----
    parts.append(f"## {titles['appendix']}")
    parts.append("")
    parts.append("### Master Timeline")
    parts.append("")
    mt_candidates = [
        root / "analysis" / "master_timeline.tsv",
        root / "reports" / "master_timeline.tsv",
        root / "reports" / "latest" / "master_timeline.tsv",
    ]
    mt_path = next((p for p in mt_candidates if p.is_file()), None)
    if mt_path:
        try:
            rel = mt_path.relative_to(root)
        except ValueError:
            rel = mt_path
        parts.append(
            f"- Curated investigation timeline: `{rel}` "
            f"(claim-relevant events only; raw capture stays under "
            f"`reports/.timeline_build/`)."
        )
    else:
        # Absent has two meanings and a reader deserves the difference: no
        # addon is switched on to produce one, or one is and it has not
        # written yet. Asked generically — core names no addon.
        try:
            from core.plugins import addons_for_event
            producers = addons_for_event("report_finalized")
        except Exception:  # noqa: BLE001 — an addon problem is not a report problem
            producers = []
        if not producers:
            why = "no addon installed produces one"
        elif not any(p.get("enabled") for p in producers):
            why = ("the addon that produces it is switched off: "
                   + ", ".join(p["addon"] for p in producers))
        else:
            why = "not written for this case yet"
        parts.append(
            f"- Curated investigation timeline: `master_timeline.tsv` ({why})."
        )
    parts.append("")
    parts.append("### Report generation metadata")
    parts.append("")
    parts.append(f"- Case ID: `{case_id}`")
    parts.append(f"- Report language: `{language}`")
    parts.append(f"- Generator: `{GENERATOR_VERSION}`")
    parts.append(f"- Scope: `{scope}`" + (f" host=`{host}`" if host else ""))
    parts.append(f"- Findings rendered: {len(findings)}")
    parts.append("")
    # Conflicts
    try:
        from core.claim_graph import load_graph, list_nodes
        graph = load_graph(root)
        conflicts = [
            n for n in list_nodes(graph, kind="conflict")
            if n.get("status") == "conflict"
        ]
        parts.append("### Conflicts")
        parts.append("")
        if not conflicts:
            parts.append(t("no_conflicts", language))
        else:
            for c in conflicts:
                parts.append(
                    f"- **{c.get('id')}**: {(c.get('statement') or '')[:200]}"
                )
        parts.append("")
        # A belief the run stopped asserting, one shown wrong among them,
        # with its reason and the indicators that left with it.
        from core.claim_graph import report_membership, withdrawn_finding_lines
        _in_scope = report_membership(graph, scope, host, root)
        withdrawn = withdrawn_finding_lines(graph, language, include=_in_scope, fids=refs.numbers)
        if withdrawn:
            # The list names each withdrawn finding by its number: the anchor
            # a reference to that number ("F-004 withdrawn") lands on.
            from core.claim_graph import withdrawn_findings
            parts += [f'<a id="{_slug(w["finding_id"])}"></a>' for w in withdrawn_findings(
                graph, include=_in_scope, fids=refs.numbers) if w["finding_id"]]
            parts += [f"### {t('withdrawn_findings', language)}", "", *withdrawn, ""]
    except Exception:
        pass

    # Section markers for tooling
    for s in SECTION_ORDER:
        sid = s["id"]
        sec = (manifest.get("sections") or {}).get(sid) or {}
        claim_s = ",".join(sec.get("claim_ids") or [])
        concl_s = ",".join(sec.get("conclusion_ids") or [])
        conf_s = ",".join(sec.get("conflict_ids") or [])
        parts.append(
            f"<!-- section:{sid} status:{sec.get('status') or 'assembled'} "
            f"claims:{claim_s} conclusions:{concl_s} conflicts:{conf_s} -->"
        )
    parts.append("")
    return "\n".join(parts).rstrip() + "\n"


def undescribed_picture_lines(root) -> list[str]:
    """One line per extracted output's picture class (tools.images
    .PICTURE_TYPES) while no picture can be described (tools.images
    .unavailable): "- <n> pictures in <folder> (<class>) were not
    identified by their content: <reason>", n the class's files, read or
    not. [] when descriptions can run, and under a handling stop (no
    picture of such a case is ever sent; the stop's own line says so)."""
    from tools.images import PICTURE_TYPES, unavailable
    try:
        from core import handling_stop as hs
        if hs.state(root):
            return []
    except Exception:  # noqa: BLE001
        pass
    reason = unavailable(root)
    if not reason:
        return []
    from core.coverage_ledger import extracted_outputs, shown_name
    out = []
    for o in extracted_outputs(root):
        for label, (_read, total) in sorted((o.get("classes") or {}).items()):
            if str(label).lower().lstrip(".") in PICTURE_TYPES and total:
                out.append(f"- {total} picture{'s' if total != 1 else ''} in {shown_name(o['path'], quote=False)} "
                           f"({label}) {'were' if total != 1 else 'was'} not identified by their content: {reason}")
    return out


def described_picture_lines(root) -> list[str]:
    """One line per vision model that described pictures in this run, from
    the trace's successful images.describe calls: "- Pictures described by
    a vision model (<model>): <paths>", the paths through shown_name;
    [] when no call succeeded."""
    import json as _json
    from pathlib import Path as _Path
    from core.coverage_ledger import _trace_or_log, listed_tool_name, shown_name
    try:
        # The case's trace, as every other report line reads it: a report
        # assembled in a later process sees the same calls.
        entries = [e for e in _trace_or_log(None, _Path(root))
                   if e.get("type") == "tool_call" and e.get("success") is True
                   and listed_tool_name(str(e.get("mcp_tool") or e.get("cmd") or "")) == "images_describe"]
    except Exception:  # noqa: BLE001
        return []
    by_model: dict[str, list[str]] = {}
    for e in entries:
        try:
            args = e.get("args")
            args = _json.loads(args) if isinstance(args, str) else (args or {})
        except ValueError:
            args = {}
        paths = args.get("image_path") if isinstance(args, dict) else None
        paths = [paths] if isinstance(paths, str) else [str(p) for p in (paths or []) if p]
        m = re.search(r'"model":\s*"([^"\\]{1,120})"', str(e.get("stdout_excerpt") or ""))
        model = m.group(1) if m else "model not recorded"
        for p in paths:
            if p not in by_model.setdefault(model, []):
                by_model[model].append(p)
    return [f"- Pictures described by a vision model ({shown_name(model, quote=False)}): "
            + ", ".join(shown_name(p) for p in paths) for model, paths in sorted(by_model.items())]
