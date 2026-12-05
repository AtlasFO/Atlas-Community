"""Report projection — format-agnostic sections from Current Investigation State.

The report is NEVER the source of truth. Markdown/HTML/JSON are assembled
projections of **Current Investigation State** (Claim Graph + investigation
memory + journal continuity — not the Claim Graph alone).

Investigation-driven flow::

    Current Investigation State
            ↓
    Relevant section context
            ↓
    LLM (per stale section)  — optional; --no-agent / Plane A only marks stale
            ↓
    Section store (.atlas/report_projection/sections/)
            ↓
    Renderer (markdown | html | json) → reports/*

Section identity is stable; deliverables are disposable output.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

GENERATOR_VERSION = "report-projection/2.1"
SCHEMA_VERSION = "1.0"

# Client-facing section spine (stable). MITRE tactics are tags only.
SECTION_ORDER: list[dict[str, Any]] = [
    {
        "id": "exec_summary",
        "title": "1. Executive Summary",
        "depends_on": ["detailed_findings", "gaps", "appendix"],
        "bind": "meta",
        "anti_dup": "exec_summary",
    },
    {
        "id": "scope_evidence",
        "title": "2. Scope and Evidence",
        "depends_on": [],
        "bind": "scope",
    },
    {
        "id": "key_findings",
        "title": "3. Key Findings",
        "depends_on": ["detailed_findings"],
        "bind": "meta",
        "anti_dup": "key_findings",
    },
    {
        "id": "detailed_findings",
        "title": "4. Detailed Findings",
        "depends_on": [],
        "bind": "primary",  # one authoritative block per finding
    },
    {
        "id": "timeline",
        "title": "5. Attack Timeline",
        "depends_on": ["detailed_findings"],
        "bind": "meta",
        "anti_dup": "timeline",
    },
    {
        "id": "gaps",
        "title": "6. Evidence Gaps and Open Questions",
        "depends_on": [],
        "bind": "gaps",
    },
    {
        "id": "recommendations",
        "title": "7. Recommendations",
        "depends_on": ["exec_summary", "detailed_findings", "gaps"],
        "bind": "meta",
        "anti_dup": "recommendations",
    },
    {
        "id": "appendix",
        "title": "8. Appendix",
        "depends_on": [],
        "bind": "appendix",  # conflicts + method notes
    },
]

# Internal MITRE / tactic tagging (not client H2 sections).
TACTIC_PATTERNS: list[tuple[str, list[str]]] = [
    ("initial_access", [
        r"\binitial\s+access\b", r"\bRDP\b", r"\blogon\b", r"\bT1078\b",
        r"\bT1021\.001\b", r"\bbrute.?force\b", r"\bT1110\b",
        r"\bauthentication\b", r"\bphishing\b",
    ]),
    ("execution", [
        r"\bexecut", r"\bPowerShell\b", r"\bcmd\.exe\b", r"\bT1059\b",
        r"\bprocess\s+creation\b", r"\bscript\b",
    ]),
    ("persistence", [
        r"\bpersistence\b", r"\bscheduled\s+task\b", r"\brun\s+key\b",
        r"\bT1547\b", r"\bT1053\b", r"\bautorun\b",
    ]),
    ("defense_evasion", [
        r"\bdefense\s+evasion\b", r"\bdisable\b.*\bdefender\b",
        r"\btimestomp\b", r"\blog\s+clear", r"\bT1070\b", r"\bT1562\b",
    ]),
    ("lateral_movement", [
        r"\blateral\b", r"\bSMB\b", r"\bT1021\b", r"\bpass.?the.?hash\b",
        r"\bnetwork\s+logon\b", r"\badmin\s+share\b",
    ]),
    ("impact", [
        r"\bransomware\b", r"\bencrypt", r"\bT1486\b", r"\bimpact\b",
        r"\bwiper\b", r"\bexfiltr",
    ]),
]

# Legacy MITRE section ids — accepted by explain/CLI, mapped to detailed_findings.
LEGACY_SECTION_ALIASES: dict[str, str] = {
    "initial_access": "detailed_findings",
    "execution": "detailed_findings",
    "persistence": "detailed_findings",
    "defense_evasion": "detailed_findings",
    "lateral_movement": "detailed_findings",
    "impact": "detailed_findings",
    "conflicts": "appendix",
}


# The model role the narrative sections run as. Named so the reasoning level
# can be set for it like any other role (ATLAS_EFFORT_REPORT), and so the trace
# attributes its calls to the report rather than to the analyst.
# The citation verdict a claim node carries once the report-time disclosure
# stamped it (core.claim_graph._set_citation_fields).
_CITATION_FIELDS = ("citation_status", "located_call_ids", "citation_detail")
# The statuses Evidence Gaps discloses (and the pre-report warning names).
_FLAGGED_CITATION_STATUSES = ("not_shown", "own_words", "shown_apart")

_REPORT_ROLE = "report"


def resolve_section_id(section_id: str) -> str:
    """Map legacy MITRE section ids onto the current spine."""
    sid = (section_id or "").strip()
    return LEGACY_SECTION_ALIASES.get(sid, sid)


def _tag_tactics(text: str) -> list[str]:
    tags: list[str] = []
    for tactic, pats in TACTIC_PATTERNS:
        if any(re.search(p, text, re.I) for p in pats):
            tags.append(tactic)
    return tags


SectionGenerator = Callable[[dict[str, Any], dict[str, Any]], str]


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def projection_dir(case_dir: str | os.PathLike) -> Path:
    return Path(case_dir).resolve() / ".atlas" / "report_projection"


def manifest_path(case_dir: str | os.PathLike) -> Path:
    return projection_dir(case_dir) / "manifest.json"


def sections_dir(case_dir: str | os.PathLike) -> Path:
    return projection_dir(case_dir) / "sections"


def empty_manifest(case_id: str = "", *, language: str = "en") -> dict[str, Any]:
    from core.report_i18n import section_title

    sections = {}
    for s in SECTION_ORDER:
        sid = s["id"]
        sections[sid] = {
            "id": sid,
            "title": section_title(sid, language),
            "status": "missing",  # missing | stale | current
            "depends_on": list(s.get("depends_on") or []),
            "claim_ids": [],
            "conclusion_ids": [],
            "conflict_ids": [],
            "evidence_ids": [],
            "finding_tactics": {},  # node_id -> [tactic, ...]
            "content_sha256": None,
            "generated_at": None,
            "generator_version": GENERATOR_VERSION,
        }
    return {
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id,
        "updated_at": _utcnow(),
        "generator_version": GENERATOR_VERSION,
        "report_language": language,
        "section_order": [s["id"] for s in SECTION_ORDER],
        "sections": sections,
        "note": (
            "Report projection only. Authoritative knowledge is Current "
            "Investigation State (.atlas/) — never edit assembled Markdown "
            "as source of truth."
        ),
    }


def _class_digest(case_dir) -> str:
    """The ledger's class-state digest at assembly (core.report_exit
    .class_state_digest), "" when it cannot be read."""
    try:
        from core.report_exit import class_state_digest
        return class_state_digest(case_dir)
    except Exception:  # noqa: BLE001
        return ""


def load_manifest(case_dir: str | os.PathLike) -> dict[str, Any]:
    path = manifest_path(case_dir)
    lang = "en"
    try:
        from core.case_config import get_report_language
        lang = get_report_language(case_dir)
    except Exception:
        lang = "en"
    if not path.is_file():
        return empty_manifest(language=lang)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return empty_manifest(language=lang)
    # Ensure all known sections exist; drop legacy MITRE section keys from order
    base = empty_manifest(data.get("case_id", ""), language=lang)
    for sid, sec in base["sections"].items():
        data.setdefault("sections", {}).setdefault(sid, sec)
        # Refresh titles from glossary when language changes
        data["sections"][sid]["title"] = sec["title"]
        data["sections"][sid].setdefault("finding_tactics", {})
    data["section_order"] = list(base["section_order"])
    data["report_language"] = lang
    data.setdefault("generator_version", GENERATOR_VERSION)
    return data


def save_manifest(case_dir: str | os.PathLike, manifest: dict[str, Any]) -> Path:
    d = projection_dir(case_dir)
    d.mkdir(parents=True, exist_ok=True)
    sections_dir(case_dir).mkdir(parents=True, exist_ok=True)
    manifest = dict(manifest)
    manifest["updated_at"] = _utcnow()
    manifest["schema_version"] = SCHEMA_VERSION
    path = manifest_path(case_dir)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    os.replace(tmp, path)
    return path


def _load_section_body(case_dir: str | os.PathLike, section_id: str) -> dict[str, Any]:
    path = sections_dir(case_dir) / f"{section_id}.json"
    if not path.is_file():
        return {"id": section_id, "prose": "", "format": "dfir_notes"}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"id": section_id, "prose": "", "format": "dfir_notes"}


def statement_digest(statement: Any) -> str:
    """sha256 of a statement with its whitespace normalised: what a title
    or a narrative was written for, and what a later reader compares the
    belief's statement of that moment with."""
    return hashlib.sha256(" ".join(str(statement or "").split()).encode("utf-8")).hexdigest()


def _statement_digests(case_dir: str | os.PathLike, section_id: str, context: dict[str, Any]) -> dict[str, str] | None:
    """{node id: statement_digest} of the beliefs the Detailed Findings
    body is written for; None for another section and for a context that
    carries no belief. A statement can change in place under an unchanged
    binding (a re-record of the same event rewrites it), so the ids a body
    was bound to do not say which words its text was written about. A body
    completed from stored prose (``stored_prose``) keeps, for each finding
    that prose already heads, the digest stored with it: that block was
    written for the statement of then, and one stored with none has none.
    A stored body that records no digests at all (saved before they were
    kept) is taken as written, as the assembler reads such a body: its
    blocks are recorded for the statement of now, since no later write
    would ask for a block dropped here again."""
    nodes = [n for n in [*(context.get("conclusions") or []), *(context.get("claims") or [])]
             if isinstance(n, dict) and n.get("id")]
    if section_id != "detailed_findings" or not nodes:
        return None
    out = {str(n["id"]): statement_digest(n.get("statement")) for n in nodes}
    stored = str(context.get("stored_prose") or "")
    before = _load_section_body(case_dir, section_id).get("statement_digests") if stored.strip() else None
    if isinstance(before, dict):
        headed = set(_UNIT_HEADER_RE.findall(stored))
        for n in nodes:
            nid = str(n["id"])
            if str(n.get("finding_id") or "") in headed:
                out.pop(nid)
                if before.get(nid):
                    out[nid] = str(before[nid])
    return out


def _save_section_body(
    case_dir: str | os.PathLike,
    section_id: str,
    prose: str,
    *,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    body = {
        "id": section_id,
        "prose": prose,
        "format": "dfir_notes",
        "generated_at": _utcnow(),
        "generator_version": GENERATOR_VERSION,
        "context_claim_ids": (context or {}).get("claim_ids") or [],
        "context_conclusion_ids": (context or {}).get("conclusion_ids") or [],
        "context_conflict_ids": (context or {}).get("conflict_ids") or [],
    }
    written_for = _statement_digests(case_dir, section_id, context or {})
    if written_for is not None:
        body["statement_digests"] = written_for
    digest = hashlib.sha256(prose.encode("utf-8")).hexdigest()
    body["content_sha256"] = digest
    path = sections_dir(case_dir) / f"{section_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    return body


def _node_evidence_ids(node: dict) -> list[str]:
    ids = []
    for item in node.get("evidence") or []:
        if not isinstance(item, dict):
            continue
        # Prefer call_id as weak evidence ref; path fragments as artifact
        art = str(item.get("artifact") or "")
        if art:
            ids.append(art[:128])
        if item.get("call_id"):
            ids.append(f"call:{item['call_id']}")
    return ids


def bind_claims_to_sections(
    case_dir: str | os.PathLike,
    *,
    host: str = "",
    scope: str = "",
) -> dict[str, Any]:
    """Recompute which claims/conclusions/conflicts feed each section.

    Primary bind: every current belief lands once in ``detailed_findings``.
    Meta sections receive the same id lists for context, but assemblers /
    prompts forbid duplicating Evidence. MITRE tactics are stored as tags
    only (``finding_tactics``), not as separate H2 sections.

    Optional ``host`` / ``scope`` filters for per-host vs estate projections.
    Empty filters = all beliefs (case-level report).
    """
    from core.claim_graph import (
        CURRENT_BELIEF_STATUSES,
        load_graph,
        list_nodes,
        report_membership,
    )
    from core.finding_index import ensure_finding_ids
    from core.paths import detect_case_id

    graph = load_graph(case_dir)
    case_id = detect_case_id(case_dir)
    manifest = load_manifest(case_dir)
    manifest["case_id"] = case_id or manifest.get("case_id") or ""
    host_f = (host or "").strip()
    scope_f = "host" if (scope or "").strip().lower() == "host" or host_f else "case"

    # Ensure stable F-ids exist for report assembly
    try:
        ensure_finding_ids(case_dir)
    except Exception:
        pass

    _include = report_membership(graph, scope_f, host_f, case_dir)

    claims = [
        n for n in list_nodes(graph, kind="claim")
        if n.get("status") in CURRENT_BELIEF_STATUSES | {"needs_review"}
        and _include(n)
    ]
    conclusions = [
        n for n in list_nodes(graph, kind="conclusion")
        if n.get("status") in CURRENT_BELIEF_STATUSES | {"needs_review"}
        and _include(n)
    ]
    conflicts = [
        n for n in list_nodes(graph, kind="conflict")
        if n.get("status") == "conflict" and _include(n)
    ]

    # Reset bindings
    for sid, sec in manifest["sections"].items():
        if sid not in {s["id"] for s in SECTION_ORDER}:
            continue
        sec["claim_ids"] = []
        sec["conclusion_ids"] = []
        sec["conflict_ids"] = []
        sec["evidence_ids"] = []
        sec["finding_tactics"] = {}

    all_claim_ids = [n["id"] for n in claims]
    all_conclusion_ids = [n["id"] for n in conclusions]
    all_conflict_ids = [n["id"] for n in conflicts]
    all_evidence: list[str] = []
    finding_tactics: dict[str, list[str]] = {}

    for n in claims + conclusions:
        text = (n.get("statement") or "") + " " + (n.get("reasoning") or "")
        tags = _tag_tactics(text)
        if tags:
            finding_tactics[n["id"]] = tags
        all_evidence.extend(_node_evidence_ids(n))

    # Primary: detailed findings (once)
    dsec = manifest["sections"]["detailed_findings"]
    dsec["claim_ids"] = list(all_claim_ids)
    dsec["conclusion_ids"] = list(all_conclusion_ids)
    dsec["evidence_ids"] = list(dict.fromkeys(all_evidence))[:200]
    dsec["finding_tactics"] = finding_tactics

    # Gaps — bind ALL active claims so the LLM / deterministic generator
    # sees real findings. Prefer nodes with explicit gaps[] / needs_review /
    # UNCONFIRMED / evidence-gap language, but never leave the section empty
    # while Detailed Findings are full (contradictory empty-state prose).
    from core.evidence_noise import looks_like_evidence_gap_statement

    gsec = manifest["sections"]["gaps"]
    gap_claims = []
    priority_claims = []
    for n in claims + conclusions:
        nid = n["id"]
        stmt = (n.get("statement") or "") + " " + (n.get("reasoning") or "")
        is_priority = bool(
            n.get("gaps")
            or n.get("status") == "needs_review"
            or (n.get("confidence") or "").upper() == "UNCONFIRMED"
            or looks_like_evidence_gap_statement(stmt)
        )
        if is_priority:
            priority_claims.append(nid)
        gap_claims.append(nid)
        gsec["evidence_ids"].extend(_node_evidence_ids(n))
    # Bind the whole case, always. Binding only the gap-flagged claims lets a
    # case with one UNCONFIRMED claim among many be described as resting on
    # a single evidence category with nothing confirmed, in a report whose
    # previous section lists CONFIRMED findings. A section that writes about
    # a subset still has to
    # see the shape of the whole; priority_claim_ids says which subset it is
    # about.
    gsec["claim_ids"] = gap_claims
    gsec["priority_claim_ids"] = priority_claims
    gsec["conclusion_ids"] = [
        n["id"] for n in conclusions
        if n.get("gaps")
        or n.get("status") == "needs_review"
        or looks_like_evidence_gap_statement(
            (n.get("statement") or "") + " " + (n.get("reasoning") or ""))
    ] or [n["id"] for n in conclusions]

    # Appendix: conflicts + method notes
    asec = manifest["sections"]["appendix"]
    asec["conflict_ids"] = list(all_conflict_ids)
    for n in conflicts:
        asec["evidence_ids"].extend(_node_evidence_ids(n))

    # Scope: light — no claim dump; placeholders filled by generator
    ssec = manifest["sections"]["scope_evidence"]
    ssec["claim_ids"] = []
    ssec["conclusion_ids"] = []
    ssec["evidence_ids"] = list(dict.fromkeys(all_evidence))[:50]

    # Meta sections: same ids for context (anti-dup in prompts/assembler)
    for mid in ("exec_summary", "key_findings", "timeline", "recommendations"):
        sec = manifest["sections"][mid]
        sec["claim_ids"] = list(all_claim_ids)
        sec["conclusion_ids"] = list(all_conclusion_ids)
        sec["conflict_ids"] = list(all_conflict_ids)
        sec["evidence_ids"] = list(dict.fromkeys(all_evidence))[:100]
        sec["finding_tactics"] = finding_tactics

    # Dedup lists
    for sec in manifest["sections"].values():
        for key in ("claim_ids", "conclusion_ids", "conflict_ids", "evidence_ids"):
            sec[key] = list(dict.fromkeys(sec.get(key) or []))

    save_manifest(case_dir, manifest)
    return manifest


def _section_fingerprint(sec: dict) -> str:
    payload = json.dumps({
        "claim_ids": sec.get("claim_ids"),
        "conclusion_ids": sec.get("conclusion_ids"),
        "conflict_ids": sec.get("conflict_ids"),
        "evidence_ids": sec.get("evidence_ids"),
    }, sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def mark_stale_sections(
    case_dir: str | os.PathLike,
    *,
    dirty_node_ids: list[str] | None = None,
    force_all: bool = False,
    host: str = "",
    scope: str = "",
    report_scope: str = "",
    report_host: str = "",
) -> dict[str, Any]:
    """Mark sections stale when their contributing nodes changed or deps require it.

    Does not rewrite prose. Report remains a projection — this only updates
    projection metadata.

    ``report_scope``/``report_host`` name the deliverable being assembled;
    prose written for another one (a host report, now a case report) is
    stale even though its claims did not change: a summary written for a
    host must not survive a switch to the case scope.
    """
    bind_kw = {}
    if host:
        bind_kw["host"] = host
    if scope:
        bind_kw["scope"] = scope
    manifest = bind_claims_to_sections(case_dir, **bind_kw)
    dirty = set(dirty_node_ids or [])
    stale: list[str] = []

    # Direct: section contributes a dirty node
    for sid, sec in manifest["sections"].items():
        contrib = set(sec.get("claim_ids") or []) | set(
            sec.get("conclusion_ids") or []
        ) | set(sec.get("conflict_ids") or [])
        binding_fp = _section_fingerprint(sec)
        prev_fp = sec.get("binding_fingerprint")
        if force_all:
            sec["status"] = "stale"
            stale.append(sid)
        elif report_scope and sec.get("status") in ("current", "incomplete") and (
            (sec.get("report_scope") or "") != report_scope.lower()
            or (sec.get("report_host") or "").lower() != (report_host or "").lower()
        ):
            sec["status"] = "stale"
            stale.append(sid)
        elif dirty and contrib & dirty:
            sec["status"] = "stale"
            stale.append(sid)
        elif prev_fp and prev_fp != binding_fp:
            sec["status"] = "stale"
            stale.append(sid)
        elif sec.get("status") == "missing":
            # Never generated — stale until first generation
            if contrib or sid in (
                "exec_summary", "scope_evidence", "key_findings",
                "detailed_findings", "gaps", "appendix",
                "recommendations", "timeline",
            ):
                sec["status"] = "stale"
                stale.append(sid)
        sec["binding_fingerprint"] = binding_fp

    # Propagate via depends_on
    changed = True
    while changed:
        changed = False
        stale_set = set(stale)
        for sdef in SECTION_ORDER:
            sid = sdef["id"]
            deps = sdef.get("depends_on") or []
            if sid in stale_set:
                continue
            if any(d in stale_set for d in deps):
                manifest["sections"][sid]["status"] = "stale"
                stale.append(sid)
                changed = True

    save_manifest(case_dir, manifest)
    return {
        "stale_sections": list(dict.fromkeys(stale)),
        "manifest_path": str(manifest_path(case_dir)),
    }


def engagement_block(case_dir: str | os.PathLike | None) -> dict[str, Any]:
    """What the brief states about the engagement, for the sections a model
    writes: the engagement type and the system owner only when the brief
    states them (nothing is asserted on a bare brief: an unstated frame is
    the very invention the summary must not make), and the brief's own
    question and requests. The frame guess (indicators.frame_for) is never
    passed: it is a default, not a statement."""
    out: dict[str, Any] = {"engagement": "", "system_owner": "", "question": "", "requests": []}
    if not case_dir:
        return out
    try:
        from core.case_config import engagement_status
        status = engagement_status(case_dir)
        if status.get("stated") and not status.get("unrecognized"):
            out["engagement"] = str(status.get("value") or "")
        owner = status.get("system_owner") or {}
        if owner.get("stated") and not owner.get("unrecognized"):
            out["system_owner"] = str(owner.get("value") or "")
    except Exception:  # noqa: BLE001 - an unreadable brief states nothing
        pass
    try:
        from core.investigation_tasks import load_tasks
        tasks = [t for t in (load_tasks(case_dir).get("tasks") or []) if isinstance(t, dict)
                 and t.get("status") != "superseded" and not t.get("superseded_by")]
        # The brief's own question is the one task split whole (one
        # narrative part beside the requests that spell it out).
        main = next((t for t in tasks if t.get("parts_whole")), None)
        out["question"] = str((main or {}).get("text") or "")
        # A long brief must not bloat a small model's prompt: twelve requests
        # at most, each cut to its first 300 characters.
        out["question"] = out["question"][:300]
        out["requests"] = [str(t.get("text") or "")[:300] for t in tasks if t is not main][:12]
    except Exception:  # noqa: BLE001
        pass
    return out


def engagement_lines(block: dict[str, Any]) -> str:
    """The stated engagement facts as prompt lines, each field said either
    as the brief states it or as unstated ("name none"), so a brief that
    names a question but no engagement still gets no frame invented."""
    lines = []
    if block.get("engagement"):
        lines.append(f"Engagement, as the brief states it: {block['engagement']}.")
    else:
        lines.append("Engagement: the brief states none; name none (not an incident, not an "
                     "examination, not a breach).")
    if block.get("system_owner"):
        lines.append(f"System owner, as the brief states it: {block['system_owner']}.")
    else:
        lines.append("System owner: the brief states none; say nothing about whose systems these are.")
    if block.get("question"):
        lines.append(f"The brief's question: {block['question']}")
    if block.get("requests"):
        lines.append("The brief's requests: " + " | ".join(block["requests"]))
    return "\n".join(lines)


def section_context(
    case_dir: str | os.PathLike,
    section_id: str,
    *,
    report_scope: str = "case",
    report_host: str = "",
) -> dict[str, Any]:
    """Build LLM context for one section from Current Investigation State.

    The manifest binding says which beliefs feed the section; which of them
    belong in *this* deliverable is decided here, from ``report_scope`` and
    ``report_host``. The binding is rewritten by whoever bound last (Plane A
    rebinds the whole case after every scan), so a host report cannot rely
    on it having been made for that host.
    """
    from core.case_config import get_report_language
    from core.claim_graph import get_node, load_graph, report_membership, withdrawn_finding_lines
    from core.dependency_index import coverage_corrected
    from core.finding_index import f_id_for, load_index
    from core.report_i18n import language_instruction, section_title

    section_id = resolve_section_id(section_id)
    language = get_report_language(case_dir)
    manifest = load_manifest(case_dir)
    sec = manifest["sections"].get(section_id) or {}
    graph = load_graph(case_dir)
    tactics_map = sec.get("finding_tactics") or {}
    if not tactics_map:
        tactics_map = (
            (manifest.get("sections") or {})
            .get("detailed_findings", {})
            .get("finding_tactics")
            or {}
        )
    scope = (report_scope or "case").lower()
    host = (report_host or "").strip()
    in_scope = report_membership(graph, scope, host, case_dir)

    def _nodes(ids: list[str]) -> list[dict]:
        out = []
        for i in ids:
            n = get_node(graph, i)
            if n and in_scope(n):
                out.append(_project(i, n))
        return out

    def _project(i: str, n: dict) -> dict:
        fid = None
        try:
            fid = f_id_for(case_dir, i)
        except Exception:
            fid = None
        return {
            "id": n.get("id"),
            "finding_id": fid,
            "kind": n.get("kind"),
            "status": n.get("status"),
            "confidence": n.get("confidence"),
            "statement": n.get("statement"),
            "reasoning": n.get("reasoning"),
            "gaps": n.get("gaps"),
            "evidence": n.get("evidence"),
            "temporal_qualifier": n.get("temporal_qualifier"),
            "host": n.get("host"),
            "scope": n.get("scope"),
            "tactics": tactics_map.get(i) or [],
            # The stored citation verdict, when the disclosure wrote
            # one: the Evidence Gaps lines and the narrative sections
            # read the same value.
            **{k: n[k] for k in _CITATION_FIELDS if n.get(k) is not None},
            **({"review_reason": n.get("invalidation_reason") or "",
                "coverage_corrected": coverage_corrected(n)}
               if n.get("status") == "needs_review" else {}),
        }

    scope_style = ""
    if scope == "host":
        scope_style = (
            f" This is a HOST report"
            + (f" for host={host}." if host else ".")
            + " Write about the findings recorded for this host, never about "
            "the case as a whole. Write no recommendations and no next steps: "
            "the response plan is listed by code."
        )
    elif scope == "estate":
        scope_style = (
            " This is an ESTATE report. Include cross-host synthesis when "
            "findings show multi-host impact."
        )

    anti = ""
    if section_id == "exec_summary":
        anti = (
            " Executive Summary: a short plain account for management, no "
            "identifiers; NO Supporting Evidence blocks; NO full finding "
            "restatement; next steps are written by code, not here."
        )
    elif section_id == "key_findings":
        anti = (
            " Key Findings: compact table rows only (F-id, confidence, host, "
            "one-line statement). No Evidence. Detail lives in Detailed Findings."
        )
    elif section_id == "detailed_findings":
        anti = (
            " Detailed Findings: write Summary and Assessment only for each "
            "F-id. Do NOT invent raw log lines — Supporting Evidence is "
            "injected deterministically after your prose."
        )
    elif section_id == "timeline":
        anti = (
            " Attack Timeline: compact chronological table with F-id refs; "
            "no raw timeline dumps; no Evidence blocks."
        )
    elif section_id == "recommendations":
        anti = (
            " Recommendations: tie each item to F-/G- ids; no Evidence blocks."
        )
    elif section_id == "gaps":
        flagged = [c for c in (sec.get("priority_claim_ids") or [])]
        anti = (
            " Evidence Gaps: write about what is MISSING or unresolved"
            + (f" — the gap-flagged findings are {', '.join(flagged[:12])}"
               if flagged else "")
            + ". You are shown "
            + ("the findings recorded for this host" if scope == "host"
               else "every current finding so you can see the state of the case")
            + ": do NOT characterise the investigation as a whole "
            "from the gaps (no 'nothing has been confirmed', no 'the case "
            "rests on one source', no 'no disk image has been referenced') "
            "unless the findings you were given actually say so. A finding with "
            "status needs_review is under review (its review_reason says why): name "
            "it as under review; a limitation whose review_reason says 'coverage "
            "corrected' is not a standing gap."
        )

    claims = _nodes(sec.get("claim_ids") or [])
    conclusions = _nodes(sec.get("conclusion_ids") or [])
    conflicts = _nodes(sec.get("conflict_ids") or [])
    # Evidence Gaps discloses every current claim whose stored citation
    # status is not shown or own words, wherever the claim is bound: the
    # pre-report warning names them all, and the report must list them all.
    flagged: list[dict] = []
    if section_id == "gaps":
        from core.claim_graph import is_current_belief
        bound = {n["id"] for n in claims}
        for i, n in (graph.get("nodes") or {}).items():
            if (isinstance(n, dict) and n.get("kind") == "claim" and i not in bound
                    and n.get("citation_status") in _FLAGGED_CITATION_STATUSES
                    and is_current_belief(n) and in_scope(n)):
                flagged.append(_project(i, n))

    resolved_evidence: dict[str, Any] = {}
    if section_id == "detailed_findings":
        try:
            from core.evidence_resolver import resolve_nodes_evidence
            # The graph's nodes, not their projections: the resolver reads
            # the stored citation records and the cited call ids, which the
            # projection leaves out of the prompt.
            resolved_evidence = resolve_nodes_evidence(
                case_dir, [get_node(graph, n["id"]) or n for n in [*claims, *conclusions]],
            )
        except Exception:
            resolved_evidence = {}

    title = sec.get("title") or section_title(section_id, language)

    return {
        "section_id": section_id,
        "title": title,
        "case_dir": str(case_dir),
        "report_scope": scope,
        "report_host": host,
        "report_language": language,
        "engagement": engagement_block(case_dir),
        "claim_ids": [n["id"] for n in claims],
        "conclusion_ids": [n["id"] for n in conclusions],
        "conflict_ids": [n["id"] for n in conflicts],
        "evidence_ids": sec.get("evidence_ids") or [],
        "claims": claims,
        "conclusions": conclusions,
        "conflicts": conflicts,
        "withdrawn": (withdrawn_finding_lines(graph, language, include=in_scope,
                                              fids=load_index(case_dir).get("by_node_id"))
                      if section_id == "appendix" else []),
        "flagged_claims": flagged,
        "resolved_evidence": resolved_evidence,
        "finding_tactics": tactics_map,
        "style": (
            "DFIR investigation notes. "
            + language_instruction(language)
            + " Do NOT invent, paraphrase, or reconstruct raw log lines. "
            "Never say 'was not compromised'; use available-evidence wording. "
            "Cite finding_id (F-NNN) and claim/conclusion ids when present."
            + anti
            + scope_style
        ),
    }


def _citation_gap_line(n: dict, fid: str, stmt: str) -> str:
    """The Evidence Gaps line for a claim's stored citation status (one
    value, read here and by the dashboard): a finding no tool output shows,
    one resting on the run's own words, or one whose values are each shown
    but in no one record (shown_apart: never worded as missing evidence),
    is disclosed beside its recorded tier; "" for any other status. The
    stored detail is printed as it was rendered with the status
    (citation_support.citation_detail_text): for not_shown only the values
    no output holds. A node without one gets the line over all its values."""
    cstatus = str(n.get("citation_status") or "")
    if cstatus not in _FLAGGED_CITATION_STATUSES:
        return ""
    if cstatus == "own_words":
        return f"{fid}: rests only on the run's own words (it cites findings, not tool output)."
    detail = str(n.get("citation_detail") or "")
    if detail.startswith("a hash bound to a file"):
        return f"{fid}: {detail}."
    if cstatus == "shown_apart":
        return f"{fid}: " + (detail or "tool output shows the values it names; Atlas's row check finds no "
                             "one row or block holding them together") + "."
    if detail:
        return f"{fid}: {detail}."
    named, absence = "", False
    try:
        from tools._gates.citation_support import claim_terms, is_absence_claim
        absence = is_absence_claim(stmt)
        terms = claim_terms(stmt, host=str(n.get("host") or ""))
        named = ", ".join(sorted(e.split(":", 1)[1] for e in terms["strong"])
                          + sorted(terms["times"]))[:200]
    except Exception:  # noqa: BLE001
        named = ""
    if absence:
        return f"{fid}: no complete search in the trace grounds what it says is missing."
    return (f"{fid}: no tool output in the trace shows what it names"
            + (f" ({named})." if named else "."))


def deterministic_section_generator(
    context: dict[str, Any],
    manifest_section: dict[str, Any],
) -> str:
    """Fallback section writer from Current Investigation State (no LLM).

    Used when LLMHUB_API_KEY is unset or the LLM call fails — keeps
    investigation-driven reporting reliable. Prose is structured from
    beliefs; the LLM path remains preferred when available.
    """
    from core.report_i18n import t

    lang = context.get("report_language") or "en"
    title = context.get("title") or context.get("section_id") or "Section"
    sid = context.get("section_id") or ""
    lines = [f"## {title}", ""]
    conclusions = context.get("conclusions") or []
    claims = context.get("claims") or []
    conflicts = context.get("conflicts") or []
    resolved = context.get("resolved_evidence") or {}

    def _fid(n: dict) -> str:
        # The node's own number, by the report's print rule
        # (core.finding_index.retire_word): a belief retired since the
        # sections were bound prints its number only with its retire word.
        from core.finding_index import retire_word
        fid, word = n.get("finding_id"), retire_word(n.get("status")) if n.get("status") else ""
        return (f"{fid} {t(word, lang)}" if fid and word else fid) or n.get("id") or "?"

    if sid == "appendix":
        lines.append("### Conflicts")
        lines.append("")
        if not conflicts:
            lines.append(t("no_conflicts", lang))
            lines.append("")
        for c in conflicts:
            lines.append(
                f"- **{c.get('id')}** ({c.get('confidence') or 'n/a'}): "
                f"{(c.get('statement') or '').strip()}"
            )
            if c.get("reasoning"):
                lines.append(f"  - {t('assessment', lang)}: {c['reasoning'][:400]}")
            lines.append("")
        if context.get("withdrawn"):
            lines += [f"### {t('withdrawn_findings', lang)}", "", *context["withdrawn"], ""]
        lines.append("### Method notes")
        lines.append("")
        lines.append(
            "Beliefs and evidence resolve from Current Investigation State "
            "(.atlas/). Supporting Evidence is provenance-first (record_ref → "
            "call_id → artifact+locator); correlated matches are labeled."
        )
        lines.append("")
    elif sid == "gaps":
        gaps: list[str] = []
        citation_lines: list[str] = []
        from core.dependency_index import COVERAGE_REVIEW_NOTE, coverage_corrected
        from core.evidence_noise import looks_like_evidence_gap_statement
        for n in conclusions + claims:
            fid = _fid(n)
            if coverage_corrected(n):
                # The coverage it states is what the recount corrected: not
                # a standing gap.
                gaps.append(f"{fid}: {COVERAGE_REVIEW_NOTE}")
                continue
            for g in n.get("gaps") or []:
                if g and g not in gaps:
                    gaps.append(f"{fid}: {g}")
            if n.get("status") == "needs_review":
                gaps.append(
                    f"{fid}: needs_review — re-validate against current evidence"
                )
            stmt = (n.get("statement") or "").strip()
            if looks_like_evidence_gap_statement(stmt):
                # Use the statement itself as a limitation bullet.
                snippet = stmt[:240] + ("…" if len(stmt) > 240 else "")
                entry = f"{fid}: {snippet}"
                if entry not in gaps:
                    gaps.append(entry)
            elif (n.get("confidence") or "").upper() == "UNCONFIRMED":
                entry = (
                    f"{fid}: UNCONFIRMED — "
                    f"{stmt[:200]}{'…' if len(stmt) > 200 else ''}"
                )
                if entry not in gaps:
                    gaps.append(entry)
            line = _citation_gap_line(n, fid, stmt)
            if line and line not in citation_lines:
                citation_lines.append(line)
        # Flagged claims bound to other sections get their status line too.
        for n in context.get("flagged_claims") or []:
            line = _citation_gap_line(n, _fid(n), (n.get("statement") or "").strip())
            if line and line not in citation_lines:
                citation_lines.append(line)
        if not gaps and not citation_lines:
            lines.append(t("no_gaps", lang))
            lines.append("")
        else:
            # Every citation line is listed: the pre-report warning promises
            # each flagged finding a line here.
            for g in gaps[:40] + citation_lines:
                lines.append(f"- {g}")
            lines.append("")
    elif sid == "scope_evidence":
        scope = (context.get("report_scope") or "case").lower()
        host = context.get("report_host") or ""
        if scope == "host" and host:
            lines.append(f"- Host scope: `{host}`")
        else:
            lines.append("- Scope: estate / case-level synthesis")
        lines.append(
            "- Evidence sources: tool outputs under analysis/, optional "
            "master_timeline.tsv, Claim Graph evidence references."
        )
        lines.append(
            "- Investigation SoT: `.atlas/` (claims, conclusions, conflicts, "
            "journal) — this report is a projection only."
        )
        lines.append("")
    elif sid == "key_findings":
        nodes = conclusions or claims
        if not nodes:
            lines.append("*No current findings.*")
            lines.append("")
        else:
            lines.append("| ID | Confidence | Host | Statement |")
            lines.append("|----|------------|------|-----------|")
            for n in nodes:
                stmt = (n.get("statement") or "").replace("|", "/").strip()
                if len(stmt) > 120:
                    stmt = stmt[:117] + "..."
                host = (n.get("host") or "—").replace("|", "/")
                conf = n.get("confidence") or "UNCONFIRMED"
                if n.get("status") == "needs_review":
                    conf += f", {t('under_review', lang)}"
                fid = _fid(n)
                anchor = fid.lower().replace(" ", "-")
                lines.append(
                    f"| [{fid}](#{anchor}) | {conf} | {host} | {stmt} |"
                )
            lines.append("")
    elif sid == "exec_summary":
        nodes = conclusions or claims
        if not nodes:
            lines.append("*No current findings to summarize.*")
            lines.append("")
        else:
            # Management reads this: a short plain paragraph, no identifiers.
            from core.answer_synthesis import _plain_headline, _hosts_in, _timespan
            rank = {"CONFIRMED": 4, "LIKELY": 3, "SUSPECTED": 2, "UNCONFIRMED": 1}
            top = sorted(nodes, key=lambda n: -rank.get(str(n.get("confidence") or "").upper(), 0))
            firm = [n for n in top if rank.get(str(n.get("confidence") or "").upper(), 0) >= 3]
            hosts = _hosts_in(nodes); span = _timespan(nodes)
            heads = [_plain_headline(n.get("statement") or "", limit=110) for n in (firm or top)[:3]]
            heads = [h for h in heads if h]
            of_host = str(context.get("report_host") or "") if context.get("report_scope") == "host" else ""
            if of_host:
                # A host report speaks of its host's findings, never of the
                # investigation: the slice is not the case.
                lead = f"On {of_host}, {len(nodes)} finding(s) are recorded"
                lead += f" over {span}" if span else ""
                lead += (f"; {len(firm)} of them are well supported." if firm
                         else "; none is firmly established yet.")
            else:
                lead = (f"The investigation covered {', '.join(hosts[:3])}" if hosts else "The investigation")
                lead += f" over {span}" if span else ""
                lead += (f" and established {len(firm)} well-supported finding(s) out of {len(nodes)}."
                         if firm else f" and recorded {len(nodes)} finding(s), none yet firmly established.")
            lines.append(lead)
            if heads:
                lines.append(("What they state, in brief: " if of_host else "What happened, in brief: ")
                             + "; ".join(heads) + ".")
            if conflicts:
                lines.append(f"{len(conflicts)} finding(s) are in open conflict and are being re-examined.")
            lines.append("The Key Findings and Detailed Findings sections carry the technical detail.")
            lines.append("")
    elif sid == "timeline":
        nodes = conclusions or claims
        lines.append("| Time / Qualifier | Finding | Statement |")
        lines.append("|-----------------|---------|-----------|")
        for n in nodes:
            tq = (n.get("temporal_qualifier") or "—").replace("|", "/")
            if len(tq) > 40:
                tq = tq[:37] + "..."
            stmt = (n.get("statement") or "").replace("|", "/").strip()
            if len(stmt) > 100:
                stmt = stmt[:97] + "..."
            lines.append(f"| {tq} | {_fid(n)} | {stmt} |")
        if not nodes:
            lines.append("| — | — | *No dated findings* |")
        lines.append("")
    elif sid == "recommendations":
        # The response plan the run recorded, ordered and with its basis on
        # every line — never advice written for the occasion.
        from core.recommendations import build_catalog, render_markdown
        case_dir = context.get("case_dir") or ""
        catalog = build_catalog(case_dir) if case_dir else {"recommendations": []}
        lines.extend(render_markdown(
            catalog, lang,
            host=str(context.get("report_host") or ""),
            report_scope=(context.get("report_scope") or "case").lower(),
        ))
        # Mitigations with nothing to act on are references, listed once.
        if case_dir:
            from core.recommendations import hardening_references
            lines.extend(hardening_references(case_dir, lang))
    else:
        # detailed_findings (and any unexpected section)
        # Every bound finding gets its block, a claim beside the conclusions:
        # the report prints both.
        nodes = [*conclusions, *claims]
        if not nodes and not conflicts:
            lines.append(
                "*No bound beliefs for this section in Current Investigation State.*"
            )
            lines.append("")
        for n in nodes:
            conf = n.get("confidence") or "UNCONFIRMED"
            if n.get("status") == "needs_review":
                conf += f", {t('under_review', lang)}"
            nid = n.get("id") or ""
            fid = _fid(n)
            anchor = fid.lower().replace(" ", "-")
            lines.append(f'<a id="{anchor}"></a>')
            lines.append("")
            # A heading is a name, not the finding's full text, which would be
            # truncated mid-word and repeated verbatim under Summary.
            from core.answer_synthesis import headline as _headline
            _stmt = (n.get("statement") or "").strip()
            # Same shape the model is asked for ("### F-NNN — short title");
            # the assembler adds the tier.
            lines.append(f"### {fid} — {_headline(_stmt) or _stmt}")
            lines.append("")
            lines.append(f"**{t('summary', lang)}**")
            lines.append("")
            lines.append((n.get("statement") or "").strip() or "(none)")
            lines.append("")
            # The recorded reasoning, whole; a finding without one gets no
            # Assessment block (a sentence put here would be parsed and
            # printed as the finding's assessment).
            if n.get("reasoning"):
                lines += [f"**{t('assessment', lang)}**", "", str(n["reasoning"]), ""]
            lines.append(f"**{t('confidence', lang)}:** {conf}")
            lines.append("")
            tactics = n.get("tactics") or []
            if tactics:
                lines.append(f"**{t('mitre', lang)}:** {', '.join(tactics)}")
                lines.append("")
            if n.get("host"):
                lines.append(f"**{t('host', lang)}:** {n['host']}")
                lines.append("")
            lines.append(f"**{t('supporting_evidence', lang)}**")
            lines.append("")
            pack = resolved.get(nid) if isinstance(resolved, dict) else None
            if pack:
                from core.evidence_resolver import format_evidence_markdown
                lines.append(format_evidence_markdown(pack, language=lang).rstrip())
            else:
                evid = n.get("evidence") or []
                if evid:
                    from core.forensic_citation import strip_machine_citation_mark
                    lines.append(
                        "*Deterministic evidence resolution unavailable; "
                        "retained references only:*"
                    )
                    for e in evid[:8]:
                        if isinstance(e, dict):
                            lines.append(
                                f"- `{e.get('artifact', '')}` "
                                f"{strip_machine_citation_mark(str(e.get('locator', '')))} "
                                f"call_id={e.get('call_id') or ''}".strip()
                            )
                else:
                    lines.append(
                        "*Supporting raw event(s) could not be deterministically "
                        "resolved; no evidence references on this node.*"
                    )
            lines.append("")
            trace_bits = [fid, nid]
            for e in (n.get("evidence") or []):
                if isinstance(e, dict) and e.get("call_id"):
                    trace_bits.append(f"call:{e['call_id']}")
            lines.append(
                f"**{t('trace', lang)}:** {', '.join(str(bit) for bit in trace_bits)}"
            )
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


# After a section generation fails, the provider is not tried again for this
# long; the remaining sections take the deterministic stub at once.
PROVIDER_COOLDOWN_SECONDS = 600.0
_PROVIDER_DOWN_UNTIL = [0.0]


# Set when a stopping run is told to stop again: narrative sections are
# skipped in favour of their deterministic stubs so the report still lands.
HURRY = threading.Event()


def _trace(method: str, *args: Any, **kwargs: Any) -> None:
    # Best effort: the CLI regenerates sections without a trace configured,
    # and a failed trace write must never cost a section its prose.
    try:
        from core.execution_log import log
        getattr(log, method)(*args, **kwargs)
    except Exception:  # noqa: BLE001
        pass


class NarrativeNotWritten(RuntimeError):
    """The provider answered a narrative call with no usable text: it
    declined the request (``declined``), sent nothing (``no_reply``) or was
    cut at the completion limit (``not_completed``). The answer says
    nothing about whether the provider can be reached."""

    def __init__(self, why: str, detail: str):
        super().__init__(detail)
        self.why = why


# Why a narrative was not written by the model: the three classes above, a
# finished reply that could not be stored for the finding asked (it heads
# another or a second finding, or holds no Summary or Assessment), a unit
# left unasked after one that ended the asking, a provider that could not
# be used (transport, auth, configuration, cooldown), a stopping run.
NARRATIVE_WHYS = ("declined", "no_reply", "not_completed", "unusable", "not_asked", "provider_unavailable",
                  "stop_requested")


def _attempt(context: dict[str, Any], manifest_section: dict[str, Any]) -> tuple[str, dict[str, str] | None]:
    """One narrative call under the fallback ladder: (prose, None) when the
    model wrote it, else ("", {why, detail}). A stopping run and a provider
    in its cooldown answer at once, with no call. A call the provider
    answered without a usable section and one that outran its budget arm
    no cooldown (the next call is another request and may be answered);
    every other failure does, so the remaining sections do not each wait
    out a network timeout."""
    import time as _time
    if HURRY.is_set():
        return "", {"why": "stop_requested", "detail": "stop requested during report writing"}
    if _time.monotonic() < _PROVIDER_DOWN_UNTIL[0]:
        return "", {"why": "provider_unavailable", "detail": "provider unavailable (cooldown)"}
    try:
        prose = default_llm_section_generator(context, manifest_section)
    except NarrativeNotWritten as e:
        return "", {"why": e.why, "detail": " ".join(str(e).split())[:200]}
    except TimeoutError as e:
        return "", {"why": "not_completed", "detail": f"{type(e).__name__}: {str(e)[:200]}"}
    except Exception as e:  # noqa: BLE001
        _PROVIDER_DOWN_UNTIL[0] = _time.monotonic() + PROVIDER_COOLDOWN_SECONDS
        return "", {"why": "provider_unavailable", "detail": f"{type(e).__name__}: {str(e)[:200]}"}
    if not (prose or "").strip():
        return "", {"why": "no_reply", "detail": "the generator returned no text"}
    return prose, None


def _written_narratives(prose: str) -> set[str]:
    """The F-ids ``prose`` holds a narrative for: a block the report's
    parser reads a summary or an assessment from. A heading alone is not
    one."""
    from core.report_assemble import parse_finding_narratives
    return {fid for fid, nar in parse_finding_narratives(prose).items() if nar.get("summary") or nar.get("assessment")}


def _narrative_units(context: dict[str, Any]) -> list[dict[str, Any]]:
    """The context's findings Detailed Findings prints a narrative for, in
    its order: those the assembler prints (core.report_assemble.
    printed_findings: no open question, no folded twin or restated claim).
    A context without a case counts every finding that is no open
    question."""
    nodes = {str(n.get("finding_id")): n
             for n in [*(context.get("conclusions") or []), *(context.get("claims") or [])] if n.get("finding_id")}
    from core.report_assemble import _is_open_question_claim, printed_findings
    if context.get("case_dir"):
        try:
            printed = printed_findings(context["case_dir"], context.get("report_scope") or "case",
                                       context.get("report_host") or "")[0]
            return [nodes[fid] for fid in (str(f.get("finding_id")) for f in printed) if fid in nodes]
        except Exception:  # noqa: BLE001 - the printed set unread: every finding of the context
            pass
    return [n for n in nodes.values() if not _is_open_question_claim(n)]


_UNIT_HEADER_RE = re.compile(r"(?m)^[ \t]*#{1,6}[ \t]*(F-\d+)\b[^\n]*\n?")


def _unit_block(node: dict[str, Any], reply: str) -> tuple[str, str]:
    """(block, "") for the reply to a one-finding call, or ("", why not).
    The block is stored under the finding it was asked for: its header is
    written here (the reply's own title kept when its header names that
    finding, no title when the reply gave none), so a reply without a
    header line is kept and one that heads another or a second finding is
    not stored under this one."""
    fid = str(node.get("finding_id"))
    heads = _UNIT_HEADER_RE.findall(reply)
    if len(heads) > 1 or (heads and heads[0] != fid):
        return "", "the reply heads " + ", ".join(dict.fromkeys(heads)) + f", asked for {fid} alone"
    title = ""
    if heads:
        m = _UNIT_HEADER_RE.search(reply)
        title = re.sub(r"^[\s—\-:·]+", "", m.group(0).split(fid, 1)[1]).strip()
        reply = reply[:m.start()] + reply[m.end():]
    # The model's title or none: a name written here by code would be read
    # back, shown and kept as the title the report role gave the finding.
    block = f"### {fid}" + (f" — {title}" if title else "") + f"\n\n{reply.strip()}\n"
    if fid not in _written_narratives(block):
        return "", "the reply holds no Summary or Assessment block"
    return block, ""


def _findings_narratives(context: dict[str, Any], manifest_section: dict[str, Any]) -> str:
    """Detailed Findings, the finding being the unit of asking, of failing
    and of what is recorded as not written. The section is asked whole in
    one call; every printed finding that reply holds no narrative for is
    then asked alone, once, and its block is put after the reply. A
    section stored partly written (``stored_prose`` in the context) is not
    asked whole again: only its missing findings are. A section of one
    finding is that finding's own call and is not asked twice.

    The asking goes on past a finding the provider declined or answered
    without a narrative (the next finding is another request). It ends at
    the first one whose call did not complete (no reply, cut, outran its
    budget, provider or configuration failure, a stopping run): the rest
    are recorded as not asked. Each finding without a narrative is named
    in ``manifest_section["unwritten"]`` with why; the caller stores the
    section as incomplete and the next projection asks for those again."""
    prose = str(context.get("stored_prose") or "")
    whole: dict[str, str] | None = None
    # The whole call of a one-finding section is that finding's own call.
    alone = not prose.strip() and len(context.get("conclusions") or []) + len(context.get("claims") or []) == 1
    if not prose.strip():
        prose, whole = _attempt(context, manifest_section)
    units = _narrative_units(context)
    written = _written_narratives(prose)
    unwritten: dict[str, dict[str, str]] = {}
    blocks: list[str] = []
    # A whole call that found no usable provider, or a stopping run: no
    # finding is asked, each carries that reason.
    ended = whole if whole and whole["why"] in ("provider_unavailable", "stop_requested") else None
    ended_at = ""
    for node in units:
        fid = str(node["finding_id"])
        if fid in written:
            continue
        if ended is not None:
            unwritten[fid] = ended if not ended_at else {
                "why": "not_asked", "detail": f"the asking ended at {ended_at}: {ended['detail']}"[:240]}
            continue
        if alone:
            reply, gap = prose, whole
        else:
            kind = "conclusions" if node in (context.get("conclusions") or []) else "claims"
            reply, gap = _attempt({**context, "conclusions": [], "claims": [], kind: [node]}, manifest_section)
        if gap is None:
            block, problem = _unit_block(node, reply)
            if block:
                blocks.append(block)
                prose = "" if alone else prose
                continue
            gap = {"why": "unusable", "detail": problem}
        elif gap["why"] != "declined":
            ended, ended_at = gap, fid
        unwritten[fid] = gap
    if blocks:
        prose = (prose.rstrip() + "\n\n" if prose.strip() else "") + "\n".join(blocks)
    if unwritten:
        manifest_section["unwritten"] = unwritten
        first = next(iter(unwritten.items()))
        manifest_section["generator_error"] = (
            f"{len(unwritten)} of {len(units)} finding narratives not written; {first[0]}: {first[1]['detail']}")
    elif whole is not None and not prose.strip():
        # Nothing to write a narrative for and no reply: the stub, named.
        manifest_section["generator_error"] = whole["detail"]
    if prose.strip():
        manifest_section["generator"] = "llm"
        return prose
    manifest_section["generator"] = "deterministic_fallback"
    return deterministic_section_generator(context, manifest_section)


def _request_key(context: dict[str, Any]) -> str:
    """sha256 of the exact request a narrative section is asked with: the
    system and user text (every belief the section is shown is in it), the
    provider and the model. "" when it cannot be built."""
    try:
        from core import providers
        system, user, _c, _n = _section_request(context)
        provider = providers.resolve(providers.role_name("ATLAS_REPORT_PROVIDER", "ATLAS_AGENT_PROVIDER"))
        asked = "\0".join((GENERATOR_VERSION, str(getattr(provider, "name", "")),
                           str(getattr(provider, "model", "")), system, user))
        return hashlib.sha256(asked.encode("utf-8")).hexdigest()
    except Exception:  # noqa: BLE001 - no key: the section is asked
        return ""


def _kept_path(context: dict[str, Any]) -> Path:
    slot = "__".join((str(context.get("report_scope") or "case"), str(context.get("report_host") or ""),
                      str(context.get("section_id") or "")))
    return projection_dir(context["case_dir"]) / "narratives" / (re.sub(r"[^\w.\-]+", "_", slot) + ".json")


def _kept_narrative(context: dict[str, Any], key: str) -> str:
    """The narrative the model wrote for this deliverable's section when it
    was last asked this very request, "" otherwise. One file per
    (scope, host, section): the section store holds one deliverable at a
    time, and writing the reports of N hosts in a row would ask every
    unchanged section again. A request that differs in one character (a
    belief moved, the prompt or the model changed) is another key, so no
    text outlives what it was written from. A kept Detailed Findings that
    lacks a narrative for a finding now printed is not used."""
    try:
        body = json.loads(_kept_path(context).read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError):
        return ""
    prose = str(body.get("prose") or "") if body.get("request_sha256") == key else ""
    if prose and context.get("section_id") == "detailed_findings":
        written = _written_narratives(prose)
        if any(str(n.get("finding_id")) not in written for n in _narrative_units(context)):
            return ""
    return prose


def _keep_narrative(context: dict[str, Any], key: str, prose: str) -> None:
    try:
        path = _kept_path(context)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.tmp")
        tmp.write_text(json.dumps({
            "id": context.get("section_id"), "prose": prose, "format": "dfir_notes",
            "generated_at": _utcnow(), "generator_version": GENERATOR_VERSION,
            "report_scope": context.get("report_scope"), "report_host": context.get("report_host"),
            "request_sha256": key}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass    # not kept: the next projection asks again


def resilient_section_generator(
    context: dict[str, Any],
    manifest_section: dict[str, Any],
) -> str:
    """Prefer LLM for narrative sections; structural sections stay deterministic.

    Structural (never LLM-authored as final truth): key_findings, timeline,
    scope_evidence, appendix — these are rebuilt at assemble time anyway, but
    we still store deterministic stubs for section status.

    What the model did not write is named in ``manifest_section["unwritten"]``
    (per finding for Detailed Findings, ``"*"`` for a whole section), each
    with why and the provider's or the failure's own detail; the
    deterministic text stands in and the section is stored as incomplete.
    """
    sid = context.get("section_id") or ""
    # Recommendations are a projection of recorded recommendation nodes,
    # not prose: each line names what it rests on.
    if sid in ("key_findings", "timeline", "scope_evidence", "appendix",
               "recommendations"):
        return deterministic_section_generator(context, manifest_section)
    import sys
    manifest_section.pop("unwritten", None)
    manifest_section.pop("generator_error", None)
    # The same request answered before for this deliverable: its text, with
    # no call (before a stopping run or a provider cooldown is looked at).
    # Only text the model wrote in full is kept; a forced regeneration asks.
    key = _request_key(context) if context.get("case_dir") and not context.get("force_regenerate") else ""
    kept = _kept_narrative(context, key) if key else ""
    if kept:
        manifest_section["generator"] = "llm"
        return kept
    if sid == "detailed_findings":
        prose = _findings_narratives(context, manifest_section)
    else:
        prose, gap = _attempt(context, manifest_section)
        if gap is None:
            manifest_section["generator"] = "llm"
        else:
            # Ship the deterministic stub, but say so: a bullet-list executive
            # summary must not pass as written prose without anyone knowing.
            manifest_section["generator"] = "deterministic_fallback"
            manifest_section["generator_error"] = gap["detail"]
            manifest_section["unwritten"] = {"*": gap}
            prose = deterministic_section_generator(context, manifest_section)
    if key and manifest_section.get("generator") == "llm" and not manifest_section.get("unwritten") \
            and not manifest_section.get("generator_error"):
        _keep_narrative(context, key, prose)
    if manifest_section.get("unwritten"):
        print(f"[Atlas WARN] report section {sid}: not written by the model in full "
              f"({str(manifest_section.get('generator_error'))[:160]}); the recorded text stands in",
              file=sys.stderr)
    return prose


_TECHNICAL_RE = re.compile(
    r"(?i)\b(?:EID|Event\s*ID)\s*\d{3,5}|\bS-1-5-21(?:-\d+){3,4}|\b[0-9a-f]{32,64}\b|"
    r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\bF-\d{3}\b|\$MFT|\bAmcache|\bPrefetch\b|LogonType|"
    r"\b\w+\.(?:exe|dll|ps1|evtx|csv|vmdk|raw|hve|dat)\b|\bRecordNumber\b|\binode\b")


def technical_depth(text: str) -> list[str]:
    """Fragments that do not belong in a management summary."""
    return [m.group(0) for m in _TECHNICAL_RE.finditer(text or "")]


def _open_points_input(context: dict[str, Any]) -> str:
    """The summary prompt's list of the review points still open (blocker
    items on; core.work_order.open_points), its host's own in a host
    report: each is to be stated as not established, never as a finding.
    "" when none is open."""
    try:
        from core.deferred_intents import blocker_items_on
        if not blocker_items_on():
            return ""
        from core.execution_log import log as _plog
        from core.work_order import open_points, over_note
        host = str(context.get("report_host") or "") if context.get("report_scope") == "host" else ""
        rows = open_points(_plog, str(context.get("case_dir") or ""), host=host)
    except Exception:  # noqa: BLE001 - no list, no line
        return ""
    if not rows:
        return ""
    return ("\nNot established (a review named each and no evidence settled it): say in the uncertainty part that "
            "each is not established; never state one as a finding or as what happened:\n"
            + "\n".join(f"- {' '.join(p['text'].split())[:240]}{over_note(p.get('over') or [])}" for p in rows[:8]) + "\n")


def _section_request(context: dict[str, Any]) -> tuple[str, str, int, int]:
    """The request one narrative section is asked with: (system text, user
    text, claims sent, conclusions sent). Built apart from the asking so
    the same text is what is sent and what a kept narrative is keyed on
    (_request_key)."""
    from core.report_i18n import language_instruction

    lang = context.get("report_language") or "en"
    sid = context.get("section_id") or ""

    system = (
        "You are a DFIR investigator writing narrative sections of a forensic "
        "report from Current Investigation State only. "
        f"{language_instruction(lang)} "
        "NEVER invent events, timestamps, users, hosts, IPs, source files, "
        "line numbers, RecordRefs, Event IDs, commands, or processes. "
        "NEVER write Supporting Evidence blocks, raw log lines, or Attack "
        "Timeline tables — those are injected deterministically by code. "
        "A belief's confidence field and its tier_note are instructions to "
        "you, never report content: write each point at the belief's tier, "
        "and say nothing about how a statement is worded, about a tier_note "
        "or about a grading rule."
    )

    def _slim(nodes: list) -> list:
        from core.tier_words import above, said
        out = []
        for n in nodes:
            out.append({
                **{k: n.get(k) for k in (
                    "id", "finding_id", "kind", "confidence", "statement",
                    "reasoning", "host", "scope", "temporal_qualifier",
                    "tactics", "gaps",
                )},
                **{k: n[k] for k in _CITATION_FIELDS if n.get(k) is not None},
            })
            # A statement worded above the tier its belief is recorded at
            # (the tier moves after the statement is written): the one datum
            # that binds the word to the belief for every narrative section.
            words = above(str(n.get("statement") or ""), str(n.get("confidence") or ""))
            if words:
                out[-1]["tier_note"] = (f"its statement says {said(words)}; its confidence field, "
                                        f"{str(n.get('confidence')).upper()}, is its grade")
        return out

    claims = _slim(context.get("claims") or [])
    conclusions = _slim(context.get("conclusions") or [])

    if sid == "detailed_findings":
        user = (
            f"Section: Detailed Findings narratives only\n"
            f"Language: {lang}\n"
            f"Report scope: {context.get('report_scope')} "
            f"host={context.get('report_host') or '(n/a)'}\n\n"
            f"For EACH finding below, write Markdown of this exact shape:\n\n"
            f"### F-NNN — short title\n\n"
            f"**Summary**\n\n"
            f"<2-4 sentence narrative>\n\n"
            f"**Assessment**\n\n"
            f"<forensic analysis: what happened, why relevant, how evidence "
            f"supports the conclusion, relation to attack progression, "
            f"uncertainty>\n\n"
            f"**Confidence:** <tier>\n\n"
            f"Do NOT include Supporting Evidence, Trace, MITRE tables, or "
            f"raw events. Do NOT invent facts beyond the provided statements "
            f"and reasoning. Grade each finding by its confidence field and word "
            f"its Summary and Assessment at that tier (LIKELY: likely, not confirmed; "
            f"SUSPECTED: suspected or possible, not likely): a tier word in its statement (a tier_note "
            f"marks one) does not raise it.\n\n"
            f"Conclusions:\n{json.dumps(conclusions, indent=2)}\n\n"
            f"Claims:\n{json.dumps(claims, indent=2)}\n"
        )
    elif sid == "exec_summary":
        block = context.get("engagement") or {}
        # A host report's summary is about its host. The brief's question and
        # requests are the case's, answered by code from every host: the host
        # prompt carries neither and asks for no ruling on them, and what the
        # slice does not state is left out, never ruled "not established".
        of_host = context.get("report_scope") == "host"
        stated = engagement_lines({**block, "question": "", "requests": []} if of_host else block)
        if of_host:
            asked = (
                f"Write the summary of the HOST report for {context.get('report_host') or 'this host'}, "
                "for MANAGEMENT: a brief, plain-language account of what the findings "
                "recorded for this host establish about it, for readers who will not "
                "read the rest. Take the room a clear account needs — a few short "
                "paragraphs, never a forced summary: (1) what the findings establish "
                "about this host and when, in one or two sentences; (2) what on it "
                "they affected, as far as they say — data, accounts, people; (3) what "
                "is still uncertain on it: what they leave open (their gaps). Say "
                "nothing about the case as a "
                "whole and do not answer the brief's questions: those are answered "
                "from every host by code, below this summary and in the case report. "
                "Name another host only as a finding listed below states it. "
                f"The brief's frame, field by field; describe the host in it and in nothing more:\n{stated}\n"
                "How an account, a system or a person was used, by whom, and "
                "whether it was compromised, misused or attacked is said only where "
                "a Conclusion or Claim below states it; otherwise leave it out: what "
                "this host's findings leave open is their gaps. ")
        else:
            asked = (
                f"Write the Executive Summary for MANAGEMENT: a brief, plain-language "
                f"account of what the findings establish, for readers who will not "
                f"read the rest. Take the room a clear account needs — a few short "
                f"paragraphs, never a forced summary: (1) what happened and when, in "
                f"one or two sentences; (2) what it affected, as far as the findings "
                f"say — systems by their role (the file server, the web server), "
                f"data, accounts, people; (3) what is still uncertain. "
                + f"The brief's frame, field by field; describe the case in it and in nothing more:\n{stated}\n"
                + "How an account, a system or a person was used, by whom, and "
                "whether it was compromised, misused or attacked is said only where "
                "a Conclusion or Claim below states it; otherwise say that it is not "
                "established. ")
        user = (
            asked
            + "Write no next steps and no recommendations: they are "
            "listed by code from the recorded response plan, under this summary. "
            f"NO technical depth: no event ids, log names, tool names, file paths, "
            f"hashes, SIDs, IP addresses, record numbers, extensions or F-id "
            f"citations — all of that belongs in Detailed Findings. State "
            f"confidence in words, by each belief's confidence field (CONFIRMED: "
            f"confirmed; LIKELY: likely; SUSPECTED: suspected; UNCONFIRMED: unconfirmed), never "
            f"by a tier word in its statement (a tier_note marks one). Language: {lang}.\n\n"
            f"Conclusions:\n{json.dumps(conclusions, indent=2)}\n\n"
            f"Claims:\n{json.dumps(claims, indent=2)}\n\n"
            f"Conflicts:\n{json.dumps(context.get('conflicts'), indent=2)}\n"
            + _open_points_input(context)
        )
    elif sid == "gaps":
        user = (
            f"Write the Evidence Gaps and Open Questions section. Language: "
            f"{lang}.\n\n"
            f"CRITICAL: The Claims/Conclusions lists below ARE the registered "
            f"findings. NEVER write that there are no findings, no claims, no "
            f"timeline, or no identities if those lists are non-empty. Instead "
            f"synthesize real limitations from: (1) each claim's gaps[] field, "
            f"(2) UNCONFIRMED / evidence-gap statements, (3) missing artifact "
            f"categories named in the statements. Cite F-ids / claim ids. "
            f"Do not invent an empty investigation. Write no recommendations "
            f"and no next steps: what is to be done about a gap is listed by "
            f"code in the Recommendations section. A missing record is named "
            f"as what the findings lack, never as a step to take or as what "
            f"should be done.\n\n"
            f"Style: {context.get('style')}\n\n"
            f"Conclusions:\n{json.dumps(conclusions, indent=2)}\n\n"
            f"Claims:\n{json.dumps(claims, indent=2)}\n\n"
            f"Conflicts:\n{json.dumps(context.get('conflicts'), indent=2)}\n"
        )
    else:
        user = (
            f"Section: {context.get('title')} ({sid})\n"
            f"Report scope: {context.get('report_scope')} "
            f"host={context.get('report_host') or '(n/a)'}\n"
            f"Language: {lang}\n\n"
            f"Style: {context.get('style')}\n\n"
            f"Conclusions:\n{json.dumps(conclusions, indent=2)}\n\n"
            f"Claims:\n{json.dumps(claims, indent=2)}\n\n"
            f"Conflicts:\n{json.dumps(context.get('conflicts'), indent=2)}\n\n"
            "Write narrative Markdown for this section only. No Supporting "
            "Evidence blocks and no invented raw events."
        )
    return system, user, len(claims), len(conclusions)


def default_llm_section_generator(
    context: dict[str, Any],
    manifest_section: dict[str, Any],
) -> str:
    """AI-write narrative fields only (never raw evidence provenance)."""
    from core import providers

    sid = context.get("section_id") or ""

    # Structural sections must not be LLM-authored
    if sid in ("key_findings", "timeline", "scope_evidence", "appendix"):
        return deterministic_section_generator(context, manifest_section)

    system, user, n_claims, n_conclusions = _section_request(context)

    # Resolved through the registry so this path cannot drift onto a different
    # provider than the rest of the run.
    provider = providers.resolve(
        providers.role_name("ATLAS_REPORT_PROVIDER", "ATLAS_AGENT_PROVIDER"))
    if provider.key_missing:
        key_var = providers.var(provider.name, "API_KEY")
        raise RuntimeError(
            f"{key_var} not set — cannot AI-generate report section")
    if not provider.model:
        raise RuntimeError(
            f"no model configured for provider {provider.name!r}: set "
            f"{providers.var(provider.name, 'MODEL')}")

    def _ask(user_text: str) -> str:
        """One narrative section, over the same transport every other role uses."""
        from agent.llm import LLMHubClient
        client = LLMHubClient(
            base_url=getattr(provider, "base_url", ""),
            api_key=getattr(provider, "api_key", ""),
            model=getattr(provider, "model", ""),
            timeout=120, provider=getattr(provider, "name", ""))
        from agent.llm import one_answer_chat
        resp = one_answer_chat(
            client,
            [{"role": "system", "content": system},
             {"role": "user", "content": user_text}],
            role=_REPORT_ROLE,
            # Prose about evidence: the lower the temperature, the less the
            # model embroiders. Dropped automatically for an endpoint that
            # refuses the field.
            temperature=0.2)
        text = (resp.content or "").strip()
        refusal = getattr(resp, "refusal", None)
        if refusal is not None or resp.finish_reason == "refusal":
            # The provider declined: its category and explanation (its own
            # free text, bounded) go to the trace and the manifest. Read
            # before the empty check, which would name it an empty reply.
            given = {k: " ".join(str(v).split())[:160] for k, v in (refusal or {}).items()
                     if k in ("category", "explanation") and v}
            raise NarrativeNotWritten("declined", "the provider declined the request" + (
                " (" + "; ".join(f"{k}: {v}" for k, v in given.items()) + ")" if given else ""))
        if not text:
            # Empty after the ladder is a model that spent the budget
            # thinking. Raising hands the section to the caller's
            # deterministic fallback, which is a complete section.
            raise NarrativeNotWritten("no_reply", resp.starved_reason())
        if resp.finish_reason == "length":
            raise NarrativeNotWritten(
                "not_completed",
                "section cut off at the completion limit; using the "
                "deterministic section instead of half a sentence")
        return text
    # The socket timeout above only bounds a silent connection; the same
    # watchdog that abandons a stalled reason call bounds the whole answer,
    # and records the abandon in the trace itself.
    import sys
    import time as _time
    from core.paths import REPORT_SECTION_TIMEOUT
    from core.timeout import with_tool_timeout

    label = f"report_section:{sid}"
    ask = with_tool_timeout(REPORT_SECTION_TIMEOUT, label=label)(_ask)

    def _call(user_text: str) -> str:
        _trace("record_call_initiated", label, provider.name,
               {"model": provider.model, "prompt_chars": len(user_text),
                "claims": n_claims, "conclusions": n_conclusions})
        print(f"[Atlas] {label}: asking {provider.model} "
              f"({len(user_text)} chars, budget {REPORT_SECTION_TIMEOUT}s)",
              file=sys.stderr)
        t0 = _time.monotonic()
        try:
            out = ask(user_text)
        except Exception as e:  # noqa: BLE001 — traced, then handled by the caller
            _trace("record_call_abandoned", label,
                   f"{type(e).__name__}: {str(e)[:200]}")
            raise
        if isinstance(out, dict):
            raise TimeoutError(out.get("error") or f"{label} abandoned")
        elapsed = _time.monotonic() - t0
        _trace("record_tool_call", cmd=f"<py>:{label}", success=True,
               truncated=False, retries=0, exit_code=0,
               elapsed_seconds=round(elapsed, 1),
               stdout_excerpt=f"{len(out)} chars")
        print(f"[Atlas] {label}: {len(out)} chars in {elapsed:.0f}s",
              file=sys.stderr)
        return out

    prose = _call(user)
    if sid == "exec_summary":
        # A management summary that still quotes event ids or paths gets
        # one rewrite naming what to leave out; the second draft stands. A
        # rewrite that was not written leaves the first draft, which the
        # model did write, and the section says why (a failure other than
        # an unusable answer or the budget still arms the cooldown).
        tech = technical_depth(prose)
        if len(tech) > 2:
            try:
                prose = _call(user + "\n\nYour previous draft contained technical detail that must "
                              "not appear in a management summary: "
                              + ", ".join(sorted(set(tech))[:12])
                              + ". Rewrite it in plain language without any of these.")
            except Exception as e:  # noqa: BLE001
                if not isinstance(e, (NarrativeNotWritten, TimeoutError)):
                    _PROVIDER_DOWN_UNTIL[0] = _time.monotonic() + PROVIDER_COOLDOWN_SECONDS
                manifest_section["generator_error"] = (
                    "plain-language rewrite not written, the first draft stands: "
                    f"{type(e).__name__}: {' '.join(str(e).split())[:200]}")
    return prose


def regenerate_sections(
    case_dir: str | os.PathLike,
    *,
    section_ids: list[str] | None = None,
    generator: SectionGenerator | None = None,
    only_stale: bool = True,
    report_scope: str = "case",
    report_host: str = "",
) -> dict[str, Any]:
    """Regenerate section prose via AI (or injected/resilient generator).

    A section the model did not write in full (the generator left
    ``unwritten`` on it) is saved and stored as ``incomplete``: neither
    current (the next projection asks again) nor stale (its body is this
    state's). A Detailed Findings stored partly written for this very
    deliverable and these very beliefs hands its prose to the generator,
    which asks only for the findings still missing; for any other scope,
    host or belief set the section is asked whole."""
    gen = generator or resilient_section_generator
    manifest = load_manifest(case_dir)
    raw_targets = section_ids or list(manifest.get("section_order") or [])
    targets = [resolve_section_id(s) for s in raw_targets]
    # Deduplicate while preserving order
    seen: set[str] = set()
    targets = [s for s in targets if not (s in seen or seen.add(s))]
    done: list[str] = []
    errors: list[dict] = []

    for sid in targets:
        sec = manifest["sections"].get(sid)
        if not sec:
            continue
        if only_stale and sec.get("status") == "current":
            continue
        ctx = section_context(
            case_dir, sid,
            report_scope=report_scope,
            report_host=report_host,
        )
        if not only_stale:
            ctx["force_regenerate"] = True      # no kept narrative: every section is asked
        if (sid == "detailed_findings" and sec.get("status") == "incomplete" and sec.get("generator") == "llm"
                and (sec.get("report_scope") or "") == ctx["report_scope"]
                and (sec.get("report_host") or "").lower() == ctx["report_host"].lower()):
            stored = _load_section_body(case_dir, sid)
            if (stored.get("context_claim_ids") == ctx["claim_ids"]
                    and stored.get("context_conclusion_ids") == ctx["conclusion_ids"]):
                ctx["stored_prose"] = stored.get("prose") or ""
        was_unwritten = sec.pop("unwritten", None)
        try:
            prose = gen(ctx, sec)
            if not prose.strip():
                raise RuntimeError("generator returned empty prose")
            body = _save_section_body(case_dir, sid, prose, context=ctx)
            sec["status"] = "incomplete" if sec.get("unwritten") else "current"
            sec["content_sha256"] = body["content_sha256"]
            sec["generated_at"] = body["generated_at"]
            sec["generator_version"] = GENERATOR_VERSION
            sec["report_scope"] = (report_scope or "case").lower()
            sec["report_host"] = report_host or ""
            sec["claim_ids"] = ctx["claim_ids"]
            sec["conclusion_ids"] = ctx["conclusion_ids"]
            sec["conflict_ids"] = ctx["conflict_ids"]
            sec["evidence_ids"] = ctx["evidence_ids"]
            sec["binding_fingerprint"] = _section_fingerprint(sec)
            done.append(sid)
        except Exception as e:
            errors.append({"section_id": sid, "error": str(e)[:300]})
            sec["status"] = "stale"
            if was_unwritten and not sec.get("unwritten"):
                sec["unwritten"] = was_unwritten    # the stored body is still the one it describes

    save_manifest(case_dir, manifest)
    # One entry per section: its summary line and the names of what is
    # unwritten (F-ids, or "*" for the whole section), no per-finding text.
    fallbacks = [
        {"section_id": sid, "error": manifest["sections"][sid].get("generator_error"),
         **({"unwritten": list(manifest["sections"][sid]["unwritten"])}
            if manifest["sections"][sid].get("unwritten") else {})}
        for sid in done
        if manifest["sections"][sid].get("unwritten")
        or manifest["sections"][sid].get("generator") == "deterministic_fallback"
    ]
    return {
        "success": not errors or bool(done),
        "regenerated": done,
        "errors": errors,
        # Narrative sections the model did not write, or not in full: the
        # recorded text stands in and the section is stored incomplete, so
        # the next projection of this deliverable asks for it again.
        "fallbacks": fallbacks,
    }


def narrative_record(case_dir: str | os.PathLike) -> dict[str, Any]:
    """What the model did not write in the report assembled last, as the
    assembler recorded it beside the answer counts (core.report_assemble.
    _narrative_gaps): the deliverable (scope, host), the findings printed
    (``of``), the printed findings without a narrative and the sections
    not written, each with why. {} when no assembly recorded one."""
    try:
        rec = json.loads((projection_dir(case_dir) / "answers.json").read_text(encoding="utf-8")).get("narratives")
    except (OSError, ValueError, AttributeError):
        return {}
    return rec if isinstance(rec, dict) else {}


def narrative_gap_note(record: dict[str, Any]) -> str:
    """The one line the analyst model reads about a report whose narratives
    the report role did not all write (the write tool's reply, the
    pre-report check): what is missing in which deliverable and why, that
    the report stands and says so itself, and that nothing follows from it
    for the findings. "" when nothing is missing. The provider's own words
    are folded to one line and bounded."""
    from core.report_i18n import t

    def _class(gap: dict) -> str:
        why = str(gap.get("why") or "")
        return why if why in NARRATIVE_WHYS else "not_completed"

    def _detail(gap: dict) -> str:
        return " ".join(str(gap.get("detail") or "").split())[:160]

    def _why(fids: list[str], gaps: list[dict]) -> str:
        # One group per why class, so the line does not grow with the
        # findings: the detail when every gap of the class shares it, else
        # the class and the first finding's detail.
        cls, first = t(f"narr_why_{_class(gaps[0])}", "en"), _detail(gaps[0])
        if all(_detail(g) == first for g in gaps):
            return first or cls
        return f"{cls} (first, {fids[0]}: {first})" if first else cls

    # A ``stale`` gap (a block written for another statement, under a
    # section that stays current) is not asked again by a later write, so
    # this line, which says that is done, leaves it out; the report and the
    # run's disclosure still name it.
    unwritten = {k: g for k, g in (record.get("unwritten") or {}).items()
                 if not (isinstance(g, dict) and g.get("stale"))}
    sections = record.get("sections") or {}
    what: list[str] = []
    if unwritten:
        groups: dict[str, tuple[list[str], list[dict]]] = {}
        for fid, gap in unwritten.items():
            fids, gaps = groups.setdefault(_class(gap), ([], []))
            fids.append(str(fid))
            gaps.append(gap)
        what.append(f"the narratives of {len(unwritten)} of {record.get('of')} findings (" + "; ".join(
            ", ".join(fids[:12]) + (f" and {len(fids) - 12} more" if len(fids) > 12 else "") + f": {_why(fids, gaps)}"
            for fids, gaps in groups.values()) + ")")
    what += [f"the section {sid} ({_why([sid], [gap])})" for sid, gap in sections.items()]
    if not what:
        return ""
    scope, host = str(record.get("scope") or "case"), str(record.get("host") or "")
    where = (f"the report of host {host}" if scope == "host" and host
             else "the estate report" if scope == "estate" else "the case report")
    return (f"Not written by the report role in {where}: " + "; ".join(what) + ". The report stands: it prints "
            "the recorded statement and reasoning in their place and says so. Nothing is required for it: a later "
            "write of this report asks the report role again for what is missing, on its own. Change no finding "
            "for it.")


def report_inputs_at_render() -> bool:
    """ATLAS_REPORT_INPUTS_AT_RENDER: the next steps and the indicator files
    a report shows are prepared where every report is assembled
    (core.report_assemble.assemble_client_report), so no writer path (the
    projected report, the assembled one, the exit floor) renders without
    them. Off: each writer path prepares them itself."""
    from core.envfile import env_flag
    return env_flag("ATLAS_REPORT_INPUTS_AT_RENDER", True)


# Per case: the claim graph's fingerprint after the last preparation in this
# process, and its result. A close-out renders several reports in a row; the
# catalogue behind the indicator files costs seconds on a large case.
_PREPARED: dict[str, tuple[tuple, dict]] = {}


def _graph_fingerprint(case_dir) -> tuple:
    from core.claim_graph import claim_graph_path
    try:
        st = claim_graph_path(case_dir).stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return ()


def prepare_report_inputs(case_dir: str | os.PathLike) -> dict:
    """Record the next investigative steps that rest on what is still open,
    then write the indicator files the Indicators section points at; both
    are idempotent and local (no model call). Skipped when the claim graph
    is unchanged since the last preparation in this process and its files
    are still there. Returns the indicator files' result ({} when they could
    not be written). Never raises."""
    key = str(Path(case_dir).resolve())
    prior = _PREPARED.get(key)
    if prior and prior[0] and prior[0] == _graph_fingerprint(case_dir) \
            and Path(str(prior[1].get("markdown") or "/nonexistent")).is_file():
        return prior[1]
    out = _prepare_report_inputs(case_dir)
    _PREPARED[key] = (_graph_fingerprint(case_dir), out)
    return out


def _prepare_report_inputs(case_dir: str | os.PathLike) -> dict:
    try:
        from core.case_config import get_report_language
        from core.recommendations import derive_next_steps
        derive_next_steps(case_dir, get_report_language(case_dir))
    except Exception:  # noqa: BLE001 - the report is written whatever the plan does
        pass
    try:
        from core.ioc_catalog import write_indicator_files
        return write_indicator_files(case_dir) or {}
    except Exception:  # noqa: BLE001
        return {}


def render_markdown(
    case_dir: str | os.PathLike,
    *,
    report_scope: str = "case",
    report_host: str = "",
) -> str:
    """Assemble the client deliverable Markdown.

    Always uses the deterministic client assembler (TOC, Key Findings table,
    per-finding Supporting Evidence, curated Attack Timeline). LLM section
    bodies contribute narrative fields only (exec summary, finding
    Summary/Assessment, gaps, recommendations).
    """
    from core.report_assemble import assemble_client_report

    return assemble_client_report(
        case_dir,
        report_scope=report_scope or "case",
        report_host=report_host or "",
    )


def default_report_output_path(
    case_dir: str | os.PathLike,
    *,
    scope: str = "case",
    host: str = "",
    fmt: str = "markdown",
) -> str:
    """Preferred deliverable path under ``reports/``.

    Modern names: ``estate_report.md``, ``host_<HOST>_report.md``.
    Case-level fallback: ``<CASE_ID>_report.md`` (compat).
    """
    from core.paths import detect_case_id

    reports = Path(case_dir) / "reports"
    ext = {"markdown": ".md", "md": ".md", "html": ".html", "json": ".json",
           "pdf": ".pdf"}.get(
        (fmt or "markdown").lower(), ".md",
    )
    scope_l = (scope or "case").lower()
    host_s = (host or "").strip()
    if scope_l == "estate":
        return str(reports / f"estate_report{ext}")
    if scope_l == "host" and host_s:
        safe = re.sub(r"[^\w.\-]+", "_", host_s)
        return str(reports / f"host_{safe}_report{ext}")
    case_id = detect_case_id(case_dir) or "case"
    if (fmt or "").lower() == "json":
        return str(reports / f"{case_id}_report_projection.json")
    return str(reports / f"{case_id}_report{ext}")


def assemble_report(
    case_dir: str | os.PathLike,
    *,
    output_path: str | None = None,
    fmt: str = "markdown",
    report_scope: str = "",
    report_host: str = "",
) -> dict[str, Any]:
    """Render projection to a deliverable file.

    Formats: ``markdown`` (default), ``html``, ``pdf``, ``json`` (manifest +
    section bodies). LaTeX is not offered.

    The manifest's deliverable record: markdown, html and pdf move
    ``last_assembled_*`` to the file written; the json export moves
    nothing. Only the markdown file of a case report records a report
    stage, bound to it in ``report_stage_path``: ``complete`` when no
    section is stale or missing, else ``deterministic``. A section stored
    ``incomplete`` (deterministic text in place of the model's) counts as
    complete, which is the exit path's rule too. An html or pdf rendering
    leaves the stage on the Markdown file it was recorded for, the file a
    reader shows, and so does a host-scoped report: the stage slot is the
    case report's.
    """
    fmt_n = (fmt or "markdown").lower().strip()
    if fmt_n in ("md", "markdown"):
        fmt_n = "markdown"
    elif fmt_n not in ("html", "json", "pdf"):
        return {
            "success": False,
            "error": (
                f"format {fmt!r} not implemented yet — "
                "supported: markdown, html, pdf, json"
            ),
        }

    from core.claim_graph import infer_report_scope
    from core.paths import detect_case_id, assert_output_safe

    case_id = detect_case_id(case_dir)
    reports = Path(case_dir) / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest(case_dir)
    stale = [
        sid for sid, s in (manifest.get("sections") or {}).items()
        if s.get("status") == "stale"
    ]

    scope = (report_scope or "").strip().lower()
    host = (report_host or "").strip()
    if output_path and not scope:
        inferred = infer_report_scope(output_path, case_dir=case_dir)
        scope = inferred.get("scope") or "case"
        host = host or (inferred.get("host") or "")
    if not scope:
        scope = "case"

    if fmt_n == "json":
        sections_out: dict[str, Any] = {}
        for sid in (manifest.get("sections") or {}):
            body = _load_section_body(case_dir, sid)
            if body is not None:
                sections_out[sid] = body
        payload = {
            "schema": "atlas.report_projection.export",
            "case_id": case_id,
            "exported_at": _utcnow(),
            "manifest": manifest,
            "sections": sections_out,
        }
        text = json.dumps(payload, indent=2, default=str)
        if not output_path:
            output_path = default_report_output_path(
                case_dir, scope=scope, host=host, fmt="json",
            )
        assert_output_safe(output_path)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(text, encoding="utf-8")
        # An export of the projection is not the report: the deliverable
        # record and the class-state digest keep describing the report.
        return {
            "success": True,
            "output_path": output_path,
            "format": fmt_n,
            "bytes": len(text.encode("utf-8")),
            "stale_sections": stale,
            "incomplete_sections": [sid for sid, sec in (manifest.get("sections") or {}).items()
                                    if sec.get("status") == "incomplete"],
        }

    # The next steps and the indicator files are prepared before the report
    # is rendered (by the assembler itself under the switch).
    if not report_inputs_at_render():
        prepare_report_inputs(case_dir)
    md_text = render_markdown(
        case_dir, report_scope=scope, report_host=host,
    )
    if fmt_n == "markdown":
        if not output_path:
            output_path = default_report_output_path(
                case_dir, scope=scope, host=host, fmt="markdown",
            )
        assert_output_safe(output_path)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(md_text, encoding="utf-8")
        out_bytes = len(md_text.encode("utf-8"))
    elif fmt_n == "pdf":
        from core.report_pdf import render_pdf
        try:
            data = render_pdf(md_text, title=f"{case_id} report",
                              case_id=case_id)
        except RuntimeError as exc:
            # The renderer raises only for a missing package, and says how to
            # install it. A projection that already assembled must not lose
            # that message behind a traceback.
            return {"success": False, "error": str(exc)}
        if not output_path:
            output_path = default_report_output_path(
                case_dir, scope=scope, host=host, fmt="pdf",
            )
        assert_output_safe(output_path)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_bytes(data)
        out_bytes = len(data)
    else:  # html
        from agent.report import render_html
        html = render_html(md_text, title=f"{case_id} report")
        if not output_path:
            output_path = default_report_output_path(
                case_dir, scope=scope, host=host, fmt="html",
            )
        assert_output_safe(output_path)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(html, encoding="utf-8")
        out_bytes = len(html.encode("utf-8"))

    manifest = load_manifest(case_dir)
    manifest["last_assembled_at"] = _utcnow()
    manifest["last_assembled_path"] = output_path
    manifest["last_assembled_format"] = fmt_n
    manifest["class_state_digest"] = _class_digest(case_dir)
    if fmt_n == "markdown" and scope != "host":
        # The stage of the file just written, read from the manifest as it
        # is after the render (the render may regenerate or stale sections).
        from core.report_exit import STAGE_COMPLETE, STAGE_DETERMINISTIC
        pending = any(sec.get("status") in ("stale", "missing")
                      for sec in (manifest.get("sections") or {}).values())
        manifest["report_stage"] = STAGE_DETERMINISTIC if pending else STAGE_COMPLETE
        manifest["report_stage_at"] = manifest["last_assembled_at"]
        manifest["report_stage_reason"] = "assembled"
        manifest["report_stage_path"] = output_path
    save_manifest(case_dir, manifest)

    return {
        "success": True,
        "output_path": output_path,
        "format": fmt_n,
        "bytes": out_bytes,
        "stale_sections": [
            sid for sid, s in (manifest.get("sections") or {}).items()
            if s.get("status") == "stale"
        ],
        # Sections the model did not write in full (regenerate_sections).
        "incomplete_sections": [
            sid for sid, s in (manifest.get("sections") or {}).items()
            if s.get("status") == "incomplete"
        ],
    }


def sync_projection_after_plane_a(
    case_dir: str | os.PathLike,
    plane_a: dict[str, Any],
) -> dict[str, Any]:
    """Called from Plane A: rebind + mark stale. Does not call the LLM."""
    dirty = []
    for c in plane_a.get("affected_claims") or []:
        if c.get("id"):
            dirty.append(c["id"])
    for c in (plane_a.get("invalidation") or {}).get("marked") or []:
        dirty.append(c)
    result = mark_stale_sections(case_dir, dirty_node_ids=dirty)
    # First scan with empty graph: still create projection scaffold
    if plane_a.get("first_catalog_scan"):
        bind_claims_to_sections(case_dir)
        result = mark_stale_sections(case_dir, dirty_node_ids=dirty)
    return result
