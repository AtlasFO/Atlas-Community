"""Investigation Claim Graph — epistemic state for a case.

Separate from the execution trace (process/lineage audit). The LLM remains the
investigator; this module stores Observations / Claims / Hypotheses / Conflicts /
Conclusions for explainability, auditability, and incremental updates.

Storage: ``<case>/.atlas/claim_graph.json``

Schema + load/save + fail-open mirror from ``misc.record_finding``.
Later phases add promotion APIs, conflicts, gates, and report grounding.
"""
from __future__ import annotations

import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

SCHEMA_VERSION = "1.0"

NODE_KINDS = frozenset({
    "evidence",
    "observation",
    "claim",
    "hypothesis",
    "conflict",
    "conclusion",
    "recommendation",
})

# A recommendation is what the case tells the responder to do. It is a node
# like a conclusion so that it is versioned, superseded, snapshotted and
# projected with everything else — and, like an IOC, it is only as strong as
# the beliefs it rests on, which it must name.
# investigate: a next examination step, a preservation or legal-process
# request; escalate: a decision handed to someone else, and the mandatory
# escalations. gap: a step that rests on what is still open (a request
# part, an unexamined unit), not on a belief.
RECOMMENDATION_PHASES = ("contain", "eradicate", "recover", "harden", "investigate", "escalate")
RECOMMENDATION_URGENCIES = ("now", "soon", "later")
RECOMMENDATION_SCOPES = ("host", "network", "estate")
RECOMMENDATION_SOURCES = ("prior_knowledge", "derived", "recorded", "analyst", "gap")
_URGENCY_ORDER = {u: i for i, u in enumerate(RECOMMENDATION_URGENCIES)}
MAX_OBJECTS_SHOWN = 8
_AND_MORE = {"en": "and {n} more", "de": "und {n} weitere"}


def action_text(verb: str, objects: list[str], language: str = "en") -> str:
    """The verb phrase followed by its objects as the typed rows print
    them, at most a few with "and N more"."""
    if not objects:
        return verb
    shown = ", ".join(objects[:MAX_OBJECTS_SHOWN])
    extra = len(objects) - MAX_OBJECTS_SHOWN
    more = (" " + _AND_MORE.get(language if language in _AND_MORE else "en").format(n=extra)) if extra > 0 else ""
    return f"{verb}: {shown}{more}"
RECOMMENDATION_STATES = ("open", "done", "dismissed")

EDGE_TYPES = frozenset({
    "supports",
    "derived_from",
    "tests",
    "contradicts",
    "supersedes",
    "resolves",
    # claim to claim: a lower-tier finding that adds to a stronger one's
    # event (derived_from also links a claim to a recommendation)
    "refines",
})

# Epistemic lifecycle states (dashboard + incremental engine).
# Legacy aliases on load: active→unchanged, resolved→unchanged (non-conflict).
NODE_STATUSES = frozenset({
    "new",
    "unchanged",
    "updated",
    "needs_review",
    "conflict",
    "superseded",
    "withdrawn",
})
# Beliefs safe to cite as current conclusions/claims.
CURRENT_BELIEF_STATUSES = frozenset({"new", "unchanged", "updated"})
_STATUS_ALIASES = {
    "active": "unchanged",
    "resolved": "unchanged",
}
SCOPES = frozenset({"host", "estate"})
CONFIDENCE_TIERS = frozenset({
    "CONFIRMED", "LIKELY", "SUSPECTED", "UNCONFIRMED",
})

from core.store_lock import STORE_LOCK as _LOCK  # one lock with the task store and the ledger
_ID_PREFIX = {
    "evidence": "E",
    "observation": "O",
    "claim": "C",
    "hypothesis": "H",
    "conflict": "X",
    "conclusion": "N",
    "recommendation": "R",
}


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _norm_text(s: str) -> str:
    return " ".join((s or "").split()).lower()


def claim_graph_path(case_dir: str | os.PathLike) -> Path:
    return Path(case_dir).resolve() / ".atlas" / "claim_graph.json"


def empty_graph(case_id: str = "") -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id or "",
        "updated_at": _utcnow(),
        "nodes": {},
        "edges": [],
        "meta": {"next_seq": 1},
    }


def normalize_status(status: str | None, *, kind: str = "") -> str:
    """Map legacy/unknown statuses onto the current status vocabulary."""
    s = (status or "").strip().lower()
    if s in _STATUS_ALIASES:
        s = _STATUS_ALIASES[s]
    if kind == "conflict" and s in ("unchanged", "new", "updated", "active"):
        return "conflict"
    if s in NODE_STATUSES:
        return s
    return "unchanged"


def _quarantine_corrupt(path: Path) -> None:
    """Move an unreadable claim_graph.json aside instead of leaving it in
    place to be silently overwritten by the next save_graph() — losing
    every belief in the case with no trace anything went wrong."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    try:
        path.rename(path.with_name(f"{path.name}.corrupt-{stamp}"))
    except OSError:
        pass


def _normalize_graph(graph: Any) -> dict[str, Any]:
    """Drop what cannot be a node. A graph file with a corrupted entry — a
    null, a string, a dict with no id — would raise deep inside the first
    reader that touched it and end the run there. The entries that are
    nodes are kept; the count of what was dropped is recorded on the graph."""
    if not isinstance(graph, dict):
        return empty_graph()
    nodes = graph.get("nodes")
    if not isinstance(nodes, dict):
        graph["nodes"] = {}
        return graph
    dropped = 0
    clean: dict[str, Any] = {}
    for nid, node in nodes.items():
        if not isinstance(node, dict) or not str(node.get("id") or nid):
            dropped += 1
            continue
        node.setdefault("id", str(nid))
        node.setdefault("kind", "claim")
        node.setdefault("status", "new")
        if not isinstance(node.get("statement"), str):
            node["statement"] = str(node.get("statement") or "")
        if str(node.get("confidence") or "").upper() not in CONFIDENCE_TIERS:
            node["confidence"] = "UNCONFIRMED"
        clean[str(nid)] = node
    graph["nodes"] = clean
    if dropped:
        graph.setdefault("meta", {})["dropped_malformed_nodes"] = dropped
    # A conclusion is no stronger than its weakest basis (the conclusion
    # door): bounded on every load and save, so every reader reads the bound.
    try:
        from core.conclusion_door import apply_bounds
        apply_bounds(clean)
    except Exception:  # noqa: BLE001 - a graph is read whatever the bound does
        pass
    return graph


def load_graph(case_dir: str | os.PathLike) -> dict[str, Any]:
    path = claim_graph_path(case_dir)
    if not path.is_file():
        return empty_graph()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        _quarantine_corrupt(path)
        return empty_graph()
    if not isinstance(data, dict):
        _quarantine_corrupt(path)
        return empty_graph()
    data.setdefault("schema_version", SCHEMA_VERSION)
    data.setdefault("case_id", "")
    data.setdefault("nodes", {})
    data.setdefault("edges", [])
    data.setdefault("meta", {})
    data["meta"].setdefault("next_seq", 1)
    # Lazy migrate legacy statuses
    for n in data["nodes"].values():
        if isinstance(n, dict):
            n["status"] = normalize_status(n.get("status"), kind=n.get("kind", ""))
    return _normalize_graph(data)


def save_graph(case_dir: str | os.PathLike, graph: dict[str, Any]) -> Path:
    """Atomic write of the claim graph. Creates ``.atlas/`` as needed."""
    path = claim_graph_path(case_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    graph = _normalize_graph(dict(graph))
    graph["updated_at"] = _utcnow()
    graph["schema_version"] = SCHEMA_VERSION
    payload = json.dumps(graph, indent=2, ensure_ascii=False) + "\n"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(payload, encoding="utf-8")
    os.replace(tmp, path)
    try:
        # The frame follows the beliefs: every write lands here, so here a
        # belief that establishes an incident under a neutral brief is
        # noted (core.indicators.note_evidence_frame). Never fails a write.
        from core.indicators import note_evidence_frame
        note_evidence_frame(case_dir, graph)
    except Exception:  # noqa: BLE001
        pass
    try:
        from core.investigation_orchestrator import mark_state_dirty
        mark_state_dirty(case_dir, reason="claim_graph_save")
    except Exception:
        pass
    return path


def _next_id(graph: dict[str, Any], kind: str) -> str:
    if kind not in NODE_KINDS:
        raise ValueError(f"unknown node kind: {kind}")
    seq = int(graph.setdefault("meta", {}).get("next_seq", 1))
    graph["meta"]["next_seq"] = seq + 1
    return f"{_ID_PREFIX[kind]}{seq:04d}"


def get_node(graph: dict[str, Any], node_id: str) -> Optional[dict[str, Any]]:
    return graph.get("nodes", {}).get(node_id)


def list_nodes(
    graph: dict[str, Any],
    *,
    kind: str | None = None,
    status: str | None = None,
) -> list[dict[str, Any]]:
    nodes = list(graph.get("nodes", {}).values())
    if kind:
        nodes = [n for n in nodes if n.get("kind") == kind]
    if status:
        nodes = [n for n in nodes if n.get("status") == status]
    return nodes


def find_claim_by_finding_call_id(
    graph: dict[str, Any], call_id: int
) -> Optional[dict[str, Any]]:
    for n in graph.get("nodes", {}).values():
        if n.get("kind") == "claim" and n.get("source_finding_call_id") == call_id:
            return n
    return None


def find_claim_by_statement(
    graph: dict[str, Any], statement: str, host: str = ""
) -> Optional[dict[str, Any]]:
    target = _norm_text(statement)
    host_n = _norm_text(host)
    for n in graph.get("nodes", {}).values():
        if n.get("kind") != "claim":
            continue
        # A retired claim is not the one being restated: saying its words
        # again is a new assertion, which gets a node of its own.
        if n.get("status") in ("superseded", "withdrawn"):
            continue
        if _norm_text(n.get("statement", "")) != target:
            continue
        if _norm_text(n.get("host", "")) != host_n:
            continue
        return n
    return None


def is_current_belief(node: dict[str, Any] | None) -> bool:
    """Whether a graph node is something the run still asserts.

    The report projection renders exactly these statuses; a claim that was
    superseded or withdrawn is kept for audit but no longer said.
    """
    if not isinstance(node, dict):
        return True
    return node.get("status") in CURRENT_BELIEF_STATUSES | {"needs_review"}


def asserted_finding_entries(
    finding_entries: list[dict],
    case_dir: str | os.PathLike | None,
) -> list[dict]:
    """The trace's finding entries as the run currently asserts them.

    The execution trace is append-only: it records that a finding was made,
    not whether the run still stands by it. Supersession and withdrawal live
    on the claim graph, so any gate, count or export that reasons about what
    the report will say has to read the trace through the graph:

    * a finding whose claim mirror is superseded or withdrawn is left out
      (the trace entry stays where it is, for audit);
    * a finding whose claim now carries a different tier - the report gate
      lowered it, or a twin was merged into it - is returned with that tier,
      because that is the tier the report renders;
    * a finding without a mirror (the mirror failed, or a trace written
      before the graph existed) is asserted as recorded.

    Entries are copies where they differ from the trace and the trace's own
    dicts where they do not, so callers may still match them by identity or
    by ``call_id``. Without a case directory nothing can be looked up and the
    trace is returned as it is.
    """
    if not finding_entries:
        return []
    graph: dict[str, Any] | None = None
    if case_dir:
        try:
            graph = load_graph(case_dir)
        except Exception:  # noqa: BLE001
            graph = None
    nodes = (graph or {}).get("nodes") or {}
    by_call: dict[int, dict] = {}
    gone_statements: list[str] = []
    for node in nodes.values():
        if not isinstance(node, dict) or node.get("kind") != "claim":
            continue
        ids = [node.get("source_finding_call_id")]
        ids += list(node.get("merged_finding_call_ids") or [])
        for cid in ids:
            try:
                by_call.setdefault(int(cid), node)
            except (TypeError, ValueError):
                continue
        if not is_current_belief(node):
            stmt = _norm_text(node.get("statement") or "")
            if stmt:
                gone_statements.append(stmt[:160])

    def _mirror(f: dict) -> dict | None:
        cid = f.get("claim_id")
        if cid and isinstance(nodes.get(str(cid)), dict):
            return nodes[str(cid)]
        try:
            return by_call.get(int(f.get("call_id") or 0))
        except (TypeError, ValueError):
            return None

    def _withdrawn_by_statement(desc: str) -> bool:
        # Traces written before findings carried claim ids: the graph's
        # superseded statements are matched on their opening text.
        d = _norm_text(desc)[:120]
        return bool(d) and any(
            d == g[:120] or d.startswith(g[:80]) or g.startswith(d[:80])
            for g in gone_statements)

    out: list[dict] = []
    for f in finding_entries:
        if (f.get("claim_status") or "").lower() in ("superseded", "withdrawn"):
            continue
        node = _mirror(f)
        if node is not None:
            if not is_current_belief(node):
                continue
            tier = str(node.get("confidence") or "").upper()
            own = str(f.get("confidence") or "").upper()
            if tier in CONFIDENCE_TIERS and tier != own:
                # A merge never raises a finding whose statement the claim
                # does not carry: its tier belongs to its own text.
                raised_by_merge = (
                    node.get("merged_finding_call_ids")
                    and _TIER_RANK.get(tier, -1) > _TIER_RANK.get(own, -1)
                    and _norm_text(f.get("description") or "") != _norm_text(node.get("statement") or ""))
                if not raised_by_merge:
                    f = {**f, "confidence": tier, "trace_confidence": f.get("confidence")}
        elif gone_statements and _withdrawn_by_statement(f.get("description") or ""):
            continue
        out.append(f)
    return out


def _evidence_from_finding(
    source: str,
    supporting_evidence: str,
    linked_call_id: int,
    input_call_ids: list[int] | None,
    located_call_ids: list[int] | None = None,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cid0 = int(linked_call_id) if linked_call_id else None

    def _add_artifact(path: str, locator: str = "") -> None:
        p = (path or "").strip()
        if not p:
            return
        if any(
            isinstance(i, dict) and i.get("artifact") == p
            for i in items
        ):
            return
        items.append({
            "artifact": p[:256],
            "locator": (locator or "")[:2000],
            "call_id": cid0,
        })

    # Persist resolvable case paths (split compounds; mine prose).
    try:
        from core.evidence_resolver import (
            extract_case_paths_from_text,
            split_artifact_names,
        )
    except Exception:
        extract_case_paths_from_text = None  # type: ignore
        split_artifact_names = None  # type: ignore

    if source:
        parts: list[str] = []
        if split_artifact_names is not None:
            parts = split_artifact_names(str(source))
        if not parts:
            parts = [str(source)[:256]]
        for part in parts:
            _add_artifact(part)

    se = (supporting_evidence or "").strip()
    if se:
        if extract_case_paths_from_text is not None:
            for path in extract_case_paths_from_text(se):
                _add_artifact(path, locator=se[:500])
        items.append({
            "artifact": "supporting_evidence",
            "locator": se[:2000],
            "call_id": cid0,
        })
    refused = _refused_call_ids(input_call_ids)
    for cid in input_call_ids or []:
        try:
            c = int(cid)
        except (TypeError, ValueError):
            continue
        # A call that was refused or errored is evidence of nothing but the
        # refusal. One report cited a coverage-ledger refusal as support for
        # a claim about log clearing, because every id the model listed was
        # copied in unexamined.
        if c in refused or c <= 0:
            continue
        if not any(i.get("call_id") == c for i in items):
            items.append({
                "artifact": "trace_call",
                "locator": f"call_id={c}",
                "call_id": c,
            })
    # The calls Atlas located beside the citation, labelled so the report's
    # evidence block says which records were the analyst's.
    for cid in located_call_ids or []:
        try:
            c = int(cid)
        except (TypeError, ValueError):
            continue
        if c > 0 and not any(i.get("call_id") == c for i in items):
            items.append({"artifact": "trace_call", "locator": f"call_id={c}", "call_id": c, "located": True})
    return items


def _refused_call_ids(call_ids: list[int] | None) -> set[int]:
    """Of the given ids, those the trace records as failed or refused."""
    wanted: set[int] = set()
    for cid in call_ids or []:
        try:
            wanted.add(int(cid))
        except (TypeError, ValueError):
            continue
    if not wanted:
        return set()
    try:
        from core.execution_log import log
        return {
            int(e.get("call_id"))
            for e in log._entries
            if e.get("call_id") in wanted
            and e.get("type") == "tool_call"
            and not e.get("success")
        }
    except Exception:  # noqa: BLE001
        return set()


# Ordered — CONFIDENCE_TIERS itself is a set. An unknown tier ranks below
# every tier (readers default to 0 or -1).
_TIER_RANK = {"UNCONFIRMED": 1, "SUSPECTED": 2, "LIKELY": 3, "CONFIRMED": 4}

# Hard identifiers a statement rests on, by kind. Timestamps to the second,
# SIDs, hashes and GUIDs were the whole vocabulary, so a finding written the
# way an analyst writes one — "Feb 4 12:05", 10.0.0.7, DOMAIN\user — yielded
# no anchor at all, and one event recorded twice reached the report twice.
# Addresses, principals and minute-precision times are identifiers too; they
# are weaker alone, which is what ``anchors_agree`` is for.
_ANCHOR_SPECS = (
    ("time_s", re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}")),
    ("time_m", re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}\b")),
    ("time_m", re.compile(
        r"(?i)\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)"
        r"[a-z]*\.?\s+\d{1,2},?\s+(?:at\s+)?\d{1,2}:\d{2}\b")),
    ("sid", re.compile(r"\bS-1-5-21(?:-\d+){3,4}\b")),
    ("digest", re.compile(
        r"\b[0-9a-f]{32}\b|\b[0-9a-f]{40}\b|\b[0-9a-f]{64}\b", re.I)),
    ("guid", re.compile(
        r"\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}", re.I)),
    ("addr", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    # DOMAIN\\account, but not a path fragment: "C:\\Users\\bob\\x.exe" holds
    # "Users\\bob" and "\\\\SRV\\share" holds "SRV\\share", and two different
    # facts about one user's files would then share an identifier.
    ("principal", re.compile(
        r"(?<![\\/:.\w])[A-Za-z][A-Za-z0-9._-]+\\+[A-Za-z0-9._$-]{2,}(?![\\/])")),
)
# The four kinds that were the whole set before: two of those alone still
# mean one event written twice, so every merge the old rule made is still made.
_STRICT_ANCHOR_KINDS = frozenset({"time_s", "sid", "digest", "guid"})
_ANCHOR_RES = tuple(rx for _kind, rx in _ANCHOR_SPECS)


def statement_anchor_kinds(statement: str) -> set[tuple[str, str]]:
    """``{(kind, value)}`` — the hard identifiers a statement rests on. A
    value written as an import hash (core.entities.imphash_labelled) is
    none: every file built on one import list shares it, so it names no
    one file or event."""
    from core.entities import imphash_labelled
    text = str(statement or "")
    out: set[tuple[str, str]] = set()
    for kind, rx in _ANCHOR_SPECS:
        for m in rx.finditer(text):
            if kind == "digest" and imphash_labelled(text, m.start()):
                continue
            value = m.group(0).lower()
            if kind == "principal":
                # A statement quoted out of JSON carries doubled separators.
                value = re.sub(r"\\+", "\\\\", value)
                if re.search(r"\.[a-z0-9]{1,4}$", value.rsplit("\\", 1)[-1]):
                    continue  # …\\payload.exe is a file, not a principal
            out.add((kind, value))
    # A second-precision timestamp also matches the minute pattern; the
    # prefix is not a second identifier of the same event.
    seconds = {v for k, v in out if k == "time_s"}
    return {
        (k, v) for k, v in out
        if not (k == "time_m" and any(s.startswith(v) for s in seconds))
    }


def statement_anchors(statement: str) -> set[str]:
    """The hard identifiers a statement rests on — timestamps, SIDs, hashes,
    GUIDs, addresses, principals. Two claims on one host that share two of
    these are one finding written twice (see ``anchors_agree``)."""
    return {value for _kind, value in statement_anchor_kinds(statement)}


def anchors_agree(a: set[tuple[str, str]], b: set[tuple[str, str]]) -> bool:
    """True when two statements identify the same thing.

    Two shared identifiers, spanning two different kinds — an address plus a
    time, a principal plus a time. Two of one kind is not enough: two claims
    about different traffic between the same pair of hosts share two
    addresses and are not one finding. The four original kinds are exempt:
    two exact timestamps, or a SID and a hash, were always sufficient.
    """
    shared = a & b
    if len(shared) < 2:
        return False
    kinds = {kind for kind, _v in shared}
    return len(kinds) >= 2 or kinds <= _STRICT_ANCHOR_KINDS


def claim_hosts(node: dict[str, Any], known=None) -> set[str]:
    """The hosts a claim is about by what was read, casefolded: its own
    host and the one host of each cited call that read one host's evidence
    (``call_hosts``, tools._gates.citation_support.call_read_hosts). A host
    only the text names, and a call that read several hosts, add nothing;
    with ``known`` (the case's labels) a stamp that is no longer a label is
    dropped."""
    out = set()
    own = _norm_text(str(node.get("host") or ""))
    if own:
        out.add(own)
    keep = None if known is None else {_norm_text(str(h)) for h in known if h}
    for labels in (node.get("call_hosts") or {}).values():
        names = {_norm_text(str(h)) for h in (labels if isinstance(labels, list) else []) if h}
        if keep is not None:
            names &= keep
        if len(names) == 1:
            out |= names
    return out


def belief_hosts(node: dict[str, Any], graph: dict[str, Any] | None, known=None, _seen=None) -> set[str]:
    """The hosts a belief is about, casefolded: its claim_hosts and those of
    the current beliefs it rests on (a conclusion's bases, the claims a
    conflict sets against each other), followed through a conclusion that
    rests on a conclusion. A basis that is withdrawn or superseded adds
    nothing. A set, never one host: a conclusion drawn from two hosts is
    about both, whichever one it was filed under. A claim's counted hosts
    (``counted_hosts``: the hosts tools._gates.host_count_grounding sighted
    for a sentence that counts machines) are hosts it is about too."""
    out = claim_hosts(node, known) | _counted_hosts(node, known)
    nodes = (graph or {}).get("nodes") or {}
    seen = _seen if _seen is not None else {str(node.get("id") or "")}
    refs = [*(node.get("basis_ids") or []), *(node.get("conflicting_claim_ids") or []),
            node.get("promoted_from_claim_id")]
    for ref in (str(r) for r in refs if r):
        if ref in seen:
            continue
        seen.add(ref)
        base = nodes.get(ref)
        if isinstance(base, dict) and base.get("status") in CURRENT_BELIEF_STATUSES | {"needs_review"}:
            out |= belief_hosts(base, graph, known, seen)
    return out


def _counted_hosts(node: dict[str, Any], known=None) -> set[str]:
    names = {_norm_text(str(h)) for h in (node.get("counted_hosts") or []) if h}
    return names & {_norm_text(str(h)) for h in known if h} if known is not None else names


def sighted_hosts(node: dict[str, Any], known=None) -> set[str]:
    """The hosts a belief's reads sight, casefolded: the single-host read
    stamps (claim_hosts without the own host, which counts only through a
    stamp) and its counted hosts."""
    return claim_hosts({"call_hosts": node.get("call_hosts")}, known) | _counted_hosts(node, known)


def _merge_counted_hosts(node: dict[str, Any], counted) -> None:
    if counted:
        node["counted_hosts"] = sorted({*(node.get("counted_hosts") or []), *counted})


def _hosts_meet(a: dict[str, Any], b: dict[str, Any], known=None) -> bool:
    """Whether two claims can be one finding by host. An own host stands
    for its claim: two own hosts are the same host, and a claim with none
    meets a claim with one when it read that host (claim_hosts) or no one
    host. Two claims with no own host meet on the hosts they read, a claim
    that read no one host meeting any. An own-host claim stands for its host
    and the stamps its statement names (_named_stamps: one host's log that
    recorded it, the cited-hosts line's description route); a stamp its
    statement does not name never bridges it to another host's claim."""
    own_a, own_b = _norm_text(str(a.get("host") or "")), _norm_text(str(b.get("host") or ""))
    if own_a and own_b:
        return own_a == own_b
    ha, hb = claim_hosts(a, known), claim_hosts(b, known)
    if own_a or own_b:
        own, side, bare = (own_a, a, hb) if own_a else (own_b, b, ha)
        return not bare or bool(bare & ({own} | _named_stamps(side, known)))
    return not ha or not hb or bool(ha & hb)


def _named_stamps(node: dict[str, Any], known=None) -> set[str]:
    """The hosts of a claim's single-host stamps that its statement names,
    casefolded (core.forensic_citation.host_mentioned over ``known``, the
    test citation_support.claim_terms names a host by); none without
    ``known``."""
    if not known:
        return set()
    from core.forensic_citation import host_mentioned
    text = str(node.get("statement") or "")
    named = {_norm_text(str(h)) for h in known if h and host_mentioned(str(h), text)}
    return claim_hosts({"call_hosts": node.get("call_hosts")}, known) & named if named else set()


def _merge_call_hosts(node: dict[str, Any], call_hosts) -> None:
    if call_hosts:
        node["call_hosts"] = {**(node.get("call_hosts") or {}),
                              **{str(k): list(v) for k, v in call_hosts.items()}}


def find_claim_by_anchors(
    graph: dict[str, Any], statement: str, host: str = "", *, call_hosts=None, known=None,
) -> Optional[dict[str, Any]]:
    """An active claim on the same host sharing at least two hard anchors.

    ``find_claim_by_statement`` is exact-match, so a finding re-recorded
    with one more sentence would become a second node and the report
    would render one event twice. Anchors are identifiers, not words, so
    a paraphrase does not fool this and two different events do not
    collide on it. Host by _hosts_meet, the incoming claim's read hosts
    from ``call_hosts``.
    """
    mine = statement_anchor_kinds(statement)
    if len(mine) < 2:
        return None
    incoming = {"host": host, "statement": statement, "call_hosts": call_hosts or {}}
    for n in graph.get("nodes", {}).values():
        if n.get("kind") != "claim" or n.get("status") in ("superseded", "withdrawn"):
            continue
        if not _hosts_meet(incoming, n, known):
            continue
        if anchors_agree(mine, statement_anchor_kinds(n.get("statement", ""))):
            return n
    return None


def _twins_to_fold(graph: dict[str, Any], survivor: dict[str, Any],
                   incoming: str, known=None) -> list[dict[str, Any]]:
    """The other current claims a twin finding shows to be the survivor's
    finding (ATLAS_TWIN_FOLD, default on). A finding that agrees on anchors
    with several current claims of one host joins only the first; the
    others are the same finding written twice, kept apart only because each
    was recorded while the other's text still lacked a shared identifier.
    A twin stronger than the survivor is never folded under it."""
    from core.envfile import env_flag
    if not env_flag("ATLAS_TWIN_FOLD", True):
        return []
    mine = statement_anchor_kinds(incoming) | statement_anchor_kinds(str(survivor.get("statement") or ""))
    rank = _TIER_RANK.get(str(survivor.get("confidence") or ""), -1)
    out = []
    for n in graph.get("nodes", {}).values():
        if not isinstance(n, dict) or n is survivor or n.get("id") == survivor.get("id") \
                or n.get("kind") != "claim" or n.get("status") in ("superseded", "withdrawn"):
            continue
        if not _hosts_meet(survivor, n, known):
            continue
        if n.get("refines") == survivor.get("id") or n.get("id") == survivor.get("refines"):
            continue                # a refinement is kept apart by design
        if _TIER_RANK.get(str(n.get("confidence") or ""), -1) > rank:
            continue
        if anchors_agree(mine, statement_anchor_kinds(str(n.get("statement") or ""))):
            out.append(n)
    return out


def _carry_twin(survivor: dict[str, Any], twin: dict[str, Any]) -> None:
    """The survivor takes a folded twin's citations as a merged twin's: its
    evidence, its input calls, their read hosts and its finding calls."""
    _merge_call_hosts(survivor, twin.get("call_hosts"))
    _merge_counted_hosts(survivor, twin.get("counted_hosts"))
    prior = [e for e in (survivor.get("evidence") or []) if isinstance(e, dict)]
    survivor["evidence"] = prior + [e for e in (twin.get("evidence") or [])
                                    if isinstance(e, dict) and e not in prior]
    ids = list(survivor.get("input_call_ids") or [])
    survivor["input_call_ids"] = ids + [c for c in (twin.get("input_call_ids") or []) if c and c not in ids]
    twins = list(survivor.get("merged_finding_call_ids") or [])
    for c in [twin.get("source_finding_call_id"), *(twin.get("merged_finding_call_ids") or [])]:
        if c and c != survivor.get("source_finding_call_id") and c not in twins:
            twins.append(int(c))
    survivor["merged_finding_call_ids"] = twins


def infer_host_from_text(case_dir: str | os.PathLike | None, text: str) -> tuple[str, list[str]]:
    """``(host, all_mentioned)`` for a statement, against the case's own hosts.

    A claim recorded with ``host: ""`` although its statement names a
    case host leaves the report's Host column empty and per-host grouping
    dead. The evidence table in
    CASE.md already says which hosts exist; a statement that names exactly
    one of them is about it, one that names several is an estate claim.
    """
    if not case_dir or not text:
        return "", []
    try:
        from core.forensic_citation import known_case_hosts
        hosts = known_case_hosts(case_dir)
    except Exception:  # noqa: BLE001
        return "", []
    from core.forensic_citation import host_mentioned
    hits = [label for label in hosts if host_mentioned(label, text)]
    return (hits[0] if len(hits) == 1 else ""), hits


def merge_indicator_rows(node: dict[str, Any], rows: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Add typed indicator rows to a claim node, one per (type, value);
    a later row for the same value replaces the earlier one's fields."""
    current = [r for r in (node.get("indicators") or []) if isinstance(r, dict)]
    by_key = {(r.get("type"), str(r.get("value") or "").lower()): r for r in current}
    for r in rows or []:
        if not isinstance(r, dict) or not r.get("type") or not r.get("value"):
            continue
        key = (r["type"], str(r["value"]).lower())
        prev = by_key.get(key)
        new = dict(r)
        if prev and prev.get("side") == "undetermined" and new.get("side") and new["side"] != "undetermined":
            # The one exception to "the first side stands": a stated side
            # replaces undetermined.
            new["note"] = "side stated later" + (f"; {prev['note']}" if prev.get("note") else "")
        elif prev and prev.get("side") and new.get("side") and prev["side"] != new["side"] \
                and not new.get("compromised"):
            # the first side stands; the disagreement is kept on the row
            new["side"] = prev["side"]
            new["note"] = (f"side stated as {r['side']} later; kept {prev['side']}"
                           + (f"; {prev['note']}" if prev.get("note") else ""))
        by_key[key] = new
    node["indicators"] = list(by_key.values())
    _resolve_dropped(node)
    return node["indicators"]


def _resolve_dropped(node: dict[str, Any]) -> None:
    """Forget a refused row once the node carries the value it stood for:
    the same value or the digest it was suggested to be a slip of, under any
    type, since the usual repair of a refused row re-types it (a hash
    stated as a file name, a path as a file)."""
    drops = [d for d in (node.get("indicators_dropped") or []) if isinstance(d, dict)]
    if not drops:
        return
    have = {str(r.get("value") or "").lower()
            for r in (node.get("indicators") or []) if isinstance(r, dict) and r.get("value")}
    left = [d for d in drops
            if str(d.get("value") or "").lower() not in have
            and not (d.get("suggested") and str(d["suggested"]).lower() in have)]
    if left:
        node["indicators_dropped"] = left
    else:
        node.pop("indicators_dropped", None)


def merge_dropped_rows(node: dict[str, Any], dropped: list[dict[str, Any]] | None) -> None:
    """Keep the typed rows refused at record time on the claim node, one per
    (type, value), so the indicator file can list what was not exported and
    why; a later row for the same value replaces the earlier one."""
    current = [d for d in (node.get("indicators_dropped") or []) if isinstance(d, dict)]
    by_key = {(d.get("type"), str(d.get("value") or "").lower()): d for d in current}
    for d in dropped or []:
        if isinstance(d, dict) and d.get("value"):
            by_key[(d.get("type"), str(d["value"]).lower())] = dict(d)
    if by_key:
        node["indicators_dropped"] = list(by_key.values())
    _resolve_dropped(node)


def set_claim_indicators(case_dir: str | os.PathLike, claim_id: str,
                         rows: list[dict[str, Any]],
                         dropped: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Attach validated typed rows to a current claim or conclusion, and the
    rows refused on the way (``dropped``)."""
    with _LOCK:
        graph = load_graph(case_dir)
        node = get_node(graph, claim_id)
        if not node or node.get("kind") not in ("claim", "conclusion"):
            return {"success": False, "error": f"not a claim or conclusion: {claim_id}"}
        if node.get("status") in ("superseded", "withdrawn"):
            return {"success": False, "error": f"{claim_id} is {node['status']}; attach to the current belief"}
        merged = merge_indicator_rows(node, rows)
        merge_dropped_rows(node, dropped)
        node["updated_at"] = _utcnow()
        save_graph(case_dir, graph)
    return {"success": True, "claim_id": claim_id, "indicators": merged}


def _names_more(statement: str, other: str) -> bool:
    """``statement`` names an entity or an anchor that ``other`` does not."""
    try:
        from core import entities as _ent
        if _ent.discriminative(_ent.extract(statement)) - _ent.discriminative(_ent.extract(other)):
            return True
    except Exception:  # noqa: BLE001 - the anchors below still decide
        pass
    return bool(statement_anchor_kinds(statement) - statement_anchor_kinds(other))


def upsert_claim_from_finding(
    case_dir: str | os.PathLike,
    *,
    statement: str,
    confidence: str,
    source: str = "",
    host: str = "",
    finding_call_id: int = 0,
    linked_call_id: int = 0,
    input_call_ids: list[int] | None = None,
    supporting_evidence: str = "",
    case_id: str = "",
    scope: str = "host",
    fresh: bool = False,
    indicators: list[dict[str, Any]] | None = None,
    indicators_dropped: list[dict[str, Any]] | None = None,
    located_call_ids: list[int] | None = None,
    analyst_call_ids: list[int] | None = None,
    citation_status: str = "",
    citation: dict[str, Any] | None = None,
    call_hosts: dict[str, list[str]] | None = None,
    techniques: list[str] | None = None,
    evaluate_call_id: int = 0,
    counted_hosts: list[str] | None = None,
) -> dict[str, Any]:
    """Create or update a ``claim`` node mirrored from a trace finding.

    With ``fresh`` the finding always gets a node of its own, whatever
    current claim says the same thing: a re-record that repairs a
    citation must leave the earlier claim behind to be superseded, not fold
    into it, or the report gate keeps reading the earlier finding's calls.
    ``call_hosts`` (``{call id: [case labels]}``, the hosts each cited call
    read) is set on a new node, replaces the map of the same finding's node
    when given and stays when None, and joins a merged twin's.
    ``counted_hosts`` (the hosts the host-count gate sighted) follows the
    same rule: None leaves the node's list, an empty list removes it.
    ``techniques`` (the finding's validated ATT&CK ids) is kept on the node
    as ``validated_techniques`` by the same rule, so what reads a claim's
    techniques later needs no trace.
    ``evaluate_call_id`` is the evaluation that found a CONFIRMED finding
    SUPPORTED (the caller passes it only at that tier): kept on a node
    whose tier ends at CONFIRMED (_stamp_evaluation).

    Returns ``{success, claim_id, created|updated, path}``.
    """
    tier = (confidence or "").upper()
    if tier not in CONFIDENCE_TIERS:
        tier = "UNCONFIRMED"
    incoming_statement = statement
    scope_v = scope if scope in SCOPES else "host"
    if not host:
        inferred, mentioned = infer_host_from_text(case_dir, statement)
        if inferred:
            host = inferred
        elif len(mentioned) > 1 and scope_v == "host":
            scope_v = "estate"

    with _LOCK:
        graph = load_graph(case_dir)
        if case_id and not graph.get("case_id"):
            graph["case_id"] = case_id

        existing = None
        if finding_call_id:
            existing = find_claim_by_finding_call_id(graph, finding_call_id)
        if existing is None and not fresh:
            existing = find_claim_by_statement(graph, statement, host)
        merged_twin = False
        if existing is None and not fresh:
            from core.forensic_citation import known_case_hosts
            existing = find_claim_by_anchors(graph, statement, host, call_hosts=call_hosts,
                                             known=known_case_hosts(case_dir))
            merged_twin = existing is not None
        # A statement and its tier travel together. A weaker twin that names
        # something the claim does not is a refinement, not the same
        # finding: it gets a claim of its own at its own tier, linked to the
        # stronger one, so it is reported and gated as what it is.
        refines_id = ""
        if merged_twin and _TIER_RANK.get(tier, -1) < _TIER_RANK.get(existing.get("confidence"), -1) \
                and _names_more(statement, str(existing.get("statement") or "")):
            refines_id = str(existing["id"])
            existing, merged_twin = None, False

        now = _utcnow()
        evidence = _evidence_from_finding(
            source, supporting_evidence, linked_call_id, input_call_ids, located_call_ids
        )

        if existing:
            cid = existing["id"]
            if merged_twin:
                _rank = _TIER_RANK
                old_stmt = str(existing.get("statement") or "")
                old_tier = existing.get("confidence")
                if _rank.get(tier, -1) < _rank.get(old_tier, -1):
                    # a weaker restatement: the claim keeps its own text and tier
                    statement, tier = old_stmt, old_tier
                elif _rank.get(tier, -1) == _rank.get(old_tier, -1) and len(statement) < len(old_stmt):
                    statement = old_stmt
                # a stronger twin brings its own statement with its tier
                prior = [e for e in (existing.get("evidence") or [])
                         if isinstance(e, dict)]
                evidence = prior + [e for e in evidence if e not in prior]
                twins = list(existing.get("merged_finding_call_ids") or [])
                if finding_call_id and finding_call_id not in twins:
                    twins.append(int(finding_call_id))
                existing["merged_finding_call_ids"] = twins
            existing["statement"] = statement
            existing["confidence"] = tier
            # A merged twin names the claim's host only when it has none.
            if not (merged_twin and str(existing.get("host") or "").strip()):
                existing["host"] = str(host or "")[:128]
            if merged_twin:
                _merge_call_hosts(existing, call_hosts)
            elif call_hosts:
                existing["call_hosts"] = {str(k): list(v) for k, v in call_hosts.items()}
            elif call_hosts is not None:
                existing.pop("call_hosts", None)
            if merged_twin:
                _merge_counted_hosts(existing, counted_hosts)
            elif counted_hosts:
                existing["counted_hosts"] = sorted(set(counted_hosts))
            elif counted_hosts is not None:
                existing.pop("counted_hosts", None)
            if techniques is not None:
                existing["validated_techniques"] = sorted(
                    {*(existing.get("validated_techniques") or [] if merged_twin else []), *techniques})
            existing["scope"] = scope_v
            existing["evidence"] = evidence
            existing["updated_at"] = now
            try:
                from core.evidence_noise import (
                    claim_report_role,
                    looks_like_evidence_gap_statement,
                )
                existing["report_role"] = claim_report_role(statement)
                if looks_like_evidence_gap_statement(statement):
                    gaps = list(existing.get("gaps") or [])
                    seed = str(statement).strip()[:500]
                    if seed and seed not in gaps:
                        gaps.append(seed)
                    existing["gaps"] = gaps
            except Exception:
                pass
            if finding_call_id and not merged_twin:
                existing["source_finding_call_id"] = int(finding_call_id)
            if input_call_ids:
                prior_ids = list(existing.get("input_call_ids") or []) if merged_twin else []
                existing["input_call_ids"] = prior_ids + [
                    int(c) for c in input_call_ids if c and int(c) not in prior_ids
                ]
            if indicators:
                merge_indicator_rows(existing, indicators)
            if indicators_dropped:
                merge_dropped_rows(existing, indicators_dropped)
            _set_citation_fields(existing, located_call_ids, analyst_call_ids, citation_status, citation)
            _stamp_evaluation(existing, evaluate_call_id)
            graph["nodes"][cid] = existing
            folded = []
            if merged_twin:
                from core.forensic_citation import known_case_hosts
                folded = _twins_to_fold(graph, existing, incoming_statement, known_case_hosts(case_dir))
            for twin in folded:
                _carry_twin(existing, twin)
            path = save_graph(case_dir, graph)
            for twin in folded:
                # The store lock is held here: the plan is not built under it.
                # record_finding syncs it after this returns, and every
                # advisory and report reader syncs it before it reads.
                _supersede(case_dir, str(twin["id"]), cid,
                           reason=f"the same finding as {cid}: they share the identifiers of one event")
            finding_id = None
            try:
                from core.finding_index import f_id_for, sync_after_graph_write
                sync_after_graph_write(case_dir)
                finding_id = f_id_for(case_dir, cid)
            except Exception:
                finding_id = None
            out = {
                "success": True,
                "claim_id": cid,
                "updated": True,
                "created": False,
                "path": str(path),
            }
            if finding_id:
                out["finding_id"] = finding_id
            return out

        cid = _next_id(graph, "claim")
        gap_list: list[str] = []
        report_role = "evidence"
        try:
            from core.evidence_noise import (
                claim_report_role,
                looks_like_evidence_gap_statement,
            )
            report_role = claim_report_role(statement)
            if looks_like_evidence_gap_statement(statement):
                # Seed structured gaps so Gaps projection is deterministic.
                gap_list.append(str(statement).strip()[:500])
        except Exception:
            pass
        node = {
            "id": cid,
            "kind": "claim",
            "status": "new",
            "statement": statement,
            "confidence": tier,
            "scope": scope_v,
            "host": str(host or "")[:128],
            "report_role": report_role,
            "evidence": evidence,
            "reasoning": "",
            "gaps": gap_list,
            "temporal_qualifier": None,
            "source_finding_call_id": int(finding_call_id) if finding_call_id else None,
            "input_call_ids": [int(c) for c in (input_call_ids or []) if c],
            "created_at": now,
            "updated_at": now,
        }
        if indicators:
            merge_indicator_rows(node, indicators)
        if indicators_dropped:
            merge_dropped_rows(node, indicators_dropped)
        _set_citation_fields(node, located_call_ids, analyst_call_ids, citation_status, citation)
        _stamp_evaluation(node, evaluate_call_id)
        _merge_call_hosts(node, call_hosts)
        _merge_counted_hosts(node, counted_hosts)
        if techniques is not None:
            node["validated_techniques"] = sorted(set(techniques))
        if refines_id:
            node["refines"] = refines_id
            graph.setdefault("edges", []).append(
                {"from": cid, "to": refines_id, "type": "refines", "created_at": now})
        graph["nodes"][cid] = node
        path = save_graph(case_dir, graph)
        finding_id = None
        try:
            from core.finding_index import f_id_for, sync_after_graph_write
            sync_after_graph_write(case_dir)
            finding_id = f_id_for(case_dir, cid)
        except Exception:
            finding_id = None
        out = {
            "success": True,
            "claim_id": cid,
            "created": True,
            "updated": False,
            "path": str(path),
        }
        if finding_id:
            out["finding_id"] = finding_id
        return out


def _stamp_evaluation(node: dict[str, Any], evaluate_call_id: int) -> None:
    """The call id of the evaluation that found a CONFIRMED claim
    SUPPORTED, kept on the node: the trace that holds the verdict moves to
    the run history at a fresh start, the claim stays. A node whose tier
    ends below CONFIRMED carries none; a CONFIRMED one keeps the stamp it
    has when the record brings none (a weaker twin folded into it)."""
    if str(node.get("confidence") or "").upper() != "CONFIRMED":
        node.pop("evaluate_call_id", None)
    elif evaluate_call_id:
        node["evaluate_call_id"] = int(evaluate_call_id)


def _set_citation_fields(node: dict[str, Any], located_call_ids, analyst_call_ids,
                         citation_status: str, citation: dict[str, Any] | None = None) -> None:
    """The lineage-by-wiring fields of a claim node: the calls Atlas located,
    the calls the analyst cited, and the citation status (a status, never a
    tier). Only what the caller knows is written. ``citation`` is what the
    status came with (tools._gates.citation_support.citation_result): its
    ``detail`` (the clause the report prints, 400 characters) and its
    ``records`` (which rows of which call it rests on, at most eight),
    written together with the status so no reader computes them again; an
    empty one clears the field."""
    if located_call_ids is not None:
        node["located_call_ids"] = [int(c) for c in located_call_ids if c]
    if analyst_call_ids is not None:
        node["analyst_call_ids"] = [int(c) for c in analyst_call_ids if c]
    if citation_status:
        node["citation_status"] = str(citation_status)
    if citation is not None:
        for key, value in (("citation_detail", str(citation.get("detail") or "")[:400]),
                           ("citation_records", [dict(r) for r in (citation.get("records") or [])[:8]
                                                 if isinstance(r, dict)])):
            if value:
                node[key] = value
            else:
                node.pop(key, None)


def set_citation_status(case_dir: str | os.PathLike, node_id: str, status: str,
                        located_call_ids: list[int] | None = None, *, detail: str = "",
                        records: list[dict] | None = None) -> bool:
    """Write a node's citation status, located ids, the status's detail and
    its records back (the pre-report check computes them over the whole
    trace); False when the node is gone."""
    with _LOCK:
        graph = load_graph(case_dir)
        node = get_node(graph, node_id)
        if not node:
            return False
        _set_citation_fields(node, located_call_ids, None, status, {"detail": detail, "records": records})
        node["updated_at"] = _utcnow()
        save_graph(case_dir, graph)
    return True


def mirror_finding_fail_open(
    *,
    statement: str,
    confidence: str,
    source: str = "",
    host: str = "",
    finding_call_id: int = 0,
    linked_call_id: int = 0,
    input_call_ids: list[int] | None = None,
    supporting_evidence: str = "",
    case_dir: str | None = None,
    case_id: str = "",
    fresh: bool = False,
    indicators: list[dict[str, Any]] | None = None,
    indicators_dropped: list[dict[str, Any]] | None = None,
    located_call_ids: list[int] | None = None,
    analyst_call_ids: list[int] | None = None,
    citation_status: str = "",
    citation: dict[str, Any] | None = None,
    call_hosts: dict[str, list[str]] | None = None,
    techniques: list[str] | None = None,
    evaluate_call_id: int = 0,
    counted_hosts: list[str] | None = None,
) -> Optional[dict[str, Any]]:
    """Best-effort claim mirror. Never raises.

    Returns None only for the expected/benign no-op (no active case — a
    finding recorded outside any case has nothing to mirror into). Any
    OTHER failure — the claim graph write itself raising — is reported as
    ``{"skipped": True, "reason": ...}`` instead of also going through
    plain None, so the caller (tools.misc.record_finding) can surface it in
    the tool result rather than the trace having a finding the dashboard's
    claim-graph beliefs silently never got.
    """
    try:
        if not case_dir:
            from core.execution_log import log
            case_dir = log.case_dir()
        if not case_dir:
            return None
        if not case_id:
            try:
                from core.execution_log import log
                case_id = getattr(log, "_case_id", None) or ""
            except Exception:
                case_id = ""
        return upsert_claim_from_finding(
            case_dir,
            statement=statement,
            confidence=confidence,
            source=source,
            host=host,
            finding_call_id=finding_call_id,
            linked_call_id=linked_call_id,
            input_call_ids=input_call_ids,
            supporting_evidence=supporting_evidence,
            case_id=case_id or "",
            fresh=fresh,
            indicators=indicators,
            indicators_dropped=indicators_dropped,
            located_call_ids=located_call_ids,
            analyst_call_ids=analyst_call_ids,
            citation_status=citation_status,
            citation=citation,
            call_hosts=call_hosts,
            techniques=techniques,
            evaluate_call_id=evaluate_call_id,
            counted_hosts=counted_hosts,
        )
    except Exception as e:
        return {"skipped": True, "reason": f"{type(e).__name__}: {e}"[:200]}


# The marker a lowering of the old report gate left on a claim's evidence,
# and the one the restore below leaves.
LOWERING_MARKER = "report_gate_unsupported_citation"
RESTORED_MARKER = "citation_lowering_restored"


def _chain_tier(node: dict[str, Any], findings_by_cid: dict[int, dict]) -> str:
    """The tier a claim's finding chain gives it under this module's own
    merge rules, replayed in call order: an exact re-record replaces the
    tier, a weaker twin keeps it, a stronger twin raises it. The result is
    the latest exact record's tier raised only by twins merged after it,
    never the strongest tier anywhere in the chain."""
    ids = [node.get("source_finding_call_id")] + list(node.get("merged_finding_call_ids") or [])
    chain = sorted({int(c) for c in ids if c and int(c) in findings_by_cid})
    statement = _norm_text(node.get("statement") or "")
    tier = ""
    for cid in chain:
        f = findings_by_cid[cid]
        own = str(f.get("trace_confidence") or f.get("confidence") or "").upper()
        if own not in CONFIDENCE_TIERS:
            continue
        if not tier or _norm_text(f.get("description") or "") == statement:
            tier = own
        elif _TIER_RANK.get(own, -1) > _TIER_RANK.get(tier, -1):
            tier = own
    return tier


def restore_lowered_claims(case_dir: str | os.PathLike, finding_entries: list[dict]) -> list[str]:
    """Restore the claims an earlier report gate lowered in place (the
    marker item on their evidence, tier UNCONFIRMED) to the tier their
    finding chain gives them, once: a restored node carries the restored
    marker and is not touched again. Returns the ids restored."""
    by_cid = {int(f.get("call_id") or 0): f for f in finding_entries if isinstance(f, dict) and f.get("call_id")}
    restored: list[str] = []
    with _LOCK:
        graph = load_graph(case_dir)
        for nid, node in (graph.get("nodes") or {}).items():
            if not isinstance(node, dict) or node.get("kind") != "claim":
                continue
            items = [e for e in (node.get("evidence") or []) if isinstance(e, dict)]
            arts = {str(e.get("artifact") or "") for e in items}
            if LOWERING_MARKER not in arts or RESTORED_MARKER in arts:
                continue
            tier = _chain_tier(node, by_cid)
            if tier and tier != node.get("confidence"):
                node["confidence"] = tier
            node["evidence"] = [e for e in items if str(e.get("artifact") or "") != LOWERING_MARKER]
            node["evidence"].append({"artifact": RESTORED_MARKER, "locator": "", "call_id": None})
            node["updated_at"] = _utcnow()
            restored.append(str(nid))
        if restored:
            save_graph(case_dir, graph)
    return restored


def active_conclusions_and_conflicts(
    case_dir: str | os.PathLike,
) -> dict[str, list[dict[str, Any]]]:
    """Snapshot helpers for report grounding."""
    graph = load_graph(case_dir)
    return {
        "conclusions": [n for n in list_nodes(graph, kind="conclusion")
                        if n.get("status") in CURRENT_BELIEF_STATUSES],
        "claims": [n for n in list_nodes(graph, kind="claim")
                   if n.get("status") in CURRENT_BELIEF_STATUSES],
        "conflicts": [n for n in list_nodes(graph, kind="conflict")
                      if n.get("status") == "conflict"],
        "hypotheses": [n for n in list_nodes(graph, kind="hypothesis")
                       if n.get("status") in CURRENT_BELIEF_STATUSES | {"needs_review"}],
    }


def graph_snapshot_for_report(case_dir: str | os.PathLike) -> dict[str, Any]:
    """Compact snapshot for LLM report writers + grounding lint.

    Returns facts only — the LLM still writes the prose.
    """
    graph = load_graph(case_dir)
    snap = active_conclusions_and_conflicts(case_dir)
    superseded = [
        n for n in graph.get("nodes", {}).values()
        if n.get("status") == "superseded"
    ]
    withdrawn = [
        n for n in graph.get("nodes", {}).values()
        if n.get("status") == "withdrawn"
    ]
    return {
        "case_id": graph.get("case_id", ""),
        "updated_at": graph.get("updated_at", ""),
        "schema_version": graph.get("schema_version", SCHEMA_VERSION),
        "active_conclusions": snap["conclusions"],
        "active_claims": snap["claims"],
        "open_conflicts": snap["conflicts"],
        "active_hypotheses": snap["hypotheses"],
        "superseded": superseded,
        "withdrawn": withdrawn,
        # a run has beliefs once it holds a claim or a conclusion: a
        # baseline observation or a seeded precaution is not one
        "has_graph": any(isinstance(n, dict) and n.get("kind") in ("claim", "conclusion")
                         for n in (graph.get("nodes") or {}).values()),
    }


_NEGATIVE_COMPROMISE_RE = re.compile(
    r"\b(?:was|were|is|are)\s+not\s+compromised\b"
    r"|\bnot\s+compromised\b(?!\s+within\s+the\s+available)",
    re.IGNORECASE,
)
_PREFERRED_NEGATIVE_HINT = (
    "No evidence of compromise was identified within the available evidence"
)
_ESTATE_REC_RE = re.compile(
    r"\b(?:domain-wide|krbtgt|estate-wide|all\s+hosts|backup\s+integrity|"
    r"data-leak\s+impact|management\s+escalation|containment\s+and\s+isolation)\b",
    re.IGNORECASE,
)


def lint_report_against_graph(
    content: str,
    case_dir: str | os.PathLike | None,
    *,
    output_path: str = "",
    projected: bool = False,
) -> list[str]:
    """Advisory grounding checks against Current Investigation State.

    Empty list when no graph / no case_dir. Advisory — one revision cycle
    via write_final_report; never a deadlock.

    ``projected``: the text is the projection of the recorded state, its
    response plan listed by code. The host-against-estate rule is for prose
    a writer can change and is not applied to it.
    """
    if not case_dir:
        return []
    try:
        snap = graph_snapshot_for_report(case_dir)
        graph = load_graph(case_dir)
    except Exception:
        return []
    if not snap.get("has_graph"):
        return []

    warnings: list[str] = []
    text = content or ""
    text_l = text.lower()
    scope_info = infer_report_scope(output_path, case_dir=case_dir) if output_path else {
        "scope": "case", "host": "",
    }
    report_scope = scope_info.get("scope") or "case"
    report_host = (scope_info.get("host") or "").strip().lower()
    in_scope = report_membership(graph, report_scope, report_host, case_dir)

    # Negative compromise wording (cheap to enforce early)
    if _NEGATIVE_COMPROMISE_RE.search(text):
        warnings.append(
            "negative_compromise_wording: do not state the host 'was not "
            "compromised'. Prefer: "
            f"'{_PREFERRED_NEGATIVE_HINT}' — and name investigated evidence, "
            "coverage, gaps, and confidence."
        )

    open_conflicts = snap.get("open_conflicts") or []
    if open_conflicts:
        missing = []
        for c in open_conflicts:
            cid = c.get("id", "")
            stmt = (c.get("statement") or "")[:80]
            if cid and cid in text:
                continue
            fragment = stmt[:40].strip()
            if fragment and fragment.lower() in text_l:
                continue
            missing.append(cid or stmt[:40])
        if missing:
            warnings.append(
                "open_conflicts_unmentioned: open Conflict Findings must appear "
                "in the main report body (not an appendix). Missing: "
                + ", ".join(missing[:8])
                + ". Call misc.current_investigation_state (or claim.snapshot) "
                "and include a Conflicts section."
            )

    # Grounding: active conclusions should be reflected (by id or statement)
    conclusions = snap.get("active_conclusions") or []
    if conclusions:
        ungrounded = []
        for n in conclusions:
            if not in_scope(n):
                continue
            if _node_reflected_in_text(n, text, text_l):
                continue
            ungrounded.append(n.get("id") or (n.get("statement") or "")[:40])
        if ungrounded:
            warnings.append(
                "conclusion_grounding: active Conclusions should be cited by "
                "node id (e.g. N0001) or reflected in finding prose. Uncited: "
                + ", ".join(ungrounded[:8])
                + ". Call misc.current_investigation_state before writing."
            )

    # CONFIRMED/LIKELY claims also need grounding when present
    claims = snap.get("active_claims") or []
    strong_claims = [
        n for n in claims
        if (n.get("confidence") or "").upper() in ("CONFIRMED", "LIKELY")
        and in_scope(n)
    ]
    if strong_claims:
        ungrounded_c = []
        for n in strong_claims:
            if _node_reflected_in_text(n, text, text_l):
                continue
            ungrounded_c.append(n.get("id") or (n.get("statement") or "")[:40])
        if ungrounded_c:
            warnings.append(
                "claim_grounding: CONFIRMED/LIKELY claims should appear in the "
                "report (by id or statement). Uncited: "
                + ", ".join(ungrounded_c[:8])
                + ". Prefer misc.write_projected_final_report when has_beliefs."
            )

    # needs_review nodes → mention in gaps / limitations
    needs = [
        n for n in (graph.get("nodes") or {}).values()
        if n.get("status") == "needs_review"
        and in_scope(n)
    ]
    if needs:
        mentioned = 0
        for n in needs:
            if _node_reflected_in_text(n, text, text_l):
                mentioned += 1
        if "needs_review" not in text_l and "needs review" not in text_l:
            if mentioned < min(len(needs), 1):
                warnings.append(
                    "needs_review_unmentioned: "
                    f"{len(needs)} claim-graph node(s) are needs_review — "
                    "note them under Evidence Gaps / limitations or re-validate "
                    "before promoting conclusions. Ids: "
                    + ", ".join(n.get("id", "") for n in needs[:8])
                )

    # host report must not lean on estate-scoped beliefs in recs: the
    # estate beliefs of its own slice (one about other hosts is not its)
    if report_scope == "host" and not projected:
        estate_nodes = [
            n for n in (conclusions + claims)
            if (n.get("scope") or "host") == "estate" and in_scope(n)
        ]
        if estate_nodes and _ESTATE_REC_RE.search(text):
            # Soft: estate beliefs + estate-language in a host report
            warnings.append(
                "host_vs_estate_projection: this looks like a per-host report "
                "but contains estate-scoped recommendation language. Keep "
                "host-scoped recommendations here; put estate-wide items in "
                "the Estate Report. Estate belief ids: "
                + ", ".join(
                    (n.get("id") or "") for n in estate_nodes[:6] if n.get("id")
                )
            )

    return warnings


def _known_host_forms(case_dir) -> set[str]:
    """Lower-cased names (and their log-side short forms) of the case's hosts."""
    try:
        from core.paths import active_case_dir
        cd = case_dir or active_case_dir()
        if not cd:
            return set()
        from core.forensic_citation import host_name_forms, known_case_hosts
        forms: set[str] = set()
        for h in known_case_hosts(cd):
            forms.add(str(h).lower())
            forms.update(host_name_forms(h))
        return forms
    except Exception:  # noqa: BLE001
        return set()


def infer_report_scope(output_path: str,
                       case_dir: str | os.PathLike | None = None) -> dict[str, str]:
    """Infer host vs estate vs case deliverable from the report filename.

    Accepts both modern names (``estate_report.md``, ``host_<HOST>_report.md``)
    and legacy ``<CASE>_estate_report.md`` / ``<CASE>_<HOST>_report.md``.

    The host token must name a host the case knows. Otherwise
    ``CASE_final_report.md`` reads as a host report for a host called
    "final": the narrative narrows to one source, most findings drop out as
    out of scope and the answers cite a claim id instead of a finding.
    With a case directory known — it always is during a run — only a real host
    name selects host scope; without one the filename is trusted.
    """
    base = os.path.basename(output_path or "")
    if base in ("estate_report.md", "estate_report.html") or base.endswith(
        "_estate_report.md"
    ):
        return {"scope": "estate", "host": ""}
    known = _known_host_forms(case_dir)

    def _is_host(token: str) -> bool:
        return not known or token.lower().split(".", 1)[0] in known

    # Modern: host_<HOST>_report.md
    m_host = re.match(r"^host_(.+)_report\.(md|html)$", base, re.I)
    if m_host and _is_host(m_host.group(1)):
        return {"scope": "host", "host": m_host.group(1)}
    # Legacy: reports/<CASE>_<host>_report.md — not the generic investigation report
    m = re.search(r"^(.+)_(.+)_report\.md$", base)
    if m and not base.endswith("_investigation_report.md"):
        host_part = m.group(2)
        if host_part and host_part.lower() not in (
            "investigation", "estate", "trace", "run", "final", "case", "draft",
        ) and _is_host(host_part):
            return {"scope": "host", "host": host_part}
    return {"scope": "case", "host": ""}


def _node_reflected_in_text(node: dict, text: str, text_l: str) -> bool:
    nid = node.get("id") or ""
    if nid and nid in text:
        return True
    stmt = (node.get("statement") or "").strip()
    key = stmt[:48] if len(stmt) >= 32 else stmt
    if key and key.lower() in text_l:
        return True
    return False


def _is_address(host: str) -> bool:
    """Whether a recorded host is an IP address rather than a name."""
    import ipaddress
    try:
        ipaddress.ip_address((host or "").strip())
        return True
    except ValueError:
        return False


def _host_key(host: str) -> str:
    h = (host or "").strip().lower()
    return h if _is_address(h) else h.split(".", 1)[0]


def same_host(a: str, b: str) -> bool:
    """Two recorded host names for one machine.

    The graph carries the name as it was written at the time — the case
    label, its FQDN, or the abbreviated form a log uses (``sql-02`` for
    ``PROD-SQL-02``). A shared suffix alone is not the same machine.
    """
    from core.forensic_citation import host_name_forms

    ka, kb = _host_key(a), _host_key(b)
    if not ka or not kb:
        return False
    if ka == kb:
        return True
    # An address is only ever itself. Treating it like a name would drop
    # everything after the first dot, and two machines on one network would
    # become one host.
    if _is_address(a) or _is_address(b):
        return False
    # The abbreviated forms a log uses are already defined once, with a
    # length floor that keeps a two-character fragment from matching half
    # the estate; a second implementation here would drift from it.
    return bool(set(host_name_forms(a)) & set(host_name_forms(b)))


def node_in_report_scope(
    node: dict, report_scope: str, report_host: str,
    graph: dict | None = None, known=None,
) -> bool:
    """Whether a belief belongs in this deliverable.

    Decided by the hosts the belief is about as recorded (belief_hosts:
    its own host, the one host of a cited read, the hosts of the beliefs
    it rests on, read from ``graph``; without a graph its own host alone),
    never by what its statement says. A host report holds every belief one
    of whose hosts is its host, so a conclusion drawn from two hosts is in
    both reports. A belief with no host recorded cannot be kept out of a
    host report on a guess, so it stays in; an estate-scoped one with no
    host is the case report's.
    """
    if (report_scope or "case").lower() != "host":
        return True
    hosts = belief_hosts(node, graph, known)
    if not hosts or not report_host:
        return (node.get("scope") or "host").lower() != "estate"
    return any(same_host(h, report_host) for h in hosts)


def report_membership(graph: dict | None, report_scope: str, report_host: str, case_dir=None):
    """node_in_report_scope for one deliverable as a function of the node:
    the case's host labels are read once and each belief's answer is kept
    by its id, so a section that asks about every node reads no file per
    node."""
    known = None
    if case_dir and (report_scope or "case").lower() == "host":
        try:
            from core.forensic_citation import known_case_hosts
            known = known_case_hosts(case_dir) or None
        except Exception:  # noqa: BLE001 - no table: every stamp counts
            known = None
    kept: dict[str, bool] = {}

    def include(node: dict) -> bool:
        nid = str(node.get("id") or "")
        if not nid:
            return node_in_report_scope(node, report_scope, report_host, graph, known)
        if nid not in kept:
            kept[nid] = node_in_report_scope(node, report_scope, report_host, graph, known)
        return kept[nid]
    return include


def _looks_like_case_root(path: "os.PathLike | str") -> bool:
    """A case root has a .atlas/ store or the canonical evidence/analysis pair."""
    try:
        p = Path(path)
        if (p / ".atlas").is_dir():
            return True
        return (p / "evidence").is_dir() or (p / "analysis").is_dir()
    except Exception:
        return False


def resolve_case_dir(case_dir: str | None = None) -> Optional[str]:
    """Resolve a tool-supplied case_dir to a real case root.

    LLM tool calls routinely pass the case *name* instead of a
    path. Trusting that string blindly resolved it against the process cwd
    (~/Atlas) into a nonexistent directory, and every loader downstream
    fail-opened to empty state: every task update failed and the final
    report came out empty. Policy:

      1. No case_dir given → active execution-log case_dir.
      2. case_dir resolves to an existing case root → use it.
      3. case_dir matches the active case's basename (the "name not path"
         call pattern) → active case_dir.
      4. Anything else *unrecognized* → refuse (None). A typo'd or stale
         case name must never silently redirect into the active case and
         write there under a false "success" — that is the same fail-open
         this function exists to close, just one level up. Only the exact-name match in step 3 is safe to alias.
    """
    active: Optional[str] = None
    try:
        from core.execution_log import log
        active = log.case_dir() or None
    except Exception:
        active = None

    # A bound session has one case (core.paths.bind_case): that is the
    # active one before its trace is open, and a selector that resolves
    # outside it is refused like an unknown name.
    from core.paths import bound_case, is_inside
    bound = bound_case()
    active = active or bound
    raw = (str(case_dir).strip() if case_dir else "")
    if not raw:
        return active
    try:
        candidate = Path(raw).expanduser()
        if bound and candidate.is_dir() and not is_inside(str(candidate), bound):
            return None
        if candidate.is_dir() and _looks_like_case_root(candidate):
            return str(candidate.resolve())
        if active:
            active_p = Path(active)
            # "CASE-001" for the active ~/cases/CASE-001 — same case.
            if raw.rstrip("/").split("/")[-1] == active_p.name:
                return str(active_p)
            # Unknown/nonexistent string that doesn't name the active case:
            # refuse rather than silently write into it (a typo or stale
            # case name must fail loudly, not redirect).
            return None
        # No active case: accept an existing plain directory as last resort
        # (unit tests point at bare tmp dirs), refuse nonexistent strings.
        if candidate.is_dir():
            return str(candidate.resolve())
    except Exception:
        pass
    return None


def _normalize_evidence(evidence: list[dict] | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in evidence or []:
        if not isinstance(item, dict):
            continue
        out.append({
            "artifact": str(item.get("artifact", ""))[:256],
            "locator": str(item.get("locator", ""))[:2000],
            "call_id": item.get("call_id"),
        })
    return out


def _normalize_gaps(gaps: list[str] | None) -> list[str]:
    return [str(g)[:500] for g in (gaps or []) if str(g).strip()]


def add_node(
    case_dir: str | os.PathLike,
    *,
    kind: str,
    statement: str,
    confidence: str = "SUSPECTED",
    host: str = "",
    scope: str = "host",
    evidence: list[dict] | None = None,
    reasoning: str = "",
    gaps: list[str] | None = None,
    temporal_qualifier: str | None = None,
    parent_ids: list[str] | None = None,
    edge_type: str = "derived_from",
    extra: dict[str, Any] | None = None,
    case_id: str = "",
) -> dict[str, Any]:
    """Add an epistemic node. Optional parent_ids create edges from parents → new."""
    if kind not in NODE_KINDS:
        return {"success": False, "error": f"unknown kind: {kind}"}
    if edge_type not in EDGE_TYPES:
        return {"success": False, "error": f"unknown edge_type: {edge_type}"}
    tier = (confidence or "").upper()
    if tier not in CONFIDENCE_TIERS:
        return {"success": False, "error": f"invalid confidence: {confidence}"}
    scope_v = scope if scope in SCOPES else "host"
    statement = (statement or "").strip()
    if not statement:
        return {"success": False, "error": "statement required"}

    with _LOCK:
        graph = load_graph(case_dir)
        if case_id and not graph.get("case_id"):
            graph["case_id"] = case_id
        for pid in parent_ids or []:
            if pid not in graph.get("nodes", {}):
                return {"success": False, "error": f"unknown parent_id: {pid}"}

        now = _utcnow()
        nid = _next_id(graph, kind)
        initial_status = "conflict" if kind == "conflict" else "new"
        node: dict[str, Any] = {
            "id": nid,
            "kind": kind,
            "status": initial_status,
            "statement": statement,
            "confidence": tier,
            "scope": scope_v,
            "host": str(host or "")[:128],
            "evidence": _normalize_evidence(evidence),
            "reasoning": (reasoning or "")[:4000],
            "gaps": _normalize_gaps(gaps),
            "temporal_qualifier": temporal_qualifier,
            "source_finding_call_id": None,
            "input_call_ids": [],
            "created_at": now,
            "updated_at": now,
        }
        if extra:
            for k, v in extra.items():
                if k not in node and v is not None:
                    node[k] = v
        graph["nodes"][nid] = node
        for pid in parent_ids or []:
            graph["edges"].append({
                "from": pid,
                "to": nid,
                "type": edge_type,
                "meta": {},
            })
        path = save_graph(case_dir, graph)
        return {
            "success": True,
            "node_id": nid,
            "kind": kind,
            "path": str(path),
        }


def add_observation(
    case_dir: str | os.PathLike,
    statement: str,
    *,
    confidence: str = "CONFIRMED",
    evidence: list[dict] | None = None,
    host: str = "",
    reasoning: str = "",
    case_id: str = "",
    attrs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Single-source observation (low interpretation).

    Optional ``attrs`` carries structured fields (e.g. auth event_class,
    source_endpoint) for machine consumers — not a second belief plane.
    """
    extra = {"attrs": attrs} if attrs else None
    return add_node(
        case_dir,
        kind="observation",
        statement=statement,
        confidence=confidence,
        host=host,
        evidence=evidence,
        reasoning=reasoning,
        case_id=case_id,
        extra=extra,
    )


def add_claim(
    case_dir: str | os.PathLike,
    statement: str,
    *,
    confidence: str = "LIKELY",
    observation_ids: list[str] | None = None,
    evidence: list[dict] | None = None,
    host: str = "",
    scope: str = "host",
    reasoning: str = "",
    gaps: list[str] | None = None,
    temporal_qualifier: str | None = None,
    case_id: str = "",
    enforce_validation: bool = True,
) -> dict[str, Any]:
    if enforce_validation:
        errs = validate_claim_statement(
            statement,
            scope=scope,
            temporal_qualifier=temporal_qualifier,
            kind="claim",
        )
        if errs:
            return {"success": False, "gate": "claim_validation", "errors": errs}
    result = add_node(
        case_dir,
        kind="claim",
        statement=statement,
        confidence=confidence,
        host=host,
        scope=scope,
        evidence=evidence,
        reasoning=reasoning,
        gaps=gaps,
        temporal_qualifier=temporal_qualifier,
        parent_ids=observation_ids,
        edge_type="derived_from",
        case_id=case_id,
    )
    if result.get("success"):
        # Soft contradiction scan (does not auto-create unless asked)
        try:
            det = detect_hard_contradictions(case_dir, auto_create=False)
            related = [
                p for p in det.get("pairs", [])
                if result["node_id"] in (p.get("claim_a"), p.get("claim_b"))
            ]
            if related:
                result["contradiction_warnings"] = related
                result["note"] = (
                    "Hard contradiction(s) detected with existing claims. "
                    "Call claim.add_conflict or claim.detect_contradictions "
                    "(auto_create=true) — never silently overwrite."
                )
        except Exception:
            pass
    return result


def add_hypothesis(
    case_dir: str | os.PathLike,
    statement: str,
    *,
    claim_ids: list[str] | None = None,
    confidence: str = "SUSPECTED",
    host: str = "",
    reasoning: str = "",
    gaps: list[str] | None = None,
    case_id: str = "",
) -> dict[str, Any]:
    return add_node(
        case_dir,
        kind="hypothesis",
        statement=statement,
        confidence=confidence,
        host=host,
        evidence=None,
        reasoning=reasoning,
        gaps=gaps,
        parent_ids=claim_ids,
        edge_type="tests",
        case_id=case_id,
    )


def add_conflict(
    case_dir: str | os.PathLike,
    statement: str,
    *,
    claim_ids: list[str],
    possible_explanations: list[str] | None = None,
    evidence_still_required: list[str] | None = None,
    confidence: str = "SUSPECTED",
    host: str = "",
    reasoning: str = "",
    reconciliation_status: str = "open",
    case_id: str = "",
) -> dict[str, Any]:
    """Record disagreement between claims. Does not supersede either side."""
    if not claim_ids or len(claim_ids) < 2:
        return {
            "success": False,
            "error": "conflict requires at least two claim_ids",
        }
    extra = {
        "conflicting_claim_ids": list(claim_ids),
        "possible_explanations": [
            str(x)[:500] for x in (possible_explanations or [])
        ],
        "evidence_still_required": [
            str(x)[:500] for x in (evidence_still_required or [])
        ],
        "reconciliation_status": reconciliation_status or "open",
    }
    result = add_node(
        case_dir,
        kind="conflict",
        statement=statement,
        confidence=confidence,
        host=host,
        reasoning=reasoning,
        gaps=evidence_still_required,
        parent_ids=claim_ids,
        edge_type="contradicts",
        extra=extra,
        case_id=case_id,
    )
    return result


def promote_conclusion(
    case_dir: str | os.PathLike,
    claim_id: str,
    *,
    statement: str | None = None,
    confidence: str | None = None,
    reasoning: str = "",
    gaps: list[str] | None = None,
    case_id: str = "",
) -> dict[str, Any]:
    """Promote an active claim to a conclusion (derived_from edge)."""
    with _LOCK:
        graph = load_graph(case_dir)
        claim = get_node(graph, claim_id)
        if not claim or claim.get("kind") != "claim":
            return {"success": False, "error": f"not an active claim: {claim_id}"}
        if claim.get("status") not in CURRENT_BELIEF_STATUSES | {"needs_review"}:
            return {
                "success": False,
                "error": f"claim {claim_id} status is {claim.get('status')}",
            }
        # Release lock before add_node (it re-acquires)
    tier = confidence or claim.get("confidence", "LIKELY")
    # A CONFIRMED conclusion of a CONFIRMED claim carries the claim's
    # evaluation (core.indicators.evidence_frame_qualifies reads it).
    carried = (claim.get("evaluate_call_id")
               if {str(tier).upper(), str(claim.get("confidence") or "").upper()} == {"CONFIRMED"} else None)
    return add_node(
        case_dir,
        kind="conclusion",
        statement=statement or claim["statement"],
        confidence=tier,
        host=claim.get("host", ""),
        scope=claim.get("scope", "host"),
        evidence=claim.get("evidence"),
        reasoning=reasoning or claim.get("reasoning", ""),
        gaps=gaps if gaps is not None else claim.get("gaps"),
        temporal_qualifier=claim.get("temporal_qualifier"),
        parent_ids=[claim_id],
        edge_type="derived_from",
        extra={"promoted_from_claim_id": claim_id, "evaluate_call_id": carried},
        case_id=case_id,
    )


_ACTION_WORD_RE = re.compile(r"[a-z0-9]+")


def recommendation_fingerprint(phase: str, scope: str, action: str) -> str:
    """Two recommendations that say the same thing in different words are one.

    Order-free content words, so "Isolate FILESRV01 from the network" and
    "Network-isolate the host FILESRV01" fold, while "isolate" and
    "re-image" stay apart. A response plan with forty variations of "monitor
    the network" is the flood an IOC list is also built to refuse.
    """
    words = sorted({w for w in _ACTION_WORD_RE.findall((action or "").lower())
                    if len(w) > 2 and w not in ("the", "and", "for", "from",
                                                "with", "all", "any")})
    return f"{phase}|{scope}|{' '.join(words)}"


def _scopeless(fp: str) -> str:
    """A fingerprint with its scope blanked, for rows that fold across scopes."""
    parts = fp.split("|", 2)
    return f"{parts[0]}|*|{parts[2]}" if len(parts) == 3 else fp


def _same_recommendation(fp_a: str, fp_b: str, *, threshold: float = 0.75) -> bool:
    """Same phase and scope, and content words that mostly overlap — judged
    on the words, so "isolate FILESRV01" and "isolate the host FILESRV01" fold,
    while "isolate" and "re-image" stay apart."""
    try:
        pa, sa, wa = fp_a.split("|", 2)
        pb, sb, wb = fp_b.split("|", 2)
    except ValueError:
        return fp_a == fp_b
    if (pa, sa) != (pb, sb):
        return False
    a, b = set(wa.split()), set(wb.split())
    if not a or not b:
        return a == b
    return len(a & b) / len(a | b) >= threshold


def _step_hosts(known: list[str], have, offered,
                bases: list[dict[str, Any]], objects: list[str]) -> list[str]:
    """The hosts a response step is offered for, by one rule when its row is
    created and when a later call folds into it: the hosts the row has, the
    hosts the call names, each basis's own host and each object that is a
    host by type (a typed host row of a basis, or a case label as written)
    and one of the case's hosts: an operand of the step, never a match in
    its text. These are stored and shown as the step's hosts. The hosts its
    bases are about by what was read or what a conclusion rests on are not
    stored: the catalog reads them from the current bases at every listing
    (core.recommendations.build_catalog, ``basis_hosts``), so a basis
    withdrawn later takes them away, and a done step is not reopened by a
    read of another host's log. A name stays as it was first given; one
    machine is listed once (same_host)."""
    names: list[str] = []

    def add(name) -> None:
        name = str(name or "").strip()
        if not name:
            return
        if not any(n.casefold() == name.casefold() or same_host(n, name) for n in names):
            names.append(name)
    for h in [*(have or []), *(offered or [])]:
        add(h)
    for b in bases:
        add(b.get("host"))
    for o in _host_operands(known, bases, objects):
        add(o)
    return sorted(names)


def _host_operands(known: list[str], bases: list[dict[str, Any]], objects: list[str]) -> list[str]:
    """The objects of a step that are hosts: a host by type (a typed host
    row of a basis, or a case label as written) and one of the case's hosts.
    A step with such operands acts on them, whatever host its bases were
    filed under."""
    typed = {_norm_text(str(r.get("value") or "")) for b in bases for r in (b.get("indicators") or [])
             if isinstance(r, dict) and r.get("type") == "host"} | {_norm_text(k) for k in known}
    return [str(o) for o in objects
            if _norm_text(str(o)) in typed and any(same_host(k, str(o)) for k in known)]


def _plan_row_restated(nodes: dict[str, Any], phase: str, fingerprint: str, objects: list[str],
                       hosts: list[str], language: str) -> str:
    """The id of the standing response-plan row (open or done) a recorded
    step restates, else "": the same phase, wording that is mostly the
    row's verb, its text, or its verb with the call's own objects (scope
    aside), and every object and host of the call already on the row. The
    row is not extended: its objects, hosts and bases come from the findings
    (core.recommendations.sync_class_plan). A call with an object or a host
    the row lacks is a step of its own."""
    fp = _scopeless(fingerprint)
    for nid, n in nodes.items():
        if (not isinstance(n, dict) or n.get("kind") != "recommendation" or not n.get("plan_act")
                or n.get("folded_into") or n.get("status") in ("superseded", "withdrawn")
                or (n.get("response_state") or "open") not in ("open", "done") or n.get("phase") != phase):
            continue
        verb = str(n.get("verb") or "")
        texts = [t for t in (verb, str(n.get("statement") or ""), action_text(verb, objects, language) if verb else "") if t]
        if not any(_same_recommendation(fp, _scopeless(recommendation_fingerprint(phase, "*", t))) for t in texts):
            continue
        have = {str(v).casefold() for v in n.get("indicators") or []}
        row_hosts = [str(h) for h in n.get("hosts") or []]
        if all(str(o).casefold() in have for o in objects) and all(
                any(h.casefold() == r.casefold() or same_host(h, r) for r in row_hosts) for h in hosts):
            return nid
    return ""


def add_recommendation(
    case_dir: str | os.PathLike,
    *,
    action: str,
    phase: str,
    scope: str = "host",
    urgency: str = "soon",
    basis_ids: list[str] | None = None,
    source: str = "recorded",
    rationale: str = "",
    hosts: list[str] | None = None,
    indicators: list[str] | None = None,
    case_id: str = "",
    mandatory: bool = False,
    fingerprint_action: str = "",
    fold_exact: bool = False,
    replace_objects: bool = False,
    language: str = "en",
) -> dict[str, Any]:
    """Record what the responder should do, resting on named beliefs.

    ``indicators`` are the row's objects, the typed values the action names;
    ``fingerprint_action`` is the verb phrase the row folds on when the
    action text carries objects (a second finding that names more objects
    extends the open row, its text rebuilt from the verb and the union of
    the objects). ``fold_exact`` folds on the whole fingerprint only (a
    provider, a unit or a request in the verb keeps rows apart);
    ``replace_objects`` rebuilds an open row's objects from this call
    instead of adding to them. A closed row (done or dismissed) is never
    extended: the same indication folds into it, while a basis or an
    object that arrives after closure is new evidence and opens a new row,
    a mandatory one for a mandatory step.

    The row's ``hosts`` are _step_hosts at creation and at every fold into
    an open row, so a step a second host's finding folds into is that
    host's too (its report lists it). A done host-scoped row offered a host
    it does not name (by the call or a new basis's own host) is not
    extended: the step on that host opens a new row, as other evidence
    after closure does.

    The refusal stance is the finding's: a recommendation names the claims
    or conclusions it derives from, and an estate-wide one must rest on
    evidence that reaches beyond one host — the same rule the report lint
    applied after the fact, now applied when the recommendation is written.
    The one exception is ``source="prior_knowledge"``: a precaution taken on
    what the analyst told Atlas before any evidence was read. It carries no
    basis and says so, because acting in the first hour is the point of
    incident response and pretending the basis is evidence would be worse
    than naming it as suspicion.
    """
    phase = (phase or "").strip().lower()
    scope = (scope or "host").strip().lower()
    urgency = (urgency or "soon").strip().lower()
    source = (source or "recorded").strip().lower()
    # Stored whole: a typed caller's text is bounded by its object count
    # (action_text), and a sentence cut by characters loses the values
    # after the cut from the page.
    action = " ".join((action or "").split())
    if not action:
        return {"success": False, "error": "action required"}
    for value, allowed, name in ((phase, RECOMMENDATION_PHASES, "phase"),
                                 (scope, RECOMMENDATION_SCOPES, "scope"),
                                 (urgency, RECOMMENDATION_URGENCIES, "urgency"),
                                 (source, RECOMMENDATION_SOURCES, "source")):
        if value not in allowed:
            return {"success": False,
                    "error": f"invalid {name}: {value!r} (one of {', '.join(allowed)})"}
    basis_ids = [str(b).strip() for b in (basis_ids or []) if str(b).strip()]

    with _LOCK:
        graph = load_graph(case_dir)
        nodes = graph.get("nodes") or {}
        bases: list[dict[str, Any]] = []
        try:
            from core.forensic_citation import known_case_hosts
            known = list(known_case_hosts(case_dir) or [])
        except Exception:  # noqa: BLE001 - no table: names stay as recorded
            known = []
        if source not in ("prior_knowledge", "gap"):
            if not basis_ids:
                return {"success": False,
                        "error": "basis_ids required: name the claim or conclusion "
                                 "ids this recommendation derives from (a "
                                 "prior_knowledge precaution and a gap step are "
                                 "the only kinds that rest on none)"}
            for bid in basis_ids:
                n = nodes.get(bid)
                if not isinstance(n, dict) or n.get("kind") not in ("claim", "conclusion"):
                    return {"success": False,
                            "error": f"basis {bid} is not a claim or conclusion"}
                if n.get("status") not in CURRENT_BELIEF_STATUSES | {"needs_review"}:
                    return {"success": False,
                            "error": f"basis {bid} is {n.get('status')} — cite a current belief"}
                bases.append(n)
            if scope == "estate":
                base_hosts = {str(b.get("host") or "").strip().lower()
                              for b in bases} - {""}
                reaches = any(b.get("scope") == "estate" for b in bases) or len(base_hosts) >= 2
                if not reaches:
                    return {"success": False,
                            "error": "an estate-scoped recommendation must rest on "
                                     "evidence beyond one host: cite an estate-scoped "
                                     "belief or beliefs on at least two hosts, or "
                                     "record it with scope=host"}
        # A free sentence's verb is the sentence as stored (an open row's text
        # is rebuilt from it); it folds on its first 300 characters, the
        # text rows recorded under the former cut carry.
        verb = fingerprint_action or action
        fingerprint = recommendation_fingerprint(phase, scope, fingerprint_action or action[:300])
        objects = sorted(set(str(i).strip() for i in (indicators or []) if str(i).strip()))
        if source == "recorded" and phase in _BLOCKING_PHASES:
            marked = _marked_values(action, objects)
            # An external value no tool output of this case shows is
            # context, not a step's object. One record of refused steps
            # serves both checks: refused once naming every value, kept
            # without them when the same step comes again.
            unsighted = _unsighted_values(case_dir, action, objects, skip=set(marked))
            offending = sorted(set(marked) | set(unsighted))
            if offending:
                meta = graph.setdefault("meta", {}).setdefault("refused_steps", {})
                # Every value refused under this step so far: a step whose
                # offending values were all refused before is kept without
                # them, so alternating value sets end on the next call.
                refused_before = set(meta.get(fingerprint) or [])
                if not set(offending) <= refused_before:
                    meta[fingerprint] = sorted(refused_before | set(offending))
                    save_graph(case_dir, graph)
                    parts = []
                    if unsighted:
                        parts.append(
                            f"Recommendation refused: the action names {', '.join(sorted(unsighted))}, which no "
                            "tool output of this case shows. A value from the brief or the threat context is "
                            "context until a call shows it. Record the step without them, or record an "
                            "investigate step to search for them. Sent again unchanged, the step is recorded "
                            "without them.")
                    if marked:
                        mk = sorted(marked)
                        parts.append(
                            "This step names " + "; ".join(f"{v} ({marked[v]})" for v in mk)
                            + ": shared infrastructure: hunt, never block. Record the step without "
                            + ("it" if len(mk) == 1 else "them")
                            + "; the indicator list keeps " + ("it" if len(mk) == 1 else "them")
                            + " as a hunt item. Recorded again as it is, the step is kept with "
                            + ("that value" if len(mk) == 1 else "those values") + " moved to a hunt note.")
                    return {"success": False,
                            "gate": "recommendation_value_unsighted" if unsighted else "shared_infrastructure_step",
                            "error": " ".join(parts)}
                # The same step again: kept without the values.
                action = _without_values(action, offending)
                verb = fingerprint_action or action
                objects = [o for o in objects if o not in offending]
                if not objects and not action:
                    return {"success": False,
                            "gate": "recommendation_value_unsighted" if unsighted else "shared_infrastructure_step",
                            "error": "with those values removed the step names nothing"}
                notes = []
                if marked:
                    notes.append("Hunt, never block: " + "; ".join(f"{v} ({marked[v]})" for v in sorted(marked)) + ".")
                if unsighted:
                    notes.append(f"Named {len(unsighted)} value(s) no tool output shows; removed: "
                                 f"{', '.join(sorted(unsighted))}.")
                rationale = ((rationale + " ") if rationale else "") + " ".join(notes)
                meta.pop(fingerprint, None)
                save_graph(case_dir, graph)
                removed_marked = offending
            else:
                removed_marked = []
        else:
            removed_marked = []
        if source == "recorded":
            planned = _plan_row_restated(nodes, phase, fingerprint, objects,
                                         _step_hosts(known, (), hosts, bases, objects), language)
            if planned:
                return {"success": True, "duplicate": True, "node_id": planned, "extended": False,
                        "note": f"already in the response plan as {planned}, which the findings keep current"}
        for nid, n in nodes.items():
            if n.get("kind") != "recommendation" or n.get("status") in ("superseded", "withdrawn"):
                continue
            fp_old = n.get("fingerprint") or ""
            if fold_exact:
                same = fp_old == fingerprint
            else:
                same = _same_recommendation(fp_old, fingerprint)
                # A mandatory escalation folds on its wording whatever the
                # scope: the existing row becomes mandatory with the new
                # basis added.
                if not same and (mandatory or n.get("mandatory")):
                    same = _same_recommendation(_scopeless(fp_old), _scopeless(fingerprint))
            if not same:
                continue
            state = n.get("response_state")
            have = set(n.get("indicators") or [])
            fresh = [o for o in objects if o not in have]
            new_basis = [b for b in basis_ids if b not in (n.get("basis_ids") or [])]
            row_hosts = list(n.get("hosts") or ([n["host"]] if n.get("host") else []))
            named = _step_hosts(known, row_hosts, hosts, bases, objects)
            new_hosts = [h for h in named
                         if not any(h.casefold() == r.casefold() or same_host(h, r) for r in row_hosts)]
            if state == "dismissed" and not mandatory:
                continue   # a dismissed row does not block a restatement
            if state == "done":
                # The done row's note records what was done. The same
                # indication folds into it; a basis with nothing already on
                # the row, or a new object, is new evidence after closure
                # and opens a new row (a mandatory one for a mandatory step).
                # A host-scoped step done on one host is not done on another.
                # A step with host operands acts on those hosts (a new one is
                # a fresh object), not on the host its basis was filed under.
                if fresh or (new_basis and not (objects and not fresh)) or (
                        new_hosts and (n.get("response_scope") or "host") == "host"
                        and not _host_operands(known, bases, objects)):
                    continue
            changed = False
            if state == "open" and named != row_hosts:
                n["hosts"] = named
                n["host"] = named[0] if len(named) == 1 else ""
                changed = True
            old_text = str(n.get("verb") or "")
            if (state == "open" and not fingerprint_action and old_text
                    and old_text == n.get("statement") and len(action) > len(old_text)
                    and action.startswith(old_text)):
                # An open free sentence stored shorter (under the former
                # 300-character cut) takes the whole sentence restated, so its
                # tail's values reach the page. A strict prefix only; a row
                # whose text was since rebuilt from its objects keeps its verb.
                n["verb"] = n["statement"] = action
                changed = True
            if mandatory and not n.get("mandatory"):
                n["mandatory"] = True
                changed = True
            for bid in new_basis:
                n.setdefault("basis_ids", []).append(bid)
                graph["edges"].append({"from": bid, "to": nid, "type": "derived_from", "meta": {}})
                changed = True
            extended = False
            if state == "open" and (fresh or (replace_objects and set(objects) != have)):
                # An open row follows the fuller derivation: its objects (the
                # union, or this call's when it rebuilds them), its text from
                # the verb and every object, and, when the new step is more
                # urgent, its urgency; the change is recorded in the rationale.
                merged = objects if replace_objects else sorted(have | set(fresh))
                n["indicators"] = merged
                n["verb"] = n.get("verb") or verb
                n["statement"] = action_text(n["verb"], merged, language)
                if _URGENCY_ORDER.get(urgency, 9) < _URGENCY_ORDER.get(str(n.get("urgency")), 9):
                    n["urgency"] = urgency
                n["reasoning"] = (rationale or str(n.get("reasoning") or ""))[:800] + (
                    f" (extended with {', '.join(fresh[:8])}"
                    + (f" and {len(fresh) - 8} more" if len(fresh) > 8 else "")
                    + (f" from {', '.join(basis_ids)}" if basis_ids else "") + ")" if fresh else "")
                extended = changed = True
            if changed:
                n["updated_at"] = _utcnow()
                save_graph(case_dir, graph)
            return {"success": True, "duplicate": True, "node_id": nid, "extended": extended,
                    "note": f"{'extended' if extended else 'already recommended as'} {nid}"}

    if bases:
        confidence = max((str(b.get("confidence") or "UNCONFIRMED").upper() for b in bases),
                         key=lambda tier: _TIER_RANK.get(tier, 0))
    else:
        confidence = "SUSPECTED"
    host_list = _step_hosts(known, (), hosts, bases, objects)
    result = add_node(
        case_dir,
        kind="recommendation",
        statement=action,
        confidence=confidence,
        host=host_list[0] if len(host_list) == 1 else "",
        scope="estate" if scope == "estate" else "host",
        reasoning=rationale,
        parent_ids=basis_ids,
        edge_type="derived_from",
        extra={
            "phase": phase,
            "urgency": urgency,
            "response_scope": scope,
            "source": source,
            "basis_ids": basis_ids,
            "hosts": host_list,
            "indicators": objects,
            "verb": verb,
            "response_state": "open",
            "state_changed_at": None,
            "state_changed_by": "",
            "fingerprint": fingerprint,
            # An escalation owed whoever owns the device: never dismissed
            # by the owner rules, ordered before every other open row.
            "mandatory": True if mandatory else None,
        },
        case_id=case_id,
    )
    if removed_marked and isinstance(result, dict):
        result["removed_values"] = removed_marked
    return result


# Phases whose step acts on a value (block, isolate, clean, restore, harden):
# a value on published shared infrastructure is hunted, never acted on.
_BLOCKING_PHASES = frozenset({"contain", "eradicate", "recover", "harden"})


def _marked_values(action: str, objects: list[str]) -> dict[str, str]:
    """The network values a recorded step names whose catalogue mark is a
    shared edge or a vendor service (ATLAS_REC_MARKED_VALUES), with the
    mark's text."""
    from core.envfile import env_flag
    if not env_flag("ATLAS_REC_MARKED_VALUES"):
        return {}
    from core.entities import domains_in, extract
    from core.indicators import shared_mark
    from core.shared_infrastructure import mark_text
    text = " ".join([action, *objects])
    found: list[tuple[str, str]] = []
    for ent in extract(text):
        kind, _, value = ent.partition(":")
        if kind in ("ip", "url", "email"):
            found.append((kind, value))
    found += [("domain", d) for d in domains_in(text)]
    out: dict[str, str] = {}
    for kind, value in found:
        m = shared_mark(kind, value)
        if m and m.get("mark") in ("shared_edge", "vendor_service"):
            # The value as the step wrote it, so it can be removed from it.
            written = next((o for o in objects if o.casefold() == value.casefold()), value)
            out[written] = mark_text(m)
    return out


def _external_domain(name: str) -> bool:
    """A name under a delegated top-level domain: an internal name under a
    special-use suffix (.local, .internal, .arpa, ...) is not an external
    value."""
    try:
        from core.ioc_catalog import _SPECIAL_USE_RE, _tlds
    except Exception:  # noqa: BLE001
        return True
    low = name.lower().rstrip(".")
    return _SPECIAL_USE_RE.search(low) is None and low.rsplit(".", 1)[-1] in _tlds()


def _external_host(value: str, kind: str) -> bool:
    """A URL's or a mail address's host is external unless it is a name
    under a special-use suffix (an address host is judged as an address)."""
    from urllib.parse import urlsplit
    try:
        host = (value.rsplit("@", 1)[-1] if kind == "email"
                else (urlsplit(value if "://" in value else "http://" + value).hostname or ""))
    except ValueError:
        return True
    if not host or re.fullmatch(r"[\d.]+|\[?[0-9a-f]*:[0-9a-f:]*\]?", host, re.I):
        return True
    return _external_domain(host)


def _unsighted_values(case_dir, action: str, objects: list[str], skip: set[str] = frozenset()) -> list[str]:
    """The external network values of a step (public addresses outside the
    internal and never-block ranges, URLs, mail addresses, domains) that no
    tool output of this case shows in a located sighting; the case's own
    assets are not asked (ATLAS_REC_VALUE_SIGHTING)."""
    from core.envfile import env_flag
    if not env_flag("ATLAS_REC_VALUE_SIGHTING"):
        return []
    from core.entities import domains_in, extract
    from core.indicators import _never_block, is_private_ip, sightings
    text = " ".join([action, *objects])
    found: list[tuple[str, str]] = []
    for ent in extract(text):
        kind, _, value = ent.partition(":")
        if kind == "ip" and (is_private_ip(value) or _never_block(value)):
            continue
        if kind in ("url", "email") and not _external_host(value, kind):
            continue                      # an internal name under a special-use suffix
        if kind in ("ip", "url", "email"):
            found.append((kind, value))
    found += [("domain", d) for d in domains_in(text) if _external_domain(d)
              and not any(k in ("url", "email") and d in v.lower() for k, v in found)]
    try:
        from core.own_assets import lookup, own_assets
        assets = own_assets(case_dir)
    except Exception:  # noqa: BLE001
        assets, lookup = {}, None
    out: list[str] = []
    for kind, value in found:
        written = next((o for o in objects if o.casefold() == value.casefold()), value)
        if written in skip or written in out:
            continue
        hit = lookup(assets, value, kind) if lookup is not None and assets else None
        # A value the brief lists is grounded by the owner's word; a name or
        # address an Environment row only covers is not: no evidence shows it.
        if hit and hit.get("type") not in ("net", "domain_member"):
            continue
        try:
            seen = sightings(kind, value, [], case_dir=case_dir, limit=1)
        except Exception:  # noqa: BLE001 - a sighting lookup that fails refuses nothing
            continue
        if not any(s.get("located") for s in seen):
            out.append(written)
    return out


def _without_values(action: str, values: list[str]) -> str:
    """The step with each value removed as a whole token: a value inside a
    longer one (an address that is the prefix of another, a domain inside a
    subdomain) is not cut out of it. A sentence's closing dot is no part of
    a token."""
    out = action
    for v in sorted(values, key=len, reverse=True):
        out = re.sub(r"(?<![\w.\-])" + re.escape(v) + r"(?![\w\-]|\.\w)", "", out, flags=re.IGNORECASE)
    out = re.sub(r"\s+([,;.])", r"\1", out)
    out = re.sub(r"(?:,\s*){2,}", ", ", out)
    return " ".join(out.split()).strip(" ,;")


# A mandatory escalation closed as done needs to say what was done: the
# note is what the report shows in the row's place.
MIN_STATE_NOTE = 10


# The actor of a state the response plan set itself (core.recommendations
# .sync_class_plan): a row it dismissed because no current finding warrants
# it, which it alone opens again. Reserved: no caller of
# set_recommendation_state may name it, so a person's or the model's
# dismissal is never taken for the plan's.
PLAN_ACTOR = "response plan"


def new_plan_row(graph: dict[str, Any]) -> dict[str, Any]:
    """An empty open derived recommendation added to ``graph``, not saved:
    the plan's sync fills it and writes its edits in one save."""
    now = _utcnow()
    nid = _next_id(graph, "recommendation")
    node = {
        "id": nid, "kind": "recommendation", "status": "new", "statement": "", "confidence": "SUSPECTED",
        "scope": "host", "host": "", "evidence": [], "reasoning": "", "gaps": [], "temporal_qualifier": None,
        "source_finding_call_id": None, "input_call_ids": [], "created_at": now, "updated_at": now,
        "source": "derived", "basis_ids": [], "hosts": [], "indicators": [],
        "response_state": "open", "state_changed_at": None, "state_changed_by": "",
    }
    graph["nodes"][nid] = node
    return node


def set_recommendation_state(
    case_dir: str | os.PathLike,
    node_id: str,
    state: str,
    *,
    actor: str = "",
    note: str = "",
    run: str = "",
) -> dict[str, Any]:
    """Mark a recommendation open, done or dismissed — the responder's
    bookkeeping, separate from the belief status the graph keeps. A
    mandatory escalation is never dismissed; it is closed as done with a
    note, which the report shows.
    ``run``: set only by the run's own two writers, never from a request:
    "source" (the report-time pass, on what the step's source says) or
    "model" (the model's own close). A person's change stores "", whatever
    the account is called (core.recommendations._run_close)."""
    state = (state or "").strip().lower()
    note = " ".join(str(note or "").split())[:400]
    if " ".join(str(actor or "").split()).casefold() == PLAN_ACTOR:
        return {"success": False, "error": f"{PLAN_ACTOR!r} is the plan's own actor: name who changes the state"}
    if state not in RECOMMENDATION_STATES:
        return {"success": False,
                "error": f"invalid state: {state!r} (one of {', '.join(RECOMMENDATION_STATES)})"}
    with _LOCK:
        graph = load_graph(case_dir)
        node = get_node(graph, node_id)
        if not node or node.get("kind") != "recommendation":
            return {"success": False, "error": f"not a recommendation: {node_id}"}
        if node.get("mandatory"):
            if state == "dismissed":
                return {"success": False, "gate": "mandatory_escalation",
                        "error": "a mandatory escalation cannot be dismissed; close it as "
                                 "done with a note saying what was done"}
            if state == "done" and len(note) < MIN_STATE_NOTE:
                return {"success": False, "gate": "mandatory_escalation",
                        "error": "closing a mandatory escalation needs a note of at least "
                                 f"{MIN_STATE_NOTE} characters saying what was done"}
        apply_response_state(node, state, actor=actor, note=note, run=run)
        save_graph(case_dir, graph)
    return {"success": True, "node_id": node_id, "response_state": state}


def apply_response_state(node: dict[str, Any], state: str, *, actor: str, note: str = "", run: str = "") -> None:
    """Write a state change onto a recommendation node, not saved: the one
    set of fields set_recommendation_state stores, for a writer that saves
    the node with another edit in the same hold."""
    now = _utcnow()
    node["response_state"] = state
    node["state_changed_at"] = now
    node["state_changed_by"] = str(actor or "")[:128]
    node["state_by_run"] = str(run or "")[:16]
    node["state_note"] = note if state != "open" else ""
    node["updated_at"] = now


# A withdrawal must say why: the reason is the only record of what the
# run stopped asserting and on what grounds. Shorter than this is a label,
# not an explanation.
MIN_WITHDRAW_REASON = 20
# The bound a withdrawal's reason is kept at, on a withdrawn node and in the
# result of a refused finding's withdrawal (tools.claim_tools._withdraw_refused)
# and its reader (core.work_order._refusal_withdrawal).
WITHDRAW_REASON_CHARS = 1000


def mark_window_noted(case_dir: str | os.PathLike, claim_id: str, mark: int = 0) -> None:
    """Mark a claim that drew a window note (core.incident_window), with the
    trace position the note was raised at."""
    with _LOCK:
        graph = load_graph(case_dir)
        node = get_node(graph, claim_id)
        if node is None:
            return
        node["window_noted"] = True
        node["window_noted_mark"] = int(mark or 0)
        save_graph(case_dir, graph)


def mark_supersede_declined(case_dir: str | os.PathLike, claim_id: str, old_id: str) -> None:
    """Mark a claim recorded to replace ``old_id`` whose replacement was not
    applied (its words do not restate that finding), so the pair can be
    named while both stand."""
    with _LOCK:
        graph = load_graph(case_dir)
        node = get_node(graph, claim_id)
        if node is None or not old_id or old_id == claim_id:
            return
        node["supersedes_declined"] = str(old_id)
        save_graph(case_dir, graph)


def withdraw_exit(old_id: str, refuter: str) -> str:
    """The one exit every model-read text names for a belief another one
    shows wrong (the same-object row note, the map's label conflict note,
    the standing contradictions warning, the weak-answer note): a
    withdrawal whose reason names the refuter. supersede with a new_id
    means revised: it hands the older's typed indicators, question links
    and dependants to the newer, so a refuted side would pass to the belief
    that refutes it."""
    return (f'claim.supersede(old_id="{old_id}", reason="shown wrong by {refuter}: <what it shows>") '
            f"(withdrawn; nothing it carried passes to {refuter})")


def review_outcome() -> str:
    """How a re-read belief marked needs_review is closed, in every text that
    asks for it (the rerun objective, the rerun brief's goal and next steps,
    the investigation plan's revisit step): a belief the evidence now shows
    wrong is withdrawn (withdraw_exit); new_id only for a corrected version,
    since it hands the older's sides to the belief it names."""
    return ("claim.revalidate, citing the calls that re-read its evidence, when it still holds; when the "
            "evidence shows it wrong, " + withdraw_exit("<its id>", "<the call or belief that shows it>")
            + ", with no new_id; claim.supersede with new_id only when a new belief states a corrected "
              "version of it")


# The settling exits of a finding under review that a re-read does not show
# as it stands, split as tools._gates.citation_support.shows_items splits a
# read: the report gate's review issue and claim.revalidate's refusals name
# them from here, and supersedes_target applies a replacement only on the
# revised side. A re-record carries the old finding's typed indicators and
# question links (_supersede), so a refuted finding is never replaced by the
# belief that refutes it.

def rerecord_call(claim_id: str, host: str = "") -> str:
    """The one call that records a finding under review again in its place,
    its host named so the record is not refused for a host guessed from a
    path."""
    return f"misc.record_finding(supersedes={claim_id}" + (f", host={host}" if host else "") + ")"


def revised_exit(claim_id: str, host: str = "") -> str:
    """The way of a read that shows the finding's own identifiers with a
    detail changed."""
    return (f"record what it shows with {rerecord_call(claim_id, host)}, which replaces the "
            "finding and keeps its indicators and question links")


def refuted_exit(claim_id: str, read: str) -> str:
    """The way of a read that shows the finding wrong; ``read`` names the
    refuting call ("call 12")."""
    return (f"withdraw it with {withdraw_exit(claim_id, read)}, then record what the read shows, "
            "when it is a finding, without supersedes=")


def review_exits(claim_id: str, host: str = "", read: str = "call <the read>") -> str:
    """Both ways, with the test that splits them, for a text that cannot
    tell which one a read will take."""
    return ("When the read shows the identifiers the finding names (its file, path, hash, "
            "address) with a detail changed (a time, a count, a state), "
            + revised_exit(claim_id, host) + ". When none of them is in the read, or other values "
            "stand in their place, the read shows it wrong: " + refuted_exit(claim_id, read) + ".")


def mark_beside_shown(case_dir: str | os.PathLike, shown: dict[str, dict[str, int]]) -> None:
    """Stamp the older beliefs a same-object note quoted: ``shown`` maps a
    node id to {object key: tier rank of the belief it was shown beside}
    (core.same_object). A higher rank replaces a lower one."""
    if not shown:
        return
    with _LOCK:
        graph = load_graph(case_dir)
        changed = False
        for nid, objs in shown.items():
            node = get_node(graph, nid)
            if node is None:
                continue
            stamp = dict(node.get("beside_shown") or {})
            for obj, rank in objs.items():
                if int(rank) > int(stamp.get(obj) or 0):
                    stamp[obj] = int(rank)
                    changed = True
            node["beside_shown"] = stamp
        if changed:
            save_graph(case_dir, graph)


# Typed rows a withdrawal names (its result, the report's Withdrawn findings
# line); the rest are counted, never listed.
_LEFT_SHOWN = 5


def rows_leaving(node: dict[str, Any]) -> tuple[list[dict[str, str]], int]:
    """The typed indicator rows a withdrawn belief takes out of the report
    with it, as (type, value, side), the first _LEFT_SHOWN and the count of
    the rest."""
    rows = [{"type": str(r.get("type")), "value": str(r.get("value")), "side": str(r.get("side") or "")}
            for r in node.get("indicators") or [] if isinstance(r, dict) and r.get("type") and r.get("value")]
    return rows[:_LEFT_SHOWN], max(0, len(rows) - _LEFT_SHOWN)


def withdrawn_findings(graph: dict[str, Any], include=None, fids: dict | None = None) -> list[dict[str, Any]]:
    """The withdrawn claims and conclusions (a belief the run stopped
    asserting, one shown wrong among them), for the report's Withdrawn
    findings list: id, finding id, statement, reason and the typed rows that
    left with it. ``include`` filters by node (report scope). ``fids``: the
    finding index's node id to F-id (a node carries no number of its own),
    so the list names a withdrawn finding by the number the report's
    references to it print."""
    out: list[dict[str, Any]] = []
    for nid, n in sorted((graph.get("nodes") or {}).items()):
        if not isinstance(n, dict) or n.get("status") != "withdrawn" \
                or n.get("kind") not in ("claim", "conclusion") or (include is not None and not include(n)):
            continue
        rows, more = rows_leaving(n)
        out.append({"id": nid, "finding_id": str((fids or {}).get(nid) or n.get("finding_id") or ""),
                    "statement": str(n.get("statement") or ""), "reason": str(n.get("withdraw_reason") or ""),
                    "rows": rows, "more": more})
    return out


def withdrawn_finding_lines(graph: dict[str, Any], language: str = "en", include=None,
                            fids: dict | None = None) -> list[str]:
    """The report's Withdrawn findings lines, one renderer for both report
    paths. Statement and reason are analyst words, quoted (shown_name), so
    neither starts a report line of its own."""
    from core.coverage_ledger import shown_name
    from core.report_i18n import t
    lines = []
    for w in withdrawn_findings(graph, include, fids):
        head = f"**{w['finding_id']}** (`{w['id']}`)" if w["finding_id"] else f"**{w['id']}**"
        line = (f"- {head}: {shown_name(' '.join(w['statement'].split()), limit=300)}; "
                f"{t('withdrawn_word', language)}: {shown_name(' '.join(w['reason'].split()), limit=400)}")
        if w["rows"]:
            line += f"; {t('withdrawn_rows', language)}: " + ", ".join(
                f"{r['type']} {shown_name(r['value'], limit=120)}" + (f" ({r['side']})" if r["side"] else "")
                for r in w["rows"])
            if w["more"]:
                line += ", " + t("withdrawn_more", language).format(n=w["more"])
        lines.append(line)
    return lines


def supersede(
    case_dir: str | os.PathLike,
    old_id: str,
    new_id: str = "",
    *,
    reason: str = "",
    named_only: bool = False,
) -> dict[str, Any]:
    """_supersede, then the response plan built again from the beliefs
    that stand (core.recommendations.sync_class_plan): a class step rests on
    what the run asserts now, not on what a retired belief said. The plan
    never fails a supersession."""
    out = _supersede(case_dir, old_id, new_id, reason=reason, named_only=named_only)
    if out.get("success"):
        try:
            from core.case_config import get_report_language
            from core.recommendations import sync_class_plan
            sync_class_plan(case_dir, get_report_language(case_dir))
        except Exception:  # noqa: BLE001
            pass
    return out


def _supersede(
    case_dir: str | os.PathLike,
    old_id: str,
    new_id: str = "",
    *,
    reason: str = "",
    named_only: bool = False,
) -> dict[str, Any]:
    """Mark old node superseded by new after reconciliation. Never deletes.

    With no ``new_id`` (or the node's own id) the node is withdrawn instead:
    a belief the run can no longer support and has nothing to replace it
    with. It leaves the current beliefs, so no gate or report counts it, and
    stays on the graph with the reason, which is required.

    ``named_only``: a replacement in other words a review point's key
    admitted (tools._gates.supersedes_target.wording_key) carries a typed
    row only when the successor's statement names its value (presence, a
    negated clause included: the value is still its subject); any other
    row goes to the successor's ``indicators_dropped`` as not carried, so
    the indicator file lists it as not exported until it is typed again.
    """
    with _LOCK:
        graph = load_graph(case_dir)
        old = get_node(graph, old_id)
        if not old:
            return {"success": False, "error": f"unknown old_id: {old_id}"}
        if old.get("kind") == "recommendation":
            return {"success": False, "gate": "recommendation_state",
                    "error": (f"{old_id} is a recommendation: it is closed with "
                              "update_recommendation (done, with a note for a mandatory "
                              "escalation), never superseded or withdrawn")}
        if old.get("status") == "superseded" and new_id and new_id != old_id \
                and str(old.get("superseded_by") or "") == new_id:
            # The state asked for holds (a record replaced it already):
            # a refusal here is one a model answers by asking again.
            return {"success": True, "old_id": old_id, "new_id": new_id, "already": True,
                    "note": f"{old_id} is already superseded by {new_id}; nothing changed"}
        if old.get("status") in ("superseded", "withdrawn"):
            return {
                "success": False,
                "error": f"{old_id} already {old.get('status')}",
            }
        now = _utcnow()
        if not new_id or new_id == old_id:
            if len((reason or "").strip()) < MIN_WITHDRAW_REASON:
                return {
                    "success": False,
                    "error": (f"withdrawing {old_id} needs a reason of at least "
                              f"{MIN_WITHDRAW_REASON} characters: what the run "
                              "stopped asserting and why the evidence does not "
                              "support it"),
                }
            old["status"] = "withdrawn"
            old["updated_at"] = now
            old["withdraw_reason"] = reason.strip()[:WITHDRAW_REASON_CHARS]
            graph["nodes"][old_id] = old
            from core.conclusion_door import basis_changed
            basis_changed(graph, old_id)
            path = save_graph(case_dir, graph)
            out = {
                "success": True,
                "old_id": old_id,
                "withdrawn": True,
                "path": str(path),
            }
            # What leaves with it, named at once: a wrong withdrawal of a
            # sharper version is otherwise silent until close-out.
            rows, more = rows_leaving(old)
            lone, reopened = [], False
            try:
                from core.investigation_tasks import answers_resting_only_on, repair_unsupported_answers
                lone = answers_resting_only_on(case_dir, old_id)
                # Its questions are open from now on, not only from close-out:
                # a question shown answered by a withdrawn belief gets no more
                # work, and a model reopening it by hand meets the part gates.
                repair_unsupported_answers(case_dir, claim_id=old_id)
                reopened = True
            except Exception:  # noqa: BLE001 - the task store must never fail a withdrawal
                pass
            if rows:
                out["rows_withdrawn"] = rows
                if more:
                    out["rows_withdrawn_more"] = more
            if lone:
                out["answers_lost"] = lone
            if rows or lone:
                out["note"] = (
                    (f"{old_id}'s typed indicators left the report with it: "
                     + "; ".join(f"{r['type']} {r['value']}" + (f" ({r['side']})" if r["side"] else "")
                                 for r in rows)
                     + (f"; +{more} more" if more else "")
                     + ". A row the evidence still holds is typed again (claim.add_indicators) on the "
                       "belief that states it, with the side that belief gives it; a row this withdrawal "
                       "refutes is typed again on no belief. " if rows else "")
                    + (f"Questions {old_id} alone answered "
                       + ("are reopened" if reopened else "reopen at close-out") + f": {', '.join(lone)}."
                       if lone else "")).strip()
            return out
        new = get_node(graph, new_id)
        if not new:
            return {"success": False, "error": f"unknown new_id: {new_id}"}
        # The typed indicators of a revised belief belong to its successor
        # unless the successor already states the value.
        carried = [r for r in (old.get("indicators") or []) if isinstance(r, dict)]
        if carried and new.get("kind") in ("claim", "conclusion"):
            have = {(r.get("type"), str(r.get("value") or "").lower())
                    for r in (new.get("indicators") or []) if isinstance(r, dict)}
            rows = [dict(r, carried_from=old_id) for r in carried
                    if (r.get("type"), str(r.get("value") or "").lower()) not in have]
            if named_only:
                from core.indicators import _found
                said = str(new.get("statement") or "")
                kept = [r for r in rows if r.get("value") and _found(str(r.get("type") or ""), str(r["value"]), said)]
                merge_dropped_rows(new, [{"type": r.get("type"), "value": r.get("value"), "refusal": "not_carried",
                                          "reason": "not carried: the re-record no longer names it",
                                          "carried_from": old_id} for r in rows if r not in kept])
                rows = kept
            merge_indicator_rows(new, rows)
        # So do the rows it was refused, unless the successor carries the
        # value they stood for (merge_dropped_rows resolves those).
        refused = [d for d in (old.get("indicators_dropped") or []) if isinstance(d, dict)]
        if refused and new.get("kind") in ("claim", "conclusion"):
            own = {(d.get("type"), str(d.get("value") or "").lower())
                   for d in (new.get("indicators_dropped") or []) if isinstance(d, dict)}
            merge_dropped_rows(new, [dict(d, carried_from=old_id) for d in refused
                                     if (d.get("type"), str(d.get("value") or "").lower()) not in own])
        # A recommendation that rests on the revised belief rests on its
        # successor; the swap is recorded on the recommendation.
        for rid, rec in list(graph.get("nodes", {}).items()):
            if not isinstance(rec, dict) or rec.get("kind") != "recommendation" \
                    or old_id not in (rec.get("basis_ids") or []):
                continue
            rec["basis_ids"] = list(dict.fromkeys(new_id if b == old_id else b for b in rec["basis_ids"]))
            rec["basis_carried_from"] = list(dict.fromkeys([*(rec.get("basis_carried_from") or []), old_id]))
            graph["edges"].append({"from": new_id, "to": rid, "type": "derived_from",
                                   "meta": {"carried_from": old_id}})
        old["status"] = "superseded"
        old["updated_at"] = now
        old["superseded_by"] = new_id
        old["supersede_reason"] = (reason or "")[:1000]
        graph["nodes"][old_id] = old
        # A conclusion resting on the revised belief rests on its successor.
        from core.conclusion_door import basis_changed
        basis_changed(graph, old_id, new_id)
        graph["edges"].append({
            "from": new_id,
            "to": old_id,
            "type": "supersedes",
            "meta": {"reason": (reason or "")[:500]},
        })
        path = save_graph(case_dir, graph)
        # A question the old belief answered is answered by its successor:
        # the task keeps its answer instead of being reopened at close-out.
        # A part that waited for this record and refused it is named with
        # the refusal: the step that asked for the record promised the link.
        not_answered: list[str] = []
        try:
            from core.investigation_tasks import carry_links_on_supersede
            carry_links_on_supersede(case_dir, old_id, new_id, refused=not_answered)
        except Exception:  # noqa: BLE001 - the task store must never fail a supersession
            pass
        return {
            "success": True,
            "old_id": old_id,
            "new_id": new_id,
            "path": str(path),
            **({"task_parts_not_answered": not_answered} if not_answered else {}),
        }


def revalidate(
    case_dir: str | os.PathLike,
    node_id: str,
    *,
    call_ids: list[int],
    note: str = "",
    trace: str = "",
) -> dict[str, Any]:
    """Record that a belief under review was re-checked against the current
    evidence and still holds. Never deletes: the review that questioned it
    stays on the node as history.

    ``needs_review`` is set when evidence a belief cites changed or an
    analyst fact naming its entities moved, and was cleared only by
    superseding the belief or promoting it. A belief the investigator
    re-read and found unchanged had no verb, so the report kept listing it
    under gaps and every rerun kept starting an investigator for it.
    ``call_ids`` are the calls that re-read the evidence; the claim tool
    holds them to the citation test before this is called, so the graph
    records what it is handed. ``trace`` names the trace the calls belong
    to, since the graph outlives a run's trace.

    A node that went under review only through this belief (a conclusion,
    a recommendation, a claim resting on an observation: it carries the
    bases it was marked for in ``invalidated_via``) returns with it once
    every belief it derives from is current again, unless one of its bases
    was withdrawn or reworded under the words it keeps
    (core.conclusion_door.basis_moved): that conclusion is recorded again.
    A node questioned in its own right carries no such stamp and needs its
    own re-validation.
    A task that was reopened because of these beliefs is answered again
    once every belief it rests on is current.
    """
    ids: list[int] = []
    for c in call_ids or []:
        try:
            ids.append(int(c))
        except (TypeError, ValueError):
            continue
    if not ids:
        return {"success": False,
                "error": "call_ids required: the calls that re-read the evidence "
                         "the belief rests on"}
    with _LOCK:
        graph = load_graph(case_dir)
        node = get_node(graph, node_id)
        if not node:
            return {"success": False, "error": f"unknown node_id: {node_id}"}
        if node.get("status") != "needs_review":
            return {"success": False,
                    "error": (f"{node_id} is {node.get('status')}: only a belief "
                              "under review (needs_review) can be re-validated")}
        now = _utcnow()

        def _clear(n: dict[str, Any], via: str = "") -> None:
            history = list(n.get("review_history") or [])
            record = {
                "invalidation_reason": n.get("invalidation_reason") or "",
                "invalidated_at": n.get("invalidated_at"),
                "invalidated_by": n.get("invalidated_by"),
                "revalidated_at": now,
                "call_ids": ids,
                "trace": trace or "",
                "note": (note or "")[:1000],
            }
            if via:
                record["via"] = via
            history.append({k: v for k, v in record.items() if v not in (None, "", [])
                            or k in ("invalidation_reason", "revalidated_at", "call_ids")})
            n["review_history"] = history
            n["status"] = "unchanged"
            n["updated_at"] = now
            n["revalidated_at"] = now
            n["revalidation_call_ids"] = ids
            for stale in ("invalidation_reason", "invalidated_at", "invalidated_by",
                          "invalidated_via"):
                n.pop(stale, None)

        _clear(node)
        graph["nodes"][node_id] = node
        nodes = graph.get("nodes") or {}
        edges = graph.get("edges") or []
        from core.conclusion_door import basis_moved
        also: list[str] = []
        queue = [node_id]
        while queue:
            src = queue.pop(0)
            for edge in edges:
                if edge.get("type") != "derived_from" or edge.get("from") != src:
                    continue
                tgt = nodes.get(edge.get("to"))
                if (not tgt or tgt.get("status") != "needs_review"
                        or not tgt.get("invalidated_via")):
                    continue
                # A conclusion one of whose bases was withdrawn, or reworded
                # under the words it keeps, does not return with the bases
                # that stand: it would rest on what the graph no longer
                # says. It stays under review until it is recorded again.
                if basis_moved(tgt, nodes)[0]:
                    continue
                # A superseded or withdrawn base keeps its edge by design
                # and holds nothing under review.
                parents = [e.get("from") for e in edges
                           if e.get("type") == "derived_from" and e.get("to") == tgt.get("id")
                           and (nodes.get(e.get("from")) or {}).get("status")
                           not in ("superseded", "withdrawn")]
                if all((nodes.get(p) or {}).get("status") in CURRENT_BELIEF_STATUSES
                       for p in parents):
                    _clear(tgt, via=src)
                    also.append(str(tgt.get("id")))
                    queue.append(str(tgt.get("id")))
        path = save_graph(case_dir, graph)
        current = {nid for nid, n in nodes.items()
                   if isinstance(n, dict) and n.get("status") in CURRENT_BELIEF_STATUSES}
        gone = {nid for nid, n in nodes.items()
                if isinstance(n, dict) and n.get("status") in ("superseded", "withdrawn")}
    restored: list[str] = []
    try:
        from core.investigation_tasks import restore_tasks_for_claims
        restored = restore_tasks_for_claims(case_dir, [node_id] + also, current,
                                            gone).get("restored") or []
    except Exception:  # noqa: BLE001 - the task store must never fail a re-validation
        restored = []
    return {"success": True, "node_id": node_id, "status": "unchanged",
            "also_revalidated": also, "restored_tasks": restored, "path": str(path)}


def resolve_conflict(
    case_dir: str | os.PathLike,
    conflict_id: str,
    *,
    winning_claim_id: str,
    reason: str = "",
) -> dict[str, Any]:
    """Mark conflict resolved; withdraw the losing claims; keep winner active.

    A loser is shown wrong by the winner, so it is withdrawn with a reason
    naming the winner and the conflict, never superseded by it: supersede
    with a successor hands the older's typed rows, question links and
    dependants on (revision meaning), and a refuted side would pass to the
    belief that refutes it. The conflict node keeps ``winning_claim_id``.
    Ceiling: a conflict about one fact (a time) no longer moves the loser's
    question link or recommendation to the winner; the question reopens with
    the withdrawal and the recommendation is held for review."""
    with _LOCK:
        graph = load_graph(case_dir)
        conflict = get_node(graph, conflict_id)
        if not conflict or conflict.get("kind") != "conflict":
            return {"success": False, "error": f"not a conflict: {conflict_id}"}
        ids = list(conflict.get("conflicting_claim_ids") or [])
        if winning_claim_id not in ids:
            return {
                "success": False,
                # A model names the belief it holds now (a member's successor,
                # the record that decided it); the members are what it may name.
                "error": (f"winning_claim_id {winning_claim_id} not in conflict {conflict_id}: name the one of "
                          f"{' or '.join(map(str, ids))} the evidence bears out"),
            }
        now = _utcnow()
        conflict["status"] = "superseded"  # closed conflict finding
        conflict["reconciliation_status"] = "resolved"
        conflict["winning_claim_id"] = winning_claim_id
        conflict["updated_at"] = now
        conflict["resolve_reason"] = (reason or "")[:1000]
        graph["nodes"][conflict_id] = conflict
        graph["edges"].append({
            "from": winning_claim_id,
            "to": conflict_id,
            "type": "resolves",
            "meta": {"reason": (reason or "")[:500]},
        })
        path = save_graph(case_dir, graph)

    losers = [i for i in ids if i != winning_claim_id]
    results = []
    for lid in losers:
        results.append(supersede(
            case_dir, lid, "",
            reason=f"shown wrong by {winning_claim_id} ({conflict_id}): {reason or 'resolved'}",
        ))
    return {
        "success": True,
        "conflict_id": conflict_id,
        "winning_claim_id": winning_claim_id,
        "supersede_results": results,
        "path": str(path),
    }


# ── Contradiction detection ──────────────────────────────────────────────────

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _claim_polarity(statement: str) -> str | None:
    """Return 'auth_success' | 'auth_none' | None for hard-contradiction pairs."""
    from core.auth_ontology import (
        claim_auth_none_regex,
        claim_auth_success_regex,
    )
    s = statement or ""
    has_none = bool(claim_auth_none_regex().search(s))
    has_success = bool(claim_auth_success_regex().search(s))
    # Prefer negative polarity when both match ("no successful authentication").
    if has_none:
        return "auth_none"
    if has_success:
        return "auth_success"
    return None


def _shared_context(a: dict, b: dict) -> bool:
    """True if claims share host or an IP — avoid unrelated pairings."""
    ha = (a.get("host") or "").strip().lower()
    hb = (b.get("host") or "").strip().lower()
    if ha and hb and ha == hb:
        return True
    ips_a = set(_IP_RE.findall(a.get("statement") or ""))
    ips_b = set(_IP_RE.findall(b.get("statement") or ""))
    if ips_a and ips_b and ips_a & ips_b:
        return True
    if not ha and not hb:
        return True
    return False


def _existing_conflict_covers(
    graph: dict[str, Any], id_a: str, id_b: str
) -> bool:
    for n in graph.get("nodes", {}).values():
        if n.get("kind") != "conflict":
            continue
        if n.get("status") not in ("conflict", "superseded"):
            continue
        ids = set(n.get("conflicting_claim_ids") or [])
        if id_a in ids and id_b in ids:
            return True
    return False


def detect_hard_contradictions(
    case_dir: str | os.PathLike,
    *,
    auto_create: bool = False,
) -> dict[str, Any]:
    """Find active claim pairs that contradict on authentication success.

    When auto_create=True, opens Conflict nodes for new pairs (never supersedes).
    """
    graph = load_graph(case_dir)
    claims = [n for n in list_nodes(graph, kind="claim")
              if n.get("status") in CURRENT_BELIEF_STATUSES | {"needs_review"}]
    conclusions = [n for n in list_nodes(graph, kind="conclusion")
                   if n.get("status") in CURRENT_BELIEF_STATUSES | {"needs_review"}]
    candidates = claims + conclusions

    by_polarity: dict[str, list[dict]] = {"auth_success": [], "auth_none": []}
    for n in candidates:
        pol = _claim_polarity(n.get("statement") or "")
        if pol:
            by_polarity[pol].append(n)

    pairs: list[dict[str, Any]] = []
    created: list[dict[str, Any]] = []
    for a in by_polarity["auth_success"]:
        for b in by_polarity["auth_none"]:
            if not _shared_context(a, b):
                continue
            if _existing_conflict_covers(graph, a["id"], b["id"]):
                continue
            pair = {
                "claim_a": a["id"],
                "claim_b": b["id"],
                "kind": "auth_success_vs_none",
                "statement_a": a.get("statement", "")[:200],
                "statement_b": b.get("statement", "")[:200],
            }
            pairs.append(pair)
            if auto_create:
                r = add_conflict(
                    case_dir,
                    statement=(
                        f"Contradiction: successful authentication claim "
                        f"({a['id']}) vs no-success claim ({b['id']})"
                    ),
                    claim_ids=[a["id"], b["id"]],
                    possible_explanations=[
                        "Different evidence coverage windows between runs",
                        "Log size limit / truncated Security.evtx",
                        "SIEM vs disk source mismatch",
                    ],
                    evidence_still_required=[
                        "Reconcile EVTX/SIEM coverage for the disputed window",
                    ],
                    reasoning="Auto-detected hard contradiction (auth polarity)",
                )
                if r.get("success"):
                    created.append(r)
                    graph = load_graph(case_dir)

    return {
        "success": True,
        "pairs": pairs,
        "conflicts_created": created,
        "pair_count": len(pairs),
    }


# ── Claim statement validation ───────────────────────────────────────────────

_TEMPORAL_FIRST_RE = re.compile(
    r"\b(?:first|earliest|initial)\b.{0,40}\b(?:attacker|access|activity|"
    r"logon|login|session|compromise|evidence)\b"
    r"|\b(?:first|earliest)\s+(?:evidence|activity|access)\b",
    re.IGNORECASE,
)

_TEMPORAL_QUALIFIERS = (
    "first observed activity",
    "first successful authentication",
    "first interactive session",
    "first malware execution",
    "first persistence",
    "first persistence artifact",
    "first confirmed compromise",
    "earliest successful authentication",
    "earliest interactive session",
    "earliest observed activity",
)


def validate_claim_statement(
    statement: str,
    *,
    scope: str = "host",
    temporal_qualifier: str | None = None,
    kind: str = "claim",
) -> list[str]:
    """Return validation errors (empty = ok). Used at promotion time."""
    errors: list[str] = []
    text = statement or ""

    if _NEGATIVE_COMPROMISE_RE.search(text):
        errors.append(
            "negative_compromise_wording: use "
            f"'{_PREFERRED_NEGATIVE_HINT}' instead of 'not compromised'"
        )

    if _TEMPORAL_FIRST_RE.search(text):
        tq = (temporal_qualifier or "").strip().lower()
        if not tq or not any(q in tq for q in _TEMPORAL_QUALIFIERS):
            errors.append(
                "temporal_qualifier_required: statements with first/earliest "
                "must set temporal_qualifier to an explicit meaning, e.g. "
                + ", ".join(f"'{q}'" for q in _TEMPORAL_QUALIFIERS[:4])
                + ", ..."
            )

    if scope == "host" and kind in ("claim", "conclusion") and _ESTATE_REC_RE.search(text):
        errors.append(
            "host_vs_estate_scope: host-scoped claims must not embed "
            "estate-wide recommendations (domain-wide, krbtgt, etc.). "
            "Put those in the Estate Report; soft-reference only."
        )

    return errors
