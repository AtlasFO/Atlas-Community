"""Stable F-NNN finding IDs mapped to Claim Graph nodes.

Persisted at ``<case>/.atlas/finding_index.json``. IDs are assigned once and
never reshuffled when new claims appear (monotonic counter).
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def index_path(case_dir: str | os.PathLike) -> Path:
    return Path(case_dir).resolve() / ".atlas" / "finding_index.json"


def empty_index() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "updated_at": "",
        "next_n": 1,
        "by_node_id": {},  # node_id -> F-NNN
        "by_f_id": {},     # F-NNN -> node_id
    }


def load_index(case_dir: str | os.PathLike) -> dict[str, Any]:
    path = index_path(case_dir)
    if not path.is_file():
        return empty_index()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return empty_index()
    if not isinstance(data, dict):
        return empty_index()
    data.setdefault("schema_version", SCHEMA_VERSION)
    data.setdefault("next_n", 1)
    data.setdefault("by_node_id", {})
    data.setdefault("by_f_id", {})
    return data


def save_index(case_dir: str | os.PathLike, index: dict[str, Any]) -> Path:
    path = index_path(case_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    idx = dict(index)
    idx["schema_version"] = SCHEMA_VERSION
    idx["updated_at"] = _utcnow()
    payload = json.dumps(idx, indent=2, ensure_ascii=False) + "\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(payload, encoding="utf-8")
    os.replace(tmp, path)
    return path


def ensure_finding_ids(case_dir: str | os.PathLike) -> dict[str, Any]:
    """Assign F-NNN to current-belief claims and conclusions missing an id.

    Also drops index entries whose nodes no longer exist (heal drift).
    """
    from core.claim_graph import CURRENT_BELIEF_STATUSES, load_graph

    idx = load_index(case_dir)
    graph = load_graph(case_dir)
    nodes = graph.get("nodes") or {}
    changed = False

    # Drop stale mappings (node deleted / superseded out of index scope).
    stale = [nid for nid in list(idx.get("by_node_id") or {}) if nid not in nodes]
    for nid in stale:
        fid = idx["by_node_id"].pop(nid, None)
        if fid:
            idx.get("by_f_id", {}).pop(fid, None)
            changed = True

    for nid, node in nodes.items():
        kind = node.get("kind")
        if kind not in ("claim", "conclusion"):
            continue
        st = node.get("status")
        if st not in CURRENT_BELIEF_STATUSES | {"needs_review"}:
            continue
        if nid in idx["by_node_id"]:
            continue
        n = int(idx.get("next_n") or 1)
        fid = f"F-{n:03d}"
        while fid in idx["by_f_id"]:
            n += 1
            fid = f"F-{n:03d}"
        idx["by_node_id"][nid] = fid
        idx["by_f_id"][fid] = nid
        idx["next_n"] = n + 1
        changed = True
    if changed or not index_path(case_dir).is_file():
        save_index(case_dir, idx)
    return idx


def sync_after_graph_write(case_dir: str | os.PathLike) -> dict[str, Any]:
    """Transactional follow-up: claim_graph write ⇒ finding_index catch-up."""
    try:
        return ensure_finding_ids(case_dir)
    except Exception:
        return load_index(case_dir)


def f_id_for(case_dir: str | os.PathLike, node_id: str) -> str | None:
    idx = load_index(case_dir)
    return idx.get("by_node_id", {}).get(node_id)


def node_id_for(case_dir: str | os.PathLike, f_id: str) -> str | None:
    idx = load_index(case_dir)
    return idx.get("by_f_id", {}).get(f_id)


# The words a reference carries when its belief is not printed as a finding
# of the document at hand (core.report_i18n keys): retired, kept in the case
# report only, or no finding at all.
RETIRE_WORDS = frozenset({"ref_withdrawn", "ref_superseded", "ref_conflict"})


def retire_word(status: object) -> str:
    """The word a reference to a belief of ``status`` carries: "" while the
    belief stands (current or under review, the statuses the report prints
    as findings), else the key of its retire word."""
    from core.claim_graph import CURRENT_BELIEF_STATUSES
    if status in CURRENT_BELIEF_STATUSES or status == "needs_review":
        return ""
    return {"withdrawn": "ref_withdrawn", "conflict": "ref_conflict"}.get(str(status), "ref_superseded")


def node_ref_re() -> "re.Pattern[str]":
    """A claim or conclusion id as the graph writes it (its prefix from
    core.claim_graph._ID_PREFIX, four digits or more: the counter is padded,
    never bounded)."""
    from core.claim_graph import _ID_PREFIX
    return re.compile(r"\b[%s%s]\d{4,}\b" % (_ID_PREFIX["claim"], _ID_PREFIX["conclusion"]))


def ref_text(ref: tuple[str, str] | None, language: str = "en") -> str:
    """A reference as every renderer prints it, from ref_label's pair: the
    F-id with its word; a retired belief the index never numbered as its
    retire word alone, an observation as that word; "" when it has no
    printable form (None: the caller keeps what it had)."""
    if ref is None:
        return ""
    from core.report_i18n import t
    fid, word = ref
    if not fid:
        return t(word, language) if word == "ref_observation" or word in RETIRE_WORDS else ""
    return f"{fid} {t(word, language)}" if word else fid


# A span of free text that is its source's words: a straight or typographic
# double quote, or backticks.
_QUOTED_RE = re.compile(r'("[^"\n]*"|“[^”\n]*”|„[^“\n]*“|`[^`\n]*`)')


def refs_in_text(text: str, resolve, language: str = "en") -> str:
    """Free text with its claim and conclusion ids as the document names
    them (``resolve``: id -> ref_label's pair or None, its ``written`` form
    where the caller has one). A token with no number stays as written,
    never deleted nor turned into a bare word in the middle of a sentence.
    A quote or backtick span that holds an id alone is formatting: the id
    inside it is named. A span that holds more is its source's words (a log
    line, a command) and stays as written: rewriting it would falsify it.
    When the words right after the token already say what the name would
    add ("C0004 withdrawn"), the number prints alone."""
    from core.report_i18n import t
    ref_re = node_ref_re()
    text = str(text or "")

    def name(token: str, after: str) -> str:
        ref = resolve(token)
        if not (ref and ref[0]):
            return token
        said = t(ref[1], language).strip("()").casefold() if ref[1] else ""
        if said and after.lstrip(" (").casefold().startswith(said):
            return ref[0]
        return ref_text(ref, language)

    def sub(m) -> str:
        span = m.group(0)
        if m.group(1) is None:
            return name(span, text[m.end():])
        inner = span[1:-1].strip()
        return span.replace(inner, name(inner, text[m.end():]), 1) if ref_re.fullmatch(inner) else span
    return re.compile(f"{_QUOTED_RE.pattern}|{ref_re.pattern}").sub(sub, text)


def ref_label(nodes: dict[str, Any], by_node_id: dict[str, str], nid: str,
              shown: dict[str, str] | None = None, *, written: bool = False) -> tuple[str, str] | None:
    """How a document names a reference to graph node ``nid``: (F-id, word).
    The one resolver of every report renderer: it follows ``superseded_by``
    to the end of the chain and asks whether that end is printed.

    ``written``: the reference as free text names it. A sentence speaks of
    the reference itself ("C0001 was replaced"), so a numbered belief whose
    chain ends at a standing finding keeps its own number, which the
    document anchors at that finding (nodes_for_report's ``replaces``); the
    end's number only when it has none. A list names the end, once.

    ``shown``: node id to the F-id the document prints it under (its
    rendered findings, a folded or twin belief under the finding that
    carries its anchor); None for the case as a whole (every standing
    numbered finding). word "": the end stands and is printed, the F-id is
    its heading or anchor. "ref_case_report": it stands, numbered, outside
    this document (a host report naming another host's finding). A retire
    word (RETIRE_WORDS): the end is withdrawn, in conflict, or superseded
    with nothing standing behind it (a cycle, a successor the graph does not
    hold, a successor that is no finding); the F-id is the reference's own
    number, else the end's, and prints only with the word. ("",
    "ref_observation"): an observation, which has no number. None: not a
    node of the graph (a token left as written), a node of another kind, or
    a standing belief the index has not numbered."""
    node = nodes.get(nid)
    if not isinstance(node, dict):
        return None
    if node.get("kind") == "observation":
        return "", "ref_observation"
    if node.get("kind") not in ("claim", "conclusion"):
        return None
    own = str(by_node_id.get(nid) or "")
    end_id, end, seen = nid, node, {nid}
    while end.get("status") == "superseded" and end.get("superseded_by"):
        nxt = str(end["superseded_by"])
        succ = nodes.get(nxt)
        if nxt in seen or not isinstance(succ, dict) or succ.get("kind") not in ("claim", "conclusion"):
            return own, "ref_superseded"
        seen.add(nxt)
        end_id, end = nxt, succ
    word = retire_word(end.get("status"))
    if word:
        return own or str(by_node_id.get(end_id) or ""), word
    if shown is None or shown.get(end_id):
        fid, word = str((shown or by_node_id).get(end_id) or ""), ""
    else:
        fid, word = str(by_node_id.get(end_id) or ""), "ref_case_report"
    if not fid:
        return None
    return (own if written and own and end_id != nid else fid), word


def nodes_for_report(
    case_dir: str | os.PathLike,
    *,
    scope: str = "case",
    host: str = "",
) -> list[dict[str, Any]]:
    """Return claim/conclusion nodes with stable F-ids for report assembly."""
    from core.claim_graph import (
        CURRENT_BELIEF_STATUSES, load_graph, report_membership,
    )

    idx = ensure_finding_ids(case_dir)
    graph = load_graph(case_dir)
    in_scope = report_membership(graph, scope, host, case_dir)
    out: list[dict[str, Any]] = []
    for nid, node in (graph.get("nodes") or {}).items():
        kind = node.get("kind")
        if kind not in ("claim", "conclusion"):
            continue
        st = node.get("status")
        if st not in CURRENT_BELIEF_STATUSES | {"needs_review"}:
            continue
        if not in_scope(node):
            continue
        fid = idx["by_node_id"].get(nid)
        if not fid:
            continue
        item = dict(node)
        item["finding_id"] = fid
        out.append(item)

    # A number a supersede retired is kept by the finding its chain ends at
    # (``replaces``), so the report can anchor it: a reference to the old
    # number written anywhere still lands on a finding.
    all_nodes = graph.get("nodes") or {}
    shown = {str(n.get("id")): str(n["finding_id"]) for n in out}
    by_fid = {str(n["finding_id"]): n for n in out}
    for nid, node in all_nodes.items():
        old = idx["by_node_id"].get(nid)
        if not old or not isinstance(node, dict) or node.get("status") != "superseded":
            continue
        ref = ref_label(all_nodes, idx["by_node_id"], nid, shown)
        if ref and not ref[1] and ref[0] != old and ref[0] in by_fid:
            by_fid[ref[0]].setdefault("replaces", []).append(old)

    # A conclusion promoted from a claim restates that claim at conclusion
    # rank; the report shows it once, under the conclusion, and keeps the
    # claim's id as an alias so references to it still resolve.
    by_id = {str(n.get("id")): n for n in out}
    folded: set[str] = set()
    try:
        from core.conclusion_door import door_on
        door = door_on()
    except Exception:  # noqa: BLE001
        door = False
    for n in out:
        if n.get("kind") != "conclusion":
            continue
        src = str(n.get("promoted_from_claim_id") or "")
        if door:
            # Only an identical single-basis conclusion stands for its basis:
            # a rewritten or composite one is a finding of its own beside it.
            basis = [str(b) for b in n.get("basis_ids") or []] or ([src] if src else [])
            src = basis[0] if len(basis) == 1 else ""
            if src in by_id and " ".join(str(by_id[src].get("statement") or "").split()).casefold() \
                    != " ".join(str(n.get("statement") or "").split()).casefold():
                src = ""
        if src and src != str(n.get("id")) and src in by_id:
            alias = by_id[src].get("finding_id")
            aliases = list(n.get("also_recorded_as") or [])
            if alias and alias not in aliases:
                aliases.append(alias)
            n["also_recorded_as"] = aliases
            if by_id[src].get("replaces"):
                n["replaces"] = list(dict.fromkeys([*(n.get("replaces") or []), *by_id[src]["replaces"]]))
            folded.add(src)
    out = [n for n in out if str(n.get("id")) not in folded]

    def _sort_key(n: dict[str, Any]) -> tuple:
        fid = n.get("finding_id") or "F-9999"
        try:
            num = int(str(fid).split("-", 1)[1])
        except (IndexError, ValueError):
            num = 9999
        return (0 if n.get("kind") == "conclusion" else 1, num)

    out.sort(key=_sort_key)
    return out
