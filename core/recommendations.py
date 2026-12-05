"""The response plan — what the case tells the responder to do, in order.

Same stance as the IOC catalog: a projection over recorded beliefs, computed
on request, never authored separately. A recommendation is a node in the
claim graph (``core.claim_graph.add_recommendation``) that names the claims
or conclusions it rests on, so this module never invents advice — it orders
and groups what the run recorded and says, for every line, what it stands
on. A precaution taken on prior knowledge alone is shown as exactly that.

Ordering is one rule, used by the Overview, the Response tab and the
report alike: what is still open first; among those the mandatory
escalations (harm to people); then urgency; then how strong the basis is;
then how far the scope reaches; then the newest.
"""
from __future__ import annotations

import datetime as _dt
import os
from typing import Any

from core.claim_graph import (RECOMMENDATION_PHASES, RECOMMENDATION_SCOPES, action_text,  # noqa: F401
                              RECOMMENDATION_URGENCIES, load_graph)

SCHEMA_VERSION = "1.0"
PRIOR = "PRIOR"   # the basis label of a prior_knowledge precaution

_BASIS_RANK = {"CONFIRMED": 4, "LIKELY": 3, "SUSPECTED": 2, "UNCONFIRMED": 1, PRIOR: 0}
_STATE_RANK = {"open": 0, "done": 1, "dismissed": 2}
_URGENCY_RANK = {u: i for i, u in enumerate(RECOMMENDATION_URGENCIES)}
_SCOPE_RANK = {"estate": 0, "network": 1, "host": 2}
# The lifecycle order of the phases, by frame: an intrusion is contained
# first and examined next; an examination of a person's conduct is
# examined first and its decisions handed on next.
_PHASE_ORDER = {
    "incident": ("contain", "investigate", "eradicate", "recover", "harden", "escalate"),
    "subject": ("investigate", "escalate", "contain", "eradicate", "recover", "harden"),
    # A device examined after the fact has no first hour to act in: the
    # follow-ups its findings open come first, lessons for the owner last,
    # whatever the frame.
    "examination": ("investigate", "escalate", "recover", "harden", "eradicate", "contain"),
    # No owner named: what to examine and preserve comes first; a step an
    # owner would take comes last.
    "neutral": ("investigate", "escalate", "recover", "harden", "eradicate", "contain"),
}
_PHASE_RANK = {f: {p: i for i, p in enumerate(order)} for f, order in _PHASE_ORDER.items()}


def _order_name(frame: str | None, engagement: str | None) -> str:
    if engagement == "examination":
        return "examination"
    return frame if frame in _PHASE_ORDER else "incident"


def _utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def order_key(row: dict[str, Any], frame: str = "incident", engagement: str = "") -> tuple:
    head = (
        _STATE_RANK.get(row.get("state"), 9),
        0 if row.get("mandatory") else 1,
        _URGENCY_RANK.get(row.get("urgency"), 9),
    )
    strength = (
        -_BASIS_RANK.get(str(row.get("basis_confidence") or ""), 0),
        _SCOPE_RANK.get(row.get("scope"), 9),
    )
    phase = _PHASE_RANK[_order_name(frame, engagement)].get(row.get("phase"), 9)
    # newest first among equals; ISO timestamps sort as text
    newest = "".join(chr(0x10FFFF - ord(c)) for c in str(row.get("created_at") or ""))
    # On an examination the phase outranks the basis: a follow-up resting
    # on a LIKELY finding comes before a lesson resting on a CONFIRMED one.
    if engagement == "examination":
        return (*head, phase, *strength, newest)
    return (*head, *strength, phase, newest)


def _row(nid: str, node: dict[str, Any], nodes: dict[str, Any],
         fids: dict[str, str] | None = None) -> dict[str, Any]:
    """``fids``: the finding index's node id to F-id; a node carries no
    number of its own."""
    from core.claim_graph import is_current_belief
    basis = []
    for bid in node.get("basis_ids") or []:
        b = nodes.get(bid)
        if not isinstance(b, dict):
            continue
        basis.append({
            "id": bid,
            "finding_id": (fids or {}).get(bid) or b.get("finding_id") or "",
            "statement": str(b.get("statement") or "")[:400],
            "confidence": str(b.get("confidence") or "").upper(),
            "host": b.get("host") or "",
            "status": b.get("status") or "",
            "current": is_current_belief(b),
            "reason": str(b.get("withdraw_reason") or b.get("supersede_reason") or "")[:300],
        })
    source = str(node.get("source") or "recorded")
    # Only what the run still asserts carries a step's tier; a basis that was
    # withdrawn stays listed for audit.
    current = [b for b in basis if b["current"]]
    if source == "prior_knowledge" or not basis:
        basis_confidence = PRIOR if source == "prior_knowledge" else "UNCONFIRMED"
    elif not current:
        basis_confidence = "UNCONFIRMED"
    else:
        basis_confidence = max((b["confidence"] for b in current),
                               key=lambda c: _BASIS_RANK.get(c, 0))
    return {
        "id": nid,
        "action": str(node.get("statement") or ""),
        "phase": node.get("phase") or "",
        "urgency": node.get("urgency") or "",
        "scope": node.get("response_scope") or ("estate" if node.get("scope") == "estate" else "host"),
        "source": source,
        "state": node.get("response_state") or "open",
        "state_changed_at": node.get("state_changed_at"),
        "state_changed_by": node.get("state_changed_by") or "",
        # Who set the state (_run_close); None on a row stored before the mark.
        "state_by_run": node.get("state_by_run"),
        "fingerprint": str(node.get("fingerprint") or ""),
        "state_note": str(node.get("state_note") or ""),
        "rationale": str(node.get("reasoning") or ""),
        "hosts": list(node.get("hosts") or ([node["host"]] if node.get("host") else [])),
        "indicators": list(node.get("indicators") or []),
        "mandatory": bool(node.get("mandatory")),
        # The act of a derived class step (core.ir_playbook.act_of: also a
        # row written before acts existed); "" for a row somebody worded.
        "act": _act_of(node) if source == "derived" else "",
        # The phrase the text was composed from (unprinted_values).
        "verb": str(node.get("verb") or ""),
        "objects": list(node.get("indicators") or []),
        "basis": basis,
        "basis_confidence": basis_confidence,
        # Every basis withdrawn or superseded without a successor: the step
        # is held back for review, never in "Do now".
        "basis_lost": source in ("recorded", "derived") and bool(basis) and not current,
        "belief_status": node.get("status") or "",
        "created_at": node.get("created_at") or "",
        "updated_at": node.get("updated_at") or "",
    }


def build_catalog(case_dir: str | os.PathLike) -> dict[str, Any]:
    """Every current recommendation, ordered, with what it rests on."""
    try:
        graph = load_graph(case_dir)
    except Exception:  # noqa: BLE001 — a missing graph is an empty plan
        graph = {}
    nodes = graph.get("nodes") or {}
    try:
        from core.finding_index import load_index, node_ref_re, ref_label
        fids = dict(load_index(case_dir).get("by_node_id") or {})
    except Exception:  # noqa: BLE001 - no index: the basis prints its graph id
        fids = {}
    recs = {nid: n for nid, n in nodes.items()
            if isinstance(n, dict) and n.get("kind") == "recommendation"
            and n.get("status") not in ("superseded", "withdrawn")}
    # The intake's precaution is the suspicion of a step the findings have
    # since earned: it is left out while a derived row of its act stands in
    # any state but the plan's own dismissal (a person's dismissal of the
    # earned step does not bring the suspicion back). A row the plan folded
    # into another is that other row. Neither is listed or counted.
    from core.claim_graph import PLAN_ACTOR
    from core.ir_playbook import act_of
    earned = {act_of(n) for n in recs.values() if n.get("source") == "derived"
              and not (n.get("response_state") == "dismissed" and n.get("state_changed_by") == PLAN_ACTOR)} - {""}
    rows = [
        _row(nid, n, nodes, fids) for nid, n in recs.items()
        if not n.get("folded_into")
        and not (n.get("source") == "prior_knowledge" and (n.get("response_state") or "open") == "open"
                 and earned and act_of(n) in earned)
    ]
    # The hosts each row's current bases are about (claim_graph.belief_hosts:
    # a read of another host, the hosts a conclusion rests on), read at every
    # listing, never stored: applies_to_host lists the row for them too, and
    # a basis withdrawn since takes its hosts away. The labels are read once.
    try:
        from core.claim_graph import belief_hosts
        from core.forensic_citation import known_case_hosts
        labels = known_case_hosts(case_dir) or None
        for r in rows:
            r["basis_hosts"] = sorted(belief_hosts(recs[r["id"]], graph, labels))
    except Exception:  # noqa: BLE001 - no labels or graph: the stored hosts alone
        for r in rows:
            r.setdefault("basis_hosts", [])
    # How the case names every belief a row refers to (its basis, the ids its
    # rationale was written with): render_markdown's resolver when the
    # document at hand gives none. Beside the rows, never in them: the rows
    # are what list_recommendations hands the model.
    refs: dict[str, list[str]] = {}
    try:
        named = {b["id"] for r in rows for b in r["basis"]}
        named |= {m for r in rows for m in node_ref_re().findall(r["rationale"])}
        for bid in sorted(named):
            ref = ref_label(nodes, fids, bid)
            if ref is not None:
                refs[bid] = list(ref)
    except Exception:  # noqa: BLE001
        refs = {}
    try:
        from core.indicators import frame_for
        frame = frame_for(case_dir)
    except Exception:  # noqa: BLE001
        frame = "incident"
    try:
        from core.case_config import get_engagement, get_system_owner
        engagement = get_engagement(case_dir)
        system_owner = get_system_owner(case_dir)
    except Exception:  # noqa: BLE001 - an unreadable brief is an incident
        engagement = "incident-response"
        system_owner = "unknown"
    try:
        # An incident the evidence established under a brief naming no owner.
        from core.indicators import evidence_frame_basis
        frame_basis = evidence_frame_basis(case_dir, nodes.values()) if frame == "incident" else None
    except Exception:  # noqa: BLE001 - the frame then reads as the brief's
        frame_basis = None
    rows.sort(key=lambda r: order_key(r, frame, engagement))
    try:
        from core.report_exit import case_report_path
        case_report = case_report_path(case_dir).name
    except Exception:  # noqa: BLE001 - the pointer then names no file
        case_report = ""
    by_urgency = {u: 0 for u in RECOMMENDATION_URGENCIES}
    by_source: dict[str, int] = {}
    by_state = {"open": 0, "done": 0, "dismissed": 0}
    for r in rows:
        by_state[r["state"]] = by_state.get(r["state"], 0) + 1
        if r["state"] == "open":
            by_urgency[r["urgency"]] = by_urgency.get(r["urgency"], 0) + 1
        by_source[r["source"]] = by_source.get(r["source"], 0) + 1
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _utcnow(),
        "case_id": graph.get("case_id") or "",
        "engagement": engagement,
        "system_owner": system_owner,
        "frame": frame,
        **({"frame_basis": frame_basis} if frame_basis else {}),
        "total": len(rows),
        "open": by_state["open"],
        "done": by_state["done"],
        "dismissed": by_state["dismissed"],
        "open_now": by_urgency.get("now", 0),
        "by_urgency": by_urgency,
        "by_source": by_source,
        "evidence_backed": sum(1 for r in rows if r["basis_confidence"] != PRIOR),
        "recommendations": rows,
        "refs": refs,
        # The case report's file name: a host plan points at it.
        "case_report": case_report,
    }


def applies_to_host(row: dict[str, Any], host: str) -> bool:
    """Whether a host's report lists this row: its hosts or the hosts its
    current bases are about (``basis_hosts``, build_catalog) name that
    host, whatever its scope (a network or estate step that names the host
    is listed there with its scope label), or it is a host-scoped row that
    names no host either way. One machine by core.claim_graph.same_host,
    the rule the report's findings are chosen by, so a short or full-name
    form of the host keeps the step its basis is shown with."""
    from core.claim_graph import same_host
    hosts = [str(h) for h in [*(row.get("hosts") or []), *(row.get("basis_hosts") or [])] if h]
    if not hosts:
        return row.get("scope") == "host"
    return any(h.casefold() == host.strip().casefold() or same_host(h, host) for h in hosts)


def _see_case_report(catalog: dict[str, Any], language: str) -> str:
    """A host plan's last line: where the steps for other hosts and for the
    case as a whole are, the case report by its file name when the catalog
    knows it."""
    from core.report_i18n import t
    name = str(catalog.get("case_report") or "")
    return t("response_see_estate", language).format(file=f" (`{name}`)" if name else "")


def do_now(catalog: dict[str, Any]) -> list[dict[str, Any]]:
    """What is open and urgent — the Overview's first question."""
    return [r for r in catalog.get("recommendations") or []
            if r.get("state") == "open" and r.get("urgency") == "now" and not r.get("basis_lost")]


def grouped(catalog: dict[str, Any]) -> list[tuple[str, list[dict[str, Any]]]]:
    """Rows by phase in the lifecycle order of the frame (of the
    engagement, on an examination), empty phases left out."""
    order = _PHASE_ORDER[_order_name(catalog.get("frame"), catalog.get("engagement"))]
    buckets: dict[str, list[dict[str, Any]]] = {p: [] for p in order}
    for r in catalog.get("recommendations") or []:
        buckets.setdefault(r.get("phase") or "", []).append(r)
    return [(p, buckets[p]) for p in order if buckets.get(p)]


# The actor names the run's own two writers record: the report-time
# bookkeeping (derive_next_steps) and the model's own close
# (claim.update_recommendation). A person's account may carry either name,
# so they tell the run from a person only on a row stored before the mark.
_RUN_ACTORS = ("atlas", "investigation")


def _run_close(row: dict[str, Any]) -> str:
    """Who set a step's state, by the mark its writer stored
    (claim_graph.set_recommendation_state ``run``): "source" (the
    report-time pass, on a source that ended), "model" (the model's own
    close), "" a person. A row stored before the mark existed is the run's
    by its actor name."""
    mark = row.get("state_by_run")
    if mark is None:
        return "source" if row.get("state_changed_by") in _RUN_ACTORS else ""
    return str(mark)


def _run_closed_step(row: dict[str, Any], open_fps=frozenset()) -> str:
    """How a next step the run closed leaves the report: "counted" (the
    report-time pass found its source ended by a read, an answer or a
    drop: not listed, in the count line), "twin" (an open row of the same
    step is listed: not listed and not counted, its source is open), ""
    (listed: an open row, a person's close with its note, and the model's
    close that no report-time pass has checked against its source)."""
    who = _run_close(row)
    if row.get("source") != "gap" or row.get("state") != "done" or not who:
        return ""
    if row.get("fingerprint") and row.get("fingerprint") in open_fps:
        return "twin"
    return "counted" if who == "source" else ""


def response_note_key(catalog: dict[str, Any]) -> str:
    """The report_i18n key of the note that opens the plan, by the
    catalog's frame (core.indicators.frame_for); "" on a live incident,
    which needs none. The report's section and the Response tab both ask
    here, so the two never word the frame apart."""
    frame = catalog.get("frame")
    if frame == "subject":
        # The investigated person's device, by either way in: the owner
        # stated so, or no owner stated and a subject named. Only the
        # first note may say whose the device is.
        return ("response_suspect_note" if catalog.get("system_owner") == "suspect"
                else "response_subject_note")
    if frame == "neutral":
        # No owner named: no side is assumed and no step is an owner's.
        return "response_neutral_note"
    if catalog.get("frame_basis"):
        # No owner named and an incident the evidence established: the
        # steps address the owner the brief does not name, each applying
        # only if not already taken (which covers an examination too).
        return "response_evidence_note"
    if catalog.get("engagement") == "examination":
        # Examined after the fact, the owner's duties remain: the note
        # says each step applies to systems still in service.
        return "response_examination_note"
    return ""


def render_markdown(catalog: dict[str, Any], language: str = "en", *,
                    host: str = "", report_scope: str = "case", refs=None) -> list[str]:
    """The report's Recommendations section as lines — a projection, not
    prose. A host report shows what applies to that host and points at the
    estate report for the rest; every line names its basis, its source and
    its own id (the summary's next steps cite it).
    A next step the run closed with its source is counted in one line, not
    listed (_run_closed_step); a person's close prints with its note.
    ``refs``: the document's resolver of a belief id (core.report_assemble
    ._Refs.ref: core.finding_index.ref_label against what the document
    prints, ``written=True`` its free-text form); without one the catalog's
    own, case-wide. A basis and an id in a rationale print as the report
    names them: a basis by the successor's number, a rationale's id as the
    document's free text does (its own number, anchored at the successor;
    the catalog's resolver names the successor: the projection anchors no
    retired number), a retired number with its word.
    """
    from core.finding_index import RETIRE_WORDS, ref_text, refs_in_text, retire_word
    from core.report_i18n import t
    known = catalog.get("refs") or {}
    resolve = refs or (lambda nid: tuple(known[nid]) if nid in known else None)

    def named(nid: str, fallback: str = "") -> str:
        # The report's one print rule (ref_text); ``fallback`` only where
        # nothing resolves the id (no graph, no index).
        return ref_text(resolve(nid), language) or fallback
    rows = list(catalog.get("recommendations") or [])
    lines: list[str] = []
    if report_scope == "host" and host:
        rows = [r for r in rows if applies_to_host(r, host)]
    rows = [r for r in rows if r.get("state") != "dismissed"]
    open_fps = {r.get("fingerprint") for r in rows if r.get("state") == "open"}
    left = {r["id"]: _run_closed_step(r, open_fps) for r in rows}
    hidden = sum(1 for how in left.values() if how == "counted")
    rows = [r for r in rows if not left[r["id"]]]
    closed_line = f"*{t('response_steps_completed', language).format(n=hidden)}*" if hidden else ""
    note_key = response_note_key(catalog)
    if note_key:
        lines.append(f"*{t(note_key, language)}*")
        lines.append("")
    if not rows:
        lines.append(closed_line or t("response_none", language))
        lines.append("")
        if report_scope == "host":
            lines.append(_see_case_report(catalog, language))
            lines.append("")
        return lines

    def line(r: dict[str, Any]) -> str:
        # Each finding once; a retired basis stays listed, with its retire
        # word and without the tier it no longer carries.
        basis = ", ".join(dict.fromkeys(
            named(b["id"], b.get("finding_id") or b["id"])
            + ("" if (resolve(b["id"]) or ("", ""))[1] in RETIRE_WORDS else f" [{b.get('confidence') or '?'}]")
            for b in r.get("basis") or []))
        src = t(f"response_source_{r.get('source')}", language)
        parts = [f"**{r['action']}**",
                 f"({t('response_scope_' + r['scope'], language)}, "
                 f"{t('response_urgency_' + r['urgency'], language)})"]
        if r.get("state") == "done":
            parts.append(f"— {t('response_state_done', language)}"
                         + (f": {r['state_note'][:200]}" if r.get("state_note") else ""))
        tail = f" — {src}" + (f": {basis}" if basis else "") + f" · {r['id']}"
        out = "- " + " ".join(parts) + tail
        missing = unprinted_values(r)
        if missing:
            # The values past the text's "and N more", or written into it
            # only inside a longer token: every value of the row is on the
            # page, as the indicator list prints it (literal).
            out += (f"\n  - {t('response_also_covers', language).format(n=len(missing))}: "
                    + ", ".join(_literal(v) for v in missing))
        if r.get("rationale"):
            # The ids the rationale was written with, as the report names
            # them now; one the resolver does not know stays as written.
            said = refs_in_text(r["rationale"][:400],
                                (lambda nid: refs(nid, written=True)) if refs else resolve, language)
            out += f"\n  - {said}"
        return out

    lost = [r for r in rows if r.get("basis_lost") and r.get("state") == "open"]
    rows = [r for r in rows if r not in lost]
    now = [r for r in rows if r.get("state") == "open" and r.get("urgency") == "now"]
    if now:
        lines.append(f"### {t('response_do_now', language)}")
        lines.append("")
        lines.extend(line(r) for r in now)
        lines.append("")
    for phase, prow in grouped({"recommendations": rows, "frame": catalog.get("frame"),
                                "engagement": catalog.get("engagement")}):
        prow = [r for r in prow if r not in now]
        if not prow:
            continue
        lines.append(f"### {t('response_phase_' + phase, language)}")
        lines.append("")
        lines.extend(line(r) for r in prow)
        lines.append("")
    if lost:
        lines.append(f"### {t('response_basis_lost', language)}")
        lines.append("")
        for r in lost:
            why = "; ".join((named(b["id"]) or ref_text((b.get("finding_id") or b["id"],
                                                         retire_word(b["status"]) if b.get("status") else ""),
                                                        language))
                            + (f": {b['reason']}" if b.get("reason") else "")
                            for b in r.get("basis") or [])
            lines.append(line(r) + (f"\n  - {why}" if why else ""))
        lines.append("")
    if any(r.get("source") == "prior_knowledge" for r in rows):
        lines.append(f"*{t('response_prior_note', language)}*")
        lines.append("")
    if closed_line:
        lines.append(closed_line)
        lines.append("")
    if report_scope == "host":
        lines.append(_see_case_report(catalog, language))
        lines.append("")
    return lines


def report_readiness_advisories(case_dir: str | os.PathLike | None,
                                substantiated_hosts: list[str],
                                substantiated_findings: int) -> list[str]:
    """What the pre-report check says about the plan — advisory only.

    A case with substantiated findings and no recorded recommendation will
    report a plan built from nothing; findings on several hosts with only
    host-scoped measures will report a plan that stops at the host.
    """
    _fresh_plan(case_dir)
    if not substantiated_findings:
        return []
    try:
        catalog = build_catalog(case_dir) if case_dir else {"recommendations": []}
    except Exception:  # noqa: BLE001
        return []
    # The device of the person under investigation (the subject frame, by
    # a stated suspect owner or a named subject and no owner) has no owner
    # to advise; a report with no recommendation is complete there.
    if catalog.get("frame") == "subject":
        return []
    open_rows = [r for r in catalog.get("recommendations") or [] if r.get("state") == "open"]
    evidence_backed = [r for r in open_rows if r.get("source") != "prior_knowledge"]
    if not evidence_backed:
        return [
            f"{substantiated_findings} substantiated finding(s) and no recommendation "
            "rests on any of them. Record what the responder must do about each "
            "with claim.record_recommendation (action, phase, scope, urgency, "
            "basis_ids = the claim ids); the report's Recommendations section is "
            "a projection of these and is otherwise empty."
        ]
    if len(substantiated_hosts) >= 2 and not any(
            r.get("scope") in ("estate", "network") for r in evidence_backed):
        # The steps are named as they stand, so the question is what they
        # lack, never which of them to record again.
        return [
            f"Findings span {len(substantiated_hosts)} hosts but every open step is host-scoped. "
            f"The plan holds: {_named_rows(evidence_backed)}. If the findings together call for a "
            "decision these steps do not say, record it with claim.record_recommendation "
            "(scope=estate, basis_ids = beliefs on more than one host). Restate none of the steps listed."
        ]
    return []


# ── derived from ATT&CK mitigations ──────────────────────────────────────────
#
# A finding that names a technique names, through MITRE's own mitigation
# relationships, what counters it. The mapping below only decides which IR
# phase a mitigation belongs to and how urgent it is; the mitigation itself,
# its name and its wording are MITRE's (share/.common/mitre_mitigations.json).

import re as _re

# A value is printed when it stands whole in the text: bounded by the text's
# edge, whitespace, list punctuation or the markdown a sentence wraps a value
# in (a code span's backtick, emphasis's *); a full stop, ! or ? only before
# whitespace or the end. Inside a longer token (a domain under a subdomain, a
# URL or a path under a longer one, 10.0.0.5 in 10.0.0.50) it is not.
_EDGE = r"""\s,;:()\[\]"'`*"""


def _printed(text: str, value: str) -> bool:
    return _re.search(rf"(?:^|(?<=[{_EDGE}])){_re.escape(value)}(?=$|[{_EDGE}]|[.!?](?:\s|$))",
                      text) is not None


def unprinted_values(row: dict[str, Any]) -> list[str]:
    """The values of a catalog row its text does not print whole: its
    objects, and its hosts when a composed verb lists them (the eradicate
    step names its hosts with _named). A host a sentence does not name is
    where the step applies, not a value of it; a model's sentence lists none."""
    text = str(row.get("action") or "")
    values = [str(v) for v in row.get("objects") or []]
    hosts = [str(h) for h in row.get("hosts") or []]
    if row.get("source") == "derived" and any(_printed(str(row.get("verb") or ""), h) for h in hosts):
        values += hosts
    return [v for v in dict.fromkeys(values) if v and not _printed(text, v)]


def _literal(value: str) -> str:
    """A code span: a value prints as written (no emphasis from _ or *)."""
    return f"`` {value} ``" if "`" in value else f"`{value}`"


def _clip(text: str, width: int) -> str:
    """``text`` with its whitespace collapsed, cut at a word to at most
    ``width`` characters and marked " ..."; a first word longer than that is
    cut inside it, so the result is never the mark alone."""
    import textwrap
    text = " ".join(str(text or "").split())
    if len(text) <= width:
        return text
    cut = textwrap.shorten(text, width, placeholder=" ...")
    return cut if cut.strip() != "..." else text[:width - 4] + " ..."


_TID_RE = _re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_MITIGATION_PHASES: list[tuple[str, str, str, str, str]] = [
    # (name pattern, phase, urgency, scope override or "", object selector or "")
    (r"backup", "recover", "soon", "", ""),
    (r"segmentation|isolat|filter network|network intrusion|traffic|proxy|sandbox", "contain", "now", "network", "hosts"),
    (r"multi-factor|password|credential|privileged account|user account management|account use", "eradicate", "now", "", "credentials"),
    (r"update|patch|vulnerab|exploit protection|disable|restrict|limit|permission|code signing|"
     r"execution prevention|application isolation|antivirus|behavior prevention|boot|encrypt|"
     r"software configuration|operating system configuration|ssl|audit|active directory", "harden", "soon", "", "hosts"),
    (r"training|awareness|threat intelligence", "harden", "later", "", ""),
]
_SKIP_MITIGATIONS = frozenset({"M1055", "M1056"})   # "Do Not Mitigate", "Pre-compromise"
MAX_DERIVED_PER_CLAIM = 3


def _phase_for(name: str) -> tuple[str, str, str, str]:
    low = (name or "").lower()
    for pattern, phase, urgency, scope, selector in _MITIGATION_PHASES:
        if _re.search(pattern, low):
            return phase, urgency, scope, selector
    return "harden", "later", "", ""


# ── objects: what a step names, from the basis claim's typed rows ────────
#
# A step's objects come only from the typed rows the presence check
# verified at record time, never from prose. Block and hunt objects never
# include an own asset; only contain and preserve steps name victim hosts.
_SELECTORS: dict[str, dict[str, Any]] = {
    "block": {"uses": ("block",)},
    "hunt": {"uses": ("hunt",)},
    # placed: also the hosts the claim's own attacker-side artefacts are
    # seen on (placed_hosts).
    "hosts": {"types": ("host",), "sides": ("victim",), "claim_host": True, "placed": True},
    "credentials": {"types": ("account",), "sides": ("victim", "attacker")},
    # Accounts the finding itself states as administrative or privileged.
    "privileged": {"types": ("account",), "sides": ("victim", "attacker"), "privileged": True},
    "subject": {"types": ("account", "email", "host"), "sides": ("subject",)},
    "persistence": {"types": ("registry", "service", "task", "path", "file"), "sides": ("attacker",)},
    "preserve": {"claim_host": True},
}
_SELECTOR_NOUNS = {
    "block": "addresses, domains, URLs or mail addresses on the attacker side",
    "hunt": "hashes, files or paths on the attacker side",
    "hosts": "victim hosts",
    "credentials": "accounts",
    "privileged": "accounts the finding states as privileged",
    "subject": "subject accounts, mailboxes or hosts",
    "persistence": "registry keys, services, tasks or paths on the attacker side",
    "preserve": "host",
}
_HARDEN_NOUNS = {"hosts": {"en": "systems", "de": "Systeme"}, "credentials": {"en": "accounts", "de": "Konten"}}
MAX_NEXT_STEPS = 10

_T = {
    "harden": {"en": "Harden the {noun} the finding names against {tid}",
               "de": "Die im Befund genannten {noun} gegen {tid} härten"},
    "preserve": {"en": "Have law enforcement or counsel request preservation from {provider}",
                 "de": "Strafverfolgungsbehörden oder Rechtsabteilung eine Beweissicherung {bei} {provider} anfordern lassen"},
    "legal_hold": {"en": "Place the owner's own mailboxes and accounts under legal hold",
                   "de": "Die eigenen Postfächer und Konten unter Legal Hold stellen"},
    "victim": {"en": "Identify the person(s) behind these identifiers and pass them to law enforcement (or counsel) for notification",
               "de": "Die Personen hinter diesen Kennungen identifizieren und zur Benachrichtigung an die Strafverfolgungsbehörden (oder die Rechtsabteilung) übergeben"},
    "open_parts": {"en": "Answer the open parts of the request '{request}'",
                   "de": "Die offenen Teile der Anfrage '{request}' beantworten"},
    "examine": {"en": "Examine {unit}", "de": "{unit} auswerten"},
    "mail_provider": {"en": "the mail provider of {domain} (identify it from its MX records)",
                      "de": "Mailanbieter von {domain} (über die MX-Einträge ermitteln)"},
    "provider_of": {"en": "the provider of {value}", "de": "Anbieter von {value}"},
    "hardening_refs": {"en": "Hardening references (ATT&CK mitigations, for lookup)",
                       "de": "Härtungsreferenzen (ATT&CK-Mitigationen, zum Nachschlagen)"},
    # Remove and verify, never "clean in place": a rebuilt system is checked
    # for the same artefacts.
    "eradicate": {"en": "Remove these persistence artefacts{where} and confirm they are absent after any cleanup or rebuild",
                  "de": "Diese Persistenz-Artefakte{where} entfernen und nach jeder Bereinigung oder Neuinstallation prüfen, dass sie fehlen"},
    "on_hosts": {"en": " from {hosts}", "de": " auf {hosts}"},
    "window": {"en": "{a} to {b}", "de": "{a} bis {b}"},
    "window_from": {"en": "from {a}", "de": "ab {a}"},
}


def _tx(key: str, language: str, **kw: Any) -> str:
    lang = language if language in ("en", "de") else "en"
    return _T[key][lang].format(**kw)


def _frame_and_assets(case_dir: str | os.PathLike) -> tuple[str, dict[str, Any] | None]:
    try:
        from core.indicators import frame_for
        frame = frame_for(case_dir)
    except Exception:  # noqa: BLE001
        frame = "incident"
    try:
        from core.own_assets import own_assets
        assets = own_assets(case_dir)
    except Exception:  # noqa: BLE001
        assets = None
    return frame, assets


def _is_own(assets: dict[str, Any] | None, value: str, kind: str) -> bool:
    if not assets:
        return False
    try:
        from core.own_assets import lookup
        return lookup(assets, value, kind) is not None
    except Exception:  # noqa: BLE001
        return False


# The row kinds that sit on a host's storage: where one is seen, that host
# holds it. A network kind names a peer and an account a principal, neither
# says where an artefact sits. Knowledge of the row schema, not of any case.
_RESIDENT_KINDS = frozenset({"file", "path", "hash", "pattern", "registry", "service", "task"})
# How a sighting found its host (core.indicators._sighting "by"): a host
# column or a call that read one host's evidence places the artefact there;
# a host named in a row's text is a mention; a fallback ("") and a sighting
# stored before "by" existed say nothing.
_PLACING = ("row", "call")
MAX_PLACED_NAMED = 8


def _artefact(kind: str, value: str) -> str:
    """One artefact however its rows spell it: a path and its basename, and
    a file row equal to a path's basename, are one value."""
    low = " ".join(str(value).split()).casefold()
    if kind in ("file", "path"):
        return "file:" + low.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    # A hash and the file it is the hash of count as two artefacts,
    # so one belief siding the file and another its hash place a host on one
    # object (placed_hosts takes the second artefact from another belief);
    # join them when a hash row names its file.
    return f"{kind}:{low}"


def _resident_sightings(node: dict[str, Any]):
    """(artefact, value, sighting) for each sighting with a host of a
    node's attacker-side resident rows."""
    from core.indicators import rows_of
    for row in rows_of(node):
        kind, value = str(row.get("type") or ""), str(row.get("value") or "")
        if row.get("side") != "attacker" or kind not in _RESIDENT_KINDS or not value:
            continue
        for s in row.get("sightings") or []:
            if isinstance(s, dict) and s.get("host") and s.get("by") in (*_PLACING, "text"):
                yield _artefact(kind, value), value, s


def placed_hosts(claim: dict[str, Any], graph: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """The hosts beyond its own that a claim's attacker-side artefacts sit
    on, by the sightings of its own resident rows: ``{host: {"cited",
    "basis": [(value, call), ...]}}``.

    A cited sighting that places (host column, one-host call) is enough:
    the finding's own read shows the artefact there. Any other sighting
    (uncited, or a host named only in a row's text) is a lead, so it places
    only where a second, distinct attacker-side artefact of another current
    CONFIRMED or LIKELY belief is also placed. The claim's own rows never
    back each other: one finding's siding is one judgement however many
    rows it fills, and two system binaries it sided attacker by mistake
    show in every host's listing. A host the finding only read, a fallback
    host and a sighting without "by" never place.
    """
    # Placement reads the sightings stored on the rows, with their
    # ceilings: a sighting call carries one host (a sweep over several
    # places one), a row keeps at most 8 sightings (indicators.sightings),
    # a central log read by a one-host call places that host, and sightings
    # stored at record time stay frozen (refresh_sightings fills only rows
    # that have none). Upgrade: per-row hosts in the sighting, a refresh
    # that re-reads rows at report time.
    # Two beliefs that each side one name every host carries still
    # place every host whose listings show both (up to the 8 sightings a row
    # keeps), and a belief that repeats a row of the belief it rests on
    # counts as another. Upgrade: how many of the case's hosts a value was
    # seen on, from sightings that are not cut at 8, so a value on most
    # hosts backs no placement.
    from core.claim_graph import is_current_belief
    elsewhere: dict[str, dict[str, tuple[str, Any]]] = {}
    for node in ((graph or {}).get("nodes") or {}).values():
        if not (isinstance(node, dict) and node is not claim and node.get("id") != claim.get("id")
                and node.get("kind") in ("claim", "conclusion") and is_current_belief(node)
                and str(node.get("confidence") or "").upper() in ("CONFIRMED", "LIKELY")):
            continue
        for art, value, s in _resident_sightings(node):
            if s["by"] in _PLACING:
                elsewhere.setdefault(str(s["host"]).casefold(), {}).setdefault(art, (value, s.get("call")))
    own = str(claim.get("host") or "").casefold()
    out: dict[str, dict[str, Any]] = {}
    label_of: dict[str, str] = {}
    for art, value, s in _resident_sightings(claim):
        key = str(s["host"]).casefold()
        if key == own:
            continue
        cited = bool(s.get("cited")) and s["by"] in _PLACING
        second = next((vc for a, vc in sorted(elsewhere.get(key, {}).items()) if a != art), None)
        if not cited and second is None:
            continue
        label = label_of.setdefault(key, str(s["host"]))
        if label in out and (out[label]["cited"] or not cited):
            continue
        out[label] = {"cited": cited, "basis": [(value, s.get("call"))] + ([] if cited else [second])}
    return out


def _placement_note(claim: dict[str, Any], graph: dict[str, Any] | None, room: int) -> str:
    """The basis of each placed host for a step's rationale, inside
    ``room`` characters: its values, their calls and whether the finding
    cited the read; at most MAX_PLACED_NAMED hosts named, the rest counted."""
    placed = placed_hosts(claim, graph)
    if not placed:
        return ""

    def short(value: str) -> str:
        return str(value).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1][:40]
    head, bits = "; placed by sightings: ", []
    used = len(head) + len(" and 999 more")
    for label in sorted(placed):
        p = placed[label]
        bit = (f"{label} (" + ", ".join(f"{short(v)} call {c}" for v, c in p["basis"])
               + ("; cited)" if p["cited"] else "; not cited)"))
        if len(bits) >= MAX_PLACED_NAMED or used + len(bit) + 2 > room:
            break
        bits.append(bit)
        used += len(bit) + 2
    more = len(placed) - len(bits)
    return head + ", ".join(bits) + ((" and " if bits else "") + f"{more} more" if more else "")


def objects_for(selector: str | None, claim: dict[str, Any], *, frame: str,
                assets: dict[str, Any] | None = None, claim_host: bool = True,
                graph: dict[str, Any] | None = None, entities=None) -> list[str]:
    """The objects a selector finds on the claim: typed rows by use (the
    use table of the frame) or by type and side, and, for a step that acts
    on the claim's host (contain, preserve), that host, with the hosts its
    attacker-side artefacts are placed on for a selector that says so
    (placed_hosts); a hardening row takes typed rows only. The privileged
    selector reads the current beliefs of ``graph`` besides the claim
    (stated_privileged). A row's side, uses and realm are its entity's
    (``entities``, _row_reading): a value whose side the findings dispute
    is on no step, and an attacker account on an outside realm is no
    account of the owner's to act on."""
    spec = _SELECTORS.get(selector or "")
    if not spec:
        return []
    from core.indicators import rows_of
    out: list[str] = []
    if claim_host and spec.get("claim_host") and claim.get("host"):
        out.append(str(claim["host"]))
    for row in rows_of(claim):
        kind, value = str(row.get("type") or ""), str(row.get("value") or "")
        if not value:
            continue
        side, uses, realm = _row_reading(row, frame, assets, entities)
        if "uses" in spec:
            if not set(uses) & set(spec["uses"]):
                continue
            if _is_own(assets, value, kind):
                continue
        elif kind not in spec.get("types", ()) or side not in spec.get("sides", ()):
            continue
        if kind == "account":
            from core.indicators import account_is_a_file
            if account_is_a_file(value) or (realm and "uses" not in spec):
                continue            # a row recorded before the account shape held, or an outside account
        if spec.get("privileged") and not stated_privileged(value, claim, graph):
            continue
        if value not in out:
            out.append(value)
    if claim_host and spec.get("placed"):
        have = {o.casefold() for o in out}
        for label in sorted(placed_hosts(claim, graph)):
            if label.casefold() not in have:
                have.add(label.casefold())
                out.append(label)
    return out


# How a statement says an account holds administrative rights: the words of
# the role itself (English and German), the language of an account's
# privilege, not a list of accounts or groups of any case.
_PRIVILEGE_RE = _re.compile(r"(?i)\b(?:admin\w*|administrat\w*|privileg\w*|superuser)\b")


def stated_privileged(account: str, claim: dict[str, Any],
                      graph: dict[str, Any] | None = None) -> bool:
    """Whether a statement says this account is administrative or
    privileged: a privilege word in a sentence that names the account, in
    the claim or in any current belief of ``graph``. The account's own name
    is never read as a statement of its rights (ATLAS_PRIVILEGED_OBJECTS;
    off: every account)."""
    from core.envfile import env_flag
    if not env_flag("ATLAS_PRIVILEGED_OBJECTS", True):
        return True
    from core.claim_graph import is_current_belief
    low = account.lower()
    user = low.replace("/", "\\").rsplit("\\", 1)[-1].split("@", 1)[0]
    texts = [str(claim.get("statement") or "")]
    for node in ((graph or {}).get("nodes") or {}).values():
        if isinstance(node, dict) and node.get("kind") in ("claim", "conclusion") \
                and node is not claim and is_current_belief(node):
            texts.append(str(node.get("statement") or ""))
    for sentence in (s for text in texts for s in _re.split(r"(?<=[.;!?])\s+", text)):
        if (low in sentence.lower() or _re.search(rf"(?i)(?<![\w.-]){_re.escape(user)}(?![\w-])", sentence)) \
                and _PRIVILEGE_RE.search(sentence):
            return True
    return False


def techniques_in(text: str) -> list[str]:
    return sorted(set(_TID_RE.findall(text or "")))


def derive_from_claim(case_dir: str | os.PathLike, claim_id: str, *,
                      mitigations_path: str | None = None) -> dict[str, Any]:
    """Record the ATT&CK mitigations for the techniques a claim names.

    No model turn: the claim's technique ids meet MITRE's mitigation table,
    each mitigation becomes a recommendation resting on that claim, at most
    a few per claim (most widely applicable first), folded against what is
    already recorded. Wording stays MITRE's, in English, whatever the case
    language — a mitigation is a reference, not prose.
    """
    from core.claim_graph import add_recommendation, get_node
    try:
        from tools.mitre import mitigations_for
    except Exception:  # noqa: BLE001 — no table, no derivation
        return {"claim_id": claim_id, "techniques": [], "recorded": [], "folded": []}
    graph = load_graph(case_dir)
    claim = get_node(graph, claim_id)
    if not claim or claim.get("kind") not in ("claim", "conclusion"):
        return {"claim_id": claim_id, "techniques": [], "recorded": [], "folded": [],
                "error": "not a claim"}
    tids = techniques_in(" ".join(str(claim.get(k) or "") for k in ("statement", "reasoning")))
    if not tids:
        return {"claim_id": claim_id, "techniques": [], "recorded": [], "folded": []}
    # The device of the person under investigation has no owner to advise:
    # no mitigation is recorded for it. On a victim's system examined
    # after the fact a mitigation is a lesson for the owner, never an
    # immediate step: there is no first hour to act in.
    from core.case_config import get_report_language, is_suspect_device
    if is_suspect_device(case_dir):
        return {"claim_id": claim_id, "techniques": tids, "recorded": [], "folded": [],
                "skipped": "suspect's device: no remediation to its owner"}
    frame, assets = _frame_and_assets(case_dir)
    if frame != "incident":
        return {"claim_id": claim_id, "techniques": tids, "recorded": [], "folded": [],
                "skipped": f"{frame} frame: no hardening row"}
    language = get_report_language(case_dir)
    entities = _entities(case_dir, frame, assets)
    recorded, folded = [], []
    # One row per technique, and only with objects the finding names: the
    # mitigation's own text is the rationale. A mitigation with nothing to
    # act on is a reference, listed once in the report's hardening
    # paragraph (hardening_references), never a row.
    for tid in tids:
        for mit in mitigations_for([tid], mitigations_path):
            if mit["id"] in _SKIP_MITIGATIONS:
                continue
            _phase, _urgency, _scope, selector = _phase_for(mit["name"])
            objects = objects_for(selector, claim, frame=frame, assets=assets, claim_host=False,
                                  graph=graph, entities=entities) if selector else []
            if not objects:
                continue
            noun = _HARDEN_NOUNS[selector][language if language in ("en", "de") else "en"]
            verb = _tx("harden", language, noun=noun, tid=tid)
            summary = (mit.get("description") or "").split(". ")[0].strip().rstrip(".")
            r = add_recommendation(
                case_dir, action=action_text(verb, objects, language) + f" ({mit['id']} {mit['name']})",
                phase="harden", scope="estate" if claim.get("scope") == "estate" else "host",
                urgency="later", basis_ids=[claim_id], source="derived",
                rationale=((summary + ". ") if summary else "") + (
                    f"MITRE ATT&CK mitigation {mit['id']} for {tid}, established by {claim_id}"),
                hosts=[claim["host"]] if claim.get("host") else None,
                indicators=objects, fingerprint_action=verb,
            )
            if r.get("success"):
                (folded if r.get("duplicate") else recorded).append(r["node_id"])
            break
    return {"claim_id": claim_id, "techniques": tids, "recorded": recorded, "folded": folded}


def hardening_references(case_dir: str | os.PathLike, language: str = "en") -> list[str]:
    """The report's hardening paragraph: every technique the current
    beliefs name, once, with its mitigation ids and names, as references
    to look up. Empty outside the incident frame."""
    try:
        from tools.mitre import mitigations_for
    except Exception:  # noqa: BLE001
        return []
    try:
        from core.indicators import frame_for
        if frame_for(case_dir) != "incident":
            return []
        graph = load_graph(case_dir)
    except Exception:  # noqa: BLE001
        return []
    tids: set[str] = set()
    for n in (graph.get("nodes") or {}).values():
        if isinstance(n, dict) and n.get("kind") in ("claim", "conclusion") \
                and n.get("status") not in ("superseded", "withdrawn"):
            tids |= set(techniques_in(" ".join(str(n.get(k) or "") for k in ("statement", "reasoning"))))
    if not tids:
        return []
    items = []
    for tid in sorted(tids):
        mits = [m for m in mitigations_for([tid]) if m["id"] not in _SKIP_MITIGATIONS]
        if mits:
            items.append(f"{tid}: " + ", ".join(f"{m['id']} {m['name']}" for m in mits[:6]))
    if not items:
        return []
    return [f"*{_tx('hardening_refs', language)}:* " + "; ".join(items) + ".", ""]


def validated_ids(validated) -> list[str]:
    """The ATT&CK ids of a finding's validated techniques, less those marked
    relevance=unsupported."""
    out = []
    for vt in validated or []:
        if isinstance(vt, dict):
            if str(vt.get("relevance") or "").lower() == "unsupported":
                continue
            vt = vt.get("technique_id")
        if vt:
            out.append(str(vt).upper())
    return out


def _finding_techniques(claim: dict) -> list[str] | None:
    """The validated ATT&CK ids of the finding a claim was recorded from:
    the ones kept on the claim at record time (``validated_techniques``), so
    a process without the trace reads the same; for a claim recorded without
    them, the finding in this process's trace, or None when it is not there
    (the caller then keeps the prose reading)."""
    kept = claim.get("validated_techniques")
    if isinstance(kept, list):
        return [str(t).upper() for t in kept if t]
    cid = claim.get("source_finding_call_id")
    if not cid:
        return None
    try:
        from core.execution_log import log
        entry = next((e for e in reversed(log._entries)
                      if e.get("type") == "finding" and e.get("call_id") == cid), None)
    except Exception:  # noqa: BLE001 — no trace, no techniques
        return None
    if entry is None:
        return None
    return validated_ids(entry.get("validated_techniques"))


def derive_from_finding_text(case_dir: str | os.PathLike, claim_id: str, statement: str,
                             *, host: str = "", language: str = "en") -> dict[str, Any]:
    """What a finding's own wording warrants at once, then the class plan.

    No model turn. The finding's words meet the threat-class vocabulary in
    its asserted forms (a password-recovery tool in a listing is not a
    credential compromise; dumped credentials are). A class whose material
    must not be handled puts the case under a handling stop, and a
    mandatory escalation is recorded on this claim, whatever the owner. The
    class steps themselves are not written here: sync_class_plan builds
    them from every current belief, this one included. ``recorded``: the
    rows this call created; ``folded``: the rows that already stood for an
    act this claim is a basis of. The universal precautions are seeded
    once, from the intake.
    """
    from core.case_config import is_suspect_device
    from core.claim_graph import add_recommendation, get_node
    from core.ir_playbook import CLASSES, MANDATORY_RATIONALE_PREFIX, baseline_steps, classify

    graph = load_graph(case_dir)
    claim = get_node(graph, claim_id)
    if not claim or claim.get("kind") not in ("claim", "conclusion"):
        return {"claim_id": claim_id, "classes": [], "recorded": [], "folded": [],
                "error": "not a claim"}
    classes = classify(statement or "", asserted=True)
    # A class with a defining technique reads the finding's validated
    # techniques (ir_playbook._class_spans): looked up only when one fired.
    techniques = (_finding_techniques(claim)
                  if any(CLASSES[c].get("technique") for c in classes) else None)
    if techniques:
        classes = classify(statement or "", asserted=True, techniques=techniques)
    recorded, folded = [], []
    if classes:
        # A finding that asserts a class whose material must not be handled
        # puts the case under a handling stop (the affected device is the
        # finding's host in the incident frame).
        try:
            from core.handling_stop import STOP_CLASSES, assert_stop
            for cls in classes:
                if cls in STOP_CLASSES:
                    assert_stop(case_dir, cls, claim_id, device=str(host or claim.get("host") or ""))
        except Exception:  # noqa: BLE001
            pass
        hosts = [host] if host else ([claim["host"]] if claim.get("host") else None)
        estate = claim.get("scope") == "estate"
        # A mandatory escalation rests on the finding whatever the owner: it
        # is recorded at the claim's own scope and is never dismissed.
        for step in baseline_steps(statement or "", language, asserted=True, subject=is_suspect_device(case_dir),
                                   techniques=techniques):
            if not step.get("mandatory"):
                continue
            r = add_recommendation(
                case_dir, action=step["action"], phase=step["phase"],
                scope=step["scope"] if (step["scope"] != "estate" or estate) else "host",
                urgency=step["urgency"],
                basis_ids=[claim_id], source="derived", mandatory=True,
                rationale=f"{MANDATORY_RATIONALE_PREFIX}: {step['class']}, indicated by {claim_id}",
                hosts=hosts,
            )
            if r.get("success"):
                (folded if r.get("duplicate") else recorded).append(r["node_id"])
    plan = sync_class_plan(case_dir, language)
    made_acts = set(plan["acts"].values())
    for nid, n in (load_graph(case_dir).get("nodes") or {}).items():
        if (isinstance(n, dict) and n.get("kind") == "recommendation" and n.get("plan_act")
                and n.get("status") not in ("superseded", "withdrawn")
                and (n.get("response_state") or "open") in ("open", "done")
                and claim_id in (n.get("basis_ids") or [])
                and nid not in plan["acts"] and n["plan_act"] not in made_acts):
            folded.append(nid)
    out = {"claim_id": claim_id, "classes": classes, "recorded": recorded + plan["created"], "folded": folded}
    if classes and plan.get("skipped"):
        out["skipped"] = plan["skipped"]
    return out


# ── the class plan, built from the case as it stands ─────────────────────
#
# A class step is not written when its finding is recorded and appended to
# afterwards: sync_class_plan computes every class row from the current
# CONFIRMED and LIKELY beliefs and from the indicator catalog's actionable
# rows, one row per act (core.ir_playbook.STEP_ACTS), and is the only
# writer of those rows. A belief that is superseded, withdrawn, lowered or
# merged changes the rows at the next sync.

import functools as _functools

# The row kinds that are a place persistence sits in (a key, a service, a
# task, a path): knowledge of the row schema, like the use table. A bare
# file name is not a place, and a hash is hunted, never removed.
_ERADICATE_KINDS = ("registry", "service", "task", "path")
# How many rows or findings one advisory line names; the rest are counted.
MAX_PLAN_NAMED = 12
_NO_GROUND = "no current CONFIRMED or LIKELY finding warrants this step"
_BELIEF_KEYS = ("kind", "status", "confidence", "statement", "host", "scope", "indicators", "call_hosts",
                "validated_techniques", "basis_ids", "promoted_from_claim_id", "source_finding_call_id")
_ROW_KEYS = ("status", "response_state", "state_changed_by", "statement", "verb", "indicators", "basis_ids",
             "hosts", "plan_act", "plan_spans", "folded_into", "fingerprint", "phase", "urgency", "response_scope",
             "reasoning")


def _act_of(node: dict[str, Any]) -> str:
    from core.ir_playbook import act_of
    return act_of(node)


def _plan_row(node: Any) -> str:
    """The act of a row the plan manages (a derived class step of any
    status, never a mandatory escalation), else "": the rows _apply_plan
    rewrites and the plan digest reads, so a derived row of another writer
    (a mitigation, a provider request) changes no digest."""
    if (isinstance(node, dict) and node.get("kind") == "recommendation" and node.get("source") == "derived"
            and not node.get("mandatory")):
        return _act_of(node)
    return ""


def _current_beliefs(graph: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The beliefs a class step may rest on, in graph order: the kinds and
    statuses add_recommendation takes as a basis (a claim or a conclusion
    the run still asserts), at CONFIRMED or LIKELY."""
    from core.claim_graph import is_current_belief
    return {nid: n for nid, n in (graph.get("nodes") or {}).items()
            if isinstance(n, dict) and n.get("kind") in ("claim", "conclusion") and is_current_belief(n)
            and str(n.get("confidence") or "").upper() in ("CONFIRMED", "LIKELY")}


def _digest(*parts: Any) -> str:
    import hashlib
    import json
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _belief_digest(case_dir: str | os.PathLike, graph: dict[str, Any]) -> str:
    """A digest of what the plan's inputs are read from: every belief with
    its tier, wording, hosts and typed rows, and the files the frame and
    the own assets come from (the brief, the evidence links, the baseline
    profiles)."""
    # A switch or a published table that changes under an unchanged
    # graph and brief (ATLAS_IOC_*, the shared-infrastructure table, the
    # named-sightings file) is seen at the next belief change, not before.
    # Upgrade: add their state to the digest.
    from pathlib import Path

    def stat(path: Path) -> list[int]:
        try:
            st = path.stat()
            return [st.st_mtime_ns, st.st_size]
        except OSError:
            return []
    root = Path(case_dir)
    try:
        from core.evidence_links import links_path
        links = Path(links_path(case_dir))
    except Exception:  # noqa: BLE001
        links = root / ".atlas" / "evidence_links.json"
    baseline = root / "analysis" / "baseline"
    files = [stat(root / "CASE.md"), stat(links)] + [stat(f) for f in (sorted(baseline.glob("*.json")) if baseline.is_dir() else [])]
    beliefs = [[nid] + [n.get(k) for k in _BELIEF_KEYS] for nid, n in sorted((graph.get("nodes") or {}).items())
               if isinstance(n, dict) and n.get("kind") in ("claim", "conclusion")]
    return _digest(beliefs, files)


def _plan_digest(belief_digest: str, graph: dict[str, Any], language: str) -> str:
    """The belief digest with the plan's rows as they stand (_plan_row) and
    the language their text is in: equal digests, nothing for the sync to
    do."""
    rows = [[nid] + [n.get(k) for k in _ROW_KEYS] for nid, n in sorted((graph.get("nodes") or {}).items())
            if _plan_row(n)]
    return _digest(belief_digest, language, rows)


@_functools.lru_cache(maxsize=4)
def _plan_inputs(case: str, belief_digest: str) -> dict[str, Any]:
    """What the plan reads besides the graph, for the belief state the
    digest names (the key; the stores are read as they are now): the frame,
    the own assets and the indicator catalog's actionable rows that rest on
    a current CONFIRMED or LIKELY belief and are no own asset. The catalog
    is the one source of what a step may act on: a value it holds for
    review (its location unresolved, its side not standing) is on no step.
    Callers only read the result."""
    from core.ioc_catalog import build_catalog as indicator_catalog
    frame, assets = _frame_and_assets(case)
    current = _current_beliefs(load_graph(case))
    rows = []
    for i in indicator_catalog(case).get("iocs") or []:
        ids = [c for c in i.get("claim_ids") or [] if c in current]
        if ids and i.get("value") and not _is_own(assets, str(i["value"]), str(i.get("category") or "")):
            rows.append({**i, "claim_ids": ids})
    return {"frame": frame, "assets": assets, "actionable": rows, "entities": _entities(case, frame, assets)}


def _entities(case_dir: str | os.PathLike, frame: str, assets: dict[str, Any] | None):
    """The catalogue's typed entities (core.ioc_catalog.typed_entities), or
    None when they cannot be built: a step then reads the row as typed."""
    try:
        from core.ioc_catalog import typed_entities
        return typed_entities(case_dir, frame=frame, assets=assets)
    except Exception:  # noqa: BLE001
        return None


def _row_reading(row: dict[str, Any], frame: str, assets: dict[str, Any] | None,
                 entities) -> tuple[str, list[str], str]:
    """``(side, uses, realm)`` of a claim's typed row as every reader of a
    typed side takes it: from the row's entity (the side its findings agree
    on, undetermined while they dispute it; the outside realm of an
    attacker account), else from the row itself."""
    from core.indicators import realm_is_own, use_for
    kind, value = str(row.get("type") or ""), str(row.get("value") or "")
    ent = entities.of(kind, value) if entities is not None else None
    if ent is not None:
        return ent.side, list(ent.use), ent.at
    side, realm = str(row.get("side") or ""), str(row.get("at") or "")
    if realm and (side != "attacker" or realm_is_own(assets, realm)):
        realm = ""
    return side, use_for(frame, side, kind, value, realm=realm, compromised=bool(row.get("compromised"))), realm


def _class_steps(node: dict[str, Any], language: str) -> list[dict[str, Any]]:
    """The class steps a belief's own statement asserts, at most
    MAX_DERIVED_PER_CLAIM: never a mandatory escalation (recorded on its
    finding) and never a universal precaution (seeded from the intake)."""
    from core.ir_playbook import CLASSES, baseline_steps, classify
    statement = str(node.get("statement") or "")
    classes = classify(statement, asserted=True)
    if not classes:
        return []
    techniques = _finding_techniques(node) if any(CLASSES[c].get("technique") for c in classes) else None
    steps = [s for s in baseline_steps(statement, language, asserted=True, techniques=techniques)
             if s["class"] != "universal" and not s.get("mandatory")]
    return steps[:MAX_DERIVED_PER_CLAIM]


def _span(bases: list[dict[str, Any]], graph: dict[str, Any], case_dir: str | os.PathLike) -> tuple[str, str] | None:
    """The window a preservation step covers, ``(start, end)`` in the
    normalised form that sorts as time: the first to the last moment the
    bases' typed rows carry; with none, the start the incident window states
    for the estate, open to the end (""); None when the case states neither."""
    from core.incident_window import _iso, incident_window
    from core.indicators import rows_of
    times = sorted(t for n in bases for r in rows_of(n) for k in ("first_seen", "last_seen") if (t := _iso(r.get(k))))
    if times:
        return times[0], times[-1]
    try:
        start = (incident_window(graph, case_dir=case_dir) or {}).get("estate")
    except Exception:  # noqa: BLE001 - no window: the step keeps its plain text
        start = None
    return (str(start[0]), "") if start and start[0] else None


def _span_text(span, language: str) -> str:
    a, b = span
    return _tx("window_from", language, a=a) if not b else (a if a == b else _tx("window", language, a=a, b=b))


def _outside(span, held: list) -> list[tuple[str, str]]:
    """The parts of ``span`` no ``held`` span covers, in time order; an end
    "" runs on. A part starts or ends where a held span does, so it is
    named by the moments a reader can match against the done step."""
    top = "￿"   # sorts after every normalised moment: an open end
    cur, end = span[0], span[1] or top
    held = sorted((str(h[0]), str(h[1] or top)) for h in held)
    if not any(hs <= end and he >= cur for hs, he in held):
        return [tuple(span)]
    parts = []
    for hs, he in held:
        if hs > end:
            break
        if he < cur:
            continue
        if hs > cur:
            parts.append((cur, hs))
        cur = max(cur, he)
        if cur >= end:
            break
    if cur < end:
        parts.append((cur, end))
    return [(a, "" if b == top else b) for a, b in parts]


def _wanted_acts(case_dir: str | os.PathLike, graph: dict[str, Any], language: str,
                 inputs: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Every act the case warrants now, by act: its step (phase, scope,
    urgency, verb, object selector), the beliefs that assert it with the
    classes each asserts, and its objects with the beliefs that supply each.

    A class step is asserted by a belief's statement. Its objects are the
    catalog's block rows of the whole case for a block (a destination is
    blocked whichever finding typed it, and a block exists for them when no
    class fired), the typed rows of the asserting beliefs for a step on
    hosts, accounts or the subject, and the window of their rows for a
    preservation. The eradicate act is asserted by no class: it exists per
    host the catalog's attacker-side persistence rows are placed on (a
    sighting with a host column or a one-host call, else the host of the
    belief that typed the row)."""
    from core.ir_playbook import ACTS
    current = _current_beliefs(graph)
    want: dict[str, dict[str, Any]] = {}

    def act(name: str, step: dict[str, Any] | None = None) -> dict[str, Any]:
        if name not in want:
            if name in ACTS:
                phase, scope, urgency, actions, selector = ACTS[name]
                verb = (actions or {}).get(language) or (actions or {}).get("en") or ""
            else:
                phase, scope, urgency, verb, selector = (step["phase"], step["scope"], step["urgency"],
                                                         step["action"], step.get("objects"))
            want[name] = {"phase": phase, "scope": scope, "urgency": urgency, "verb": verb, "selector": selector,
                          "asserting": {}, "operands": {}, "places": {}}
        return want[name]

    for nid, node in current.items():
        for step in _class_steps(node, language):
            classes = act(step["act"], step)["asserting"].setdefault(nid, [])
            if step["class"] not in classes:
                classes.append(step["class"])
    for i in inputs["actionable"]:
        value, ids = str(i["value"]), i["claim_ids"]
        if "block" in (i.get("use") or []):
            act("block")["operands"].setdefault(value, set()).update(ids)
        if i.get("side") == "attacker" and i.get("category") in _ERADICATE_KINDS:
            hosts = sorted({str(s["host"]) for s in i.get("sightings") or []
                            if isinstance(s, dict) and s.get("host") and s.get("by") in _PLACING})
            hosts = hosts or sorted({str(current[c]["host"]) for c in ids if current[c].get("host")})
            for h in hosts or [""]:
                place = act("eradicate")["places"].setdefault(h.casefold(), {"host": h, "values": {}})
                place["values"].setdefault(value, set()).update(ids)
    for a in want.values():
        selector = a["selector"]
        if selector == "preserve":
            # The window is a span, not a value: _open_groups cuts what a
            # done row covered out of it.
            a["span"] = _span([current[nid] for nid in a["asserting"]], graph, case_dir)
        elif selector in _SELECTORS and "uses" not in _SELECTORS[selector]:
            for nid in a["asserting"]:
                for o in objects_for(selector, current[nid], frame=inputs["frame"], assets=inputs["assets"],
                                     graph=graph, entities=inputs.get("entities")):
                    key = next((k for k in a["operands"] if k.casefold() == o.casefold()), o)
                    a["operands"].setdefault(key, set()).add(nid)
    return want


def _open_groups(a: dict[str, Any], closed: list[dict[str, Any]], language: str = "en") -> list[dict[str, Any]]:
    """The open rows an act needs beside its closed ones (done, or dismissed
    by a person): each ``{"operands": {value: suppliers}, "bases": ids}``,
    an eradicate group with its ``hosts``, a preservation with its
    ``spans``.

    What a closed row holds is not repeated: an act with objects needs an
    open row only for the objects no closed row has (for an eradicate, per
    host), resting on their suppliers and on the asserting beliefs no
    closed row rests on. A preservation's window is a span: a person's
    dismissal holds the act, a done row the span it named (one from before
    spans were kept holds the act), and an open row names only the parts of
    the window outside every done span. An act with no object anywhere (a
    decision, a step waiting to be scoped) needs one for the asserting
    beliefs no closed row rests on, and none once a closed row holds the
    act: a done decision is done for the beliefs that came after it too,
    and they join its bases (_apply_plan)."""
    closed_bases = {b for n in closed for b in n.get("basis_ids") or []}
    fresh = [b for b in a["asserting"] if b not in closed_bases]
    if a.get("span"):
        held = [s for n in closed for s in n.get("plan_spans") or []]
        if any((n.get("response_state") or "open") == "dismissed" for n in closed) or (closed and not held):
            return []
        left = _outside(a["span"], held)
        return [{"operands": {_span_text(s, language): set(a["asserting"]) for s in left},
                 "spans": [list(s) for s in left], "bases": set(a["asserting"])}] if left else []
    if a["places"]:
        held = {(str(h).casefold(), str(v).casefold()) for n in closed
                for h in (n.get("hosts") or [""]) for v in n.get("indicators") or []}
        # Hosts whose remaining artefacts are the same share one row: one
        # service pushed to twenty hosts is one step.
        by_set: dict[frozenset, dict[str, Any]] = {}
        for key, place in sorted(a["places"].items()):
            left = {v: ids for v, ids in place["values"].items() if (key, v.casefold()) not in held}
            if not left:
                continue
            g = by_set.setdefault(frozenset(v.casefold() for v in left), {"hosts": [], "operands": {}})
            if place["host"]:
                g["hosts"].append(place["host"])
            for v, ids in left.items():
                g["operands"].setdefault(v, set()).update(ids)
        return [{**g, "bases": set().union(*g["operands"].values())} for g in by_set.values()]
    if a["operands"]:
        held = {str(v).casefold() for n in closed for v in n.get("indicators") or []}
        left = {v: ids for v, ids in a["operands"].items() if v.casefold() not in held}
        return [{"operands": left, "bases": set().union(*left.values()) | set(fresh)}] if left else []
    if not fresh or closed:
        return []
    return [{"operands": {}, "bases": set(fresh)}]


def _named(values: list[str], language: str = "en", shown: int = 0) -> str:
    """Values as a line lists them: the first ``shown`` (a step's own bound
    when 0), the rest counted."""
    from core.claim_graph import _AND_MORE, MAX_OBJECTS_SHOWN
    shown = shown or MAX_OBJECTS_SHOWN
    more = len(values) - shown
    return ", ".join(values[:shown]) + (
        " " + _AND_MORE[language if language in _AND_MORE else "en"].format(n=more) if more > 0 else "")


def _named_rows(rows: list[dict[str, Any]]) -> str:
    """Catalog rows for an advisory line: id, what the step does (the act
    when it has a name, else the phase and the start of the action) and the
    first objects."""
    def one(r: dict[str, Any]) -> str:
        objects = [str(o) for o in r.get("objects") or []]
        act = str(r.get("act") or "")
        what = act if act and ":" not in act else f"{r.get('phase')}: {str(r.get('action') or '').split(': ')[0][:60]}"
        return f"{r['id']} {what}" + (f" ({_named(objects, shown=4)})" if objects else "")
    return "; ".join(one(r) for r in rows[:MAX_PLAN_NAMED]) + (
        f"; and {len(rows) - MAX_PLAN_NAMED} more" if len(rows) > MAX_PLAN_NAMED else "")


def _fill_row(graph: dict[str, Any], row: dict[str, Any], name: str, a: dict[str, Any], group: dict[str, Any],
              language: str, known: list[str]) -> bool:
    """Write one act's step into its row as the case warrants it now: text,
    objects, bases, hosts, scope, urgency and rationale. An estate step
    stays at host scope until its bases reach beyond one host (the rule
    add_recommendation applies); a step whose selector finds no object
    waits to be scoped and is not "now". True when the row changed."""
    from core.claim_graph import _TIER_RANK, _step_hosts, same_host
    nodes = graph["nodes"]
    bases = [b for b in nodes if b in group["bases"]]
    base_nodes = [nodes[b] for b in bases]
    objects = sorted(group["operands"])
    selector = a["selector"]
    asserting = [b for b in bases if b in a["asserting"]]
    typed = [b for b in bases if b not in a["asserting"]]

    def ids(some: list[str]) -> str:
        return ", ".join(some[:8]) + (f" and {len(some) - 8} more" if len(some) > 8 else "")
    if asserting:
        classes = list(dict.fromkeys(c for b in asserting for c in a["asserting"][b]))
        rationale = (f"precaution for a suspected {', '.join(c.replace('_', ' ') for c in classes)} incident, "
                     f"indicated by {ids(asserting)}" + (f"; values typed on {ids(typed)}" if typed else ""))
    else:
        rationale = (f"precaution for attacker-side {'persistence' if a['places'] else 'destinations'} of the case, "
                     f"typed on {ids(bases)}")
    verb = a["verb"]
    if a["places"]:
        hosts = sorted(group.get("hosts") or [])
        verb = _tx("eradicate", language, where=_tx("on_hosts", language, hosts=_named(hosts, language)) if hosts else "")
    else:
        hosts = _step_hosts(known, (), None, base_nodes, objects)
        if (_SELECTORS.get(selector or "") or {}).get("placed"):
            # A step that acts on hosts is the step of each host it names:
            # that host's report lists it, and the rationale names what
            # placed a host beyond a finding's own (400: the render bound).
            hosts = sorted([*hosts, *(o for o in objects
                                      if not any(o.casefold() == h.casefold() or same_host(o, h) for h in hosts))])
            for b in base_nodes:
                room = 400 - len(rationale)
                if room > len("; placed by sightings:  and 999 more"):
                    rationale += _placement_note(b, graph, room)
    scope = a["scope"]
    if scope == "estate" and not (any(b.get("scope") == "estate" for b in base_nodes)
                                  or len({str(b.get("host") or "").strip().lower() for b in base_nodes} - {""}) >= 2):
        scope = "host"
    urgency = a["urgency"]
    if selector in _SELECTORS and selector != "preserve" and not objects:
        # A step with nothing to act on is not "do now": it waits to be
        # scoped until a finding types its objects.
        urgency = "soon" if urgency == "now" else urgency
        rationale += f"; to be scoped: no current finding names a typed {_SELECTOR_NOUNS[selector]}"
    new = {
        "statement": action_text(verb, objects, language), "verb": verb, "phase": a["phase"],
        "urgency": urgency, "response_scope": scope, "scope": "estate" if scope == "estate" else "host",
        "source": "derived", "basis_ids": bases, "hosts": hosts, "host": hosts[0] if len(hosts) == 1 else "",
        "indicators": objects, "reasoning": rationale[:800],
        "confidence": max((str(b.get("confidence") or "UNCONFIRMED").upper() for b in base_nodes),
                          key=lambda tier: _TIER_RANK.get(tier, 0), default="SUSPECTED"),
        "plan_act": name,
        "plan_spans": group.get("spans"),
        # The row is its act: it folds with no row by its wording, so no
        # other writer extends it; a recorded step that restates it is
        # answered with its id (claim_graph._plan_row_restated).
        "fingerprint": f"act|{name}",
    }
    if all(row.get(k) == v for k, v in new.items()):
        return False
    row.update(new)
    row["updated_at"] = _utcnow()
    # The row's derived_from edges are its bases: a belief that left the
    # row no longer marks it for review when its evidence changes. An edge
    # a supersession carried onto the row stays.
    edges = graph.setdefault("edges", [])
    edges[:] = [e for e in edges if not (e.get("to") == row["id"] and e.get("type") == "derived_from"
                                         and e.get("from") not in bases
                                         and not (e.get("meta") or {}).get("carried_from"))]
    linked = {e.get("from") for e in edges if e.get("to") == row["id"] and e.get("type") == "derived_from"}
    edges += [{"from": b, "to": row["id"], "type": "derived_from", "meta": {}} for b in bases if b not in linked]
    return True


def _apply_plan(graph: dict[str, Any], want: dict[str, dict[str, Any]], language: str,
                known: list[str]) -> dict[str, Any]:
    """Bring the derived class rows of ``graph`` to ``want``, in place.

    Per act: the oldest open row is the act's row and is rewritten; other
    open rows of the act fold into it. A closed row (done, or dismissed by a
    person) is never rewritten. An act no current belief warrants has its
    open rows dismissed by the plan's own actor, and a row dismissed that
    way is the one opened again when the act returns. With nothing new, a
    belief that brings only what a done row holds joins that row's bases.
    Rows somebody worded, mandatory escalations, mitigations and provider
    requests are no act's rows and are not touched."""
    from core.claim_graph import PLAN_ACTOR, new_plan_row
    nodes = graph.get("nodes") or {}
    now = _utcnow()
    have: dict[str, list[dict[str, Any]]] = {}
    for nid in sorted(nodes, key=lambda i: (str((nodes[i] or {}).get("created_at") or ""), i)):
        n = nodes[nid]
        name = _plan_row(n)
        if name and n.get("status") not in ("superseded", "withdrawn"):
            have.setdefault(name, []).append(n)
    out: dict[str, Any] = {"created": [], "changed": [], "dismissed": [], "acts": {}}

    def state(n: dict[str, Any]) -> str:
        return n.get("response_state") or "open"

    def park(n: dict[str, Any], note: str, into: str = "") -> None:
        n.update(response_state="dismissed", state_changed_at=now, state_changed_by=PLAN_ACTOR,
                 state_note=note, updated_at=now)
        if into:
            n["folded_into"] = into
        out["dismissed"].append(n["id"])

    def keys(values) -> list[str]:
        return sorted(str(v).casefold() for v in values or [])

    def pairs(n: dict[str, Any]) -> set[tuple[str, str]]:
        return {(str(h).casefold(), str(v).casefold()) for h in (n.get("hosts") or [""]) for v in n.get("indicators") or []}

    for name in dict.fromkeys([*want, *have]):
        rows = have.get(name, [])
        by_plan = [n for n in rows if state(n) == "dismissed" and n.get("state_changed_by") == PLAN_ACTOR]
        spare = [n for n in rows if state(n) == "open"]
        parked = [n for n in by_plan if not n.get("folded_into")]
        closed = [n for n in rows if state(n) != "open" and not any(n is p for p in by_plan)]
        a = want.get(name)
        groups = _open_groups(a, closed, language) if a else []
        targets: list[dict[str, Any]] = []
        mine: list[dict[str, Any] | None] = []
        for g in groups:
            # An eradicate group keeps the row of its hosts, else the row of
            # its artefacts; any other group takes whichever row is left.
            row = None
            for pool in (spare, parked) if "hosts" in g else ():
                row = (next((n for n in pool if keys(n.get("hosts")) == keys(g["hosts"])), None)
                       or next((n for n in pool if keys(n.get("indicators")) == keys(g["operands"])), None))
                if row is not None:
                    pool[:] = [n for n in pool if n is not row]
                    break
            mine.append(row)
        for g, row in zip(groups, mine):
            if row is None and (spare or parked):
                row = (spare or parked).pop(0)
            if row is None:
                row = new_plan_row(graph)
                out["created"].append(row["id"])
                out["acts"][row["id"]] = name
            elif state(row) != "open":
                row.update(response_state="open", state_changed_at=now, state_changed_by="", state_note="",
                           updated_at=now)
                out["changed"].append(row["id"])
            if (_fill_row(graph, row, name, a, g, language, known) and row["id"] not in out["acts"]
                    and row["id"] not in out["changed"]):
                out["changed"].append(row["id"])
            targets.append(row)
        for n in spare:
            into = targets[0] if targets and not a["places"] else None
            if targets and a["places"]:
                # A regrouped remove step folds into the step that now holds
                # most of its (host, artefact) pairs; it lost its ground
                # only when no step holds any of them.
                mine_ = pairs(n)
                best = max(targets, key=lambda t: len(mine_ & pairs(t)))
                into = best if mine_ & pairs(best) else None
            if into is not None:
                park(n, f"one step with {into['id']}", into=into["id"])
            else:
                park(n, _NO_GROUND)
        done = [n for n in closed if state(n) == "done"]
        if a and not groups and done:
            # The same indication again: it rests on the step already done.
            held = {b for n in closed for b in n.get("basis_ids") or []}
            supplied = [b for ids in [*a["operands"].values(), *(v for p in a["places"].values() for v in p["values"].values())]
                        for b in ids]
            extra = [b for b in nodes if b in {*a["asserting"], *supplied} and b not in held]
            if extra:
                done[-1]["basis_ids"] = [*(done[-1].get("basis_ids") or []), *extra]
                graph.setdefault("edges", []).extend(
                    {"from": b, "to": done[-1]["id"], "type": "derived_from", "meta": {}} for b in extra)
                done[-1]["updated_at"] = now
                out["changed"].append(done[-1]["id"])
    return out


def sync_class_plan(case_dir: str | os.PathLike | None, language: str = "en") -> dict[str, Any]:
    """Build the class steps of the response plan from the case as it
    stands, and write them: the only writer of those rows.

    Runs where a threat class's steps have an owner they protect
    (core.ir_playbook.class_precautions_apply). Reads every current
    CONFIRMED or LIKELY claim and conclusion and the indicator catalog,
    computes one row per act (_wanted_acts) and brings the derived rows to
    it (_apply_plan) in one load and save under the store lock. Called
    whenever a belief may have changed: a finding recorded at any tier,
    typed rows added, a supersession or withdrawal, before a report and
    before the pre-report advisories read the plan. A state the last sync
    already wrote is recognised by its digest and costs no catalog.
    Returns ``{"created", "changed", "dismissed", "acts": {created id:
    act}, "skipped", "unchanged"}``."""
    from core.claim_graph import _LOCK, save_graph
    from core.ir_playbook import class_precautions_apply
    out: dict[str, Any] = {"created": [], "changed": [], "dismissed": [], "acts": {}, "skipped": "", "unchanged": False}
    if not case_dir:
        return out
    applies, why = class_precautions_apply(case_dir)
    if not applies:
        out["skipped"] = why
        return out
    lang = language if language in ("en", "de") else "en"
    graph = load_graph(case_dir)
    if not graph.get("nodes"):
        return out
    beliefs = _belief_digest(case_dir, graph)
    if (graph.get("meta") or {}).get("plan_digest") == _plan_digest(beliefs, graph, lang):
        out["unchanged"] = True
        return out
    # The catalog is read before the lock is taken: it is the slow part.
    inputs = _plan_inputs(str(case_dir), beliefs)
    try:
        from core.forensic_citation import known_case_hosts
        known = list(known_case_hosts(case_dir) or [])
    except Exception:  # noqa: BLE001 - no table: names stay as recorded
        known = []
    with _LOCK:
        graph = load_graph(case_dir)
        now = _belief_digest(case_dir, graph)
        if now != beliefs:
            # A belief moved meanwhile: the inputs are read for the graph
            # the rows are written to.
            beliefs, inputs = now, _plan_inputs(str(case_dir), now)
        out.update(_apply_plan(graph, _wanted_acts(case_dir, graph, lang, inputs), lang, known))
        graph.setdefault("meta", {})["plan_digest"] = _plan_digest(beliefs, graph, lang)
        save_graph(case_dir, graph)
    return out


def _fresh_plan(case_dir: str | os.PathLike | None) -> None:
    """The plan as the beliefs stand now, before an advisory reads it: an
    in-place change of a belief (a merge, a restored or bounded tier) ran
    no derivation. Never fails its caller."""
    if not case_dir:
        return
    try:
        from core.case_config import get_report_language
        sync_class_plan(case_dir, get_report_language(case_dir))
    except Exception:  # noqa: BLE001 - advisory path
        pass


def _value_gaps(case_dir: str | os.PathLike, graph: dict[str, Any]) -> tuple[dict[str, list[str]], set[str]]:
    """``(gaps, valued)``: per current CONFIRMED or LIKELY belief the
    actionable attacker-side values of the indicator catalog (a block or
    contain use, or a persistence kind) that no step holds, and the beliefs
    that have such a value at all. A value is held when it is an object of,
    or written in the action of, a step that is open, done or dismissed by a
    person (the plan's own dismissal holds nothing). Empty where the class
    plan does not apply."""
    from core.claim_graph import PLAN_ACTOR
    from core.ir_playbook import class_precautions_apply
    if not class_precautions_apply(case_dir)[0]:
        return {}, set()
    held: set[str] = set()
    texts: list[str] = []
    for n in (graph.get("nodes") or {}).values():
        if (isinstance(n, dict) and n.get("kind") == "recommendation"
                and n.get("status") not in ("superseded", "withdrawn")
                and not (n.get("response_state") == "dismissed" and n.get("state_changed_by") == PLAN_ACTOR)):
            held |= {str(v).casefold() for v in n.get("indicators") or []}
            texts.append(str(n.get("statement") or "").casefold())
    gaps: dict[str, list[str]] = {}
    valued: set[str] = set()
    for i in _plan_inputs(str(case_dir), _belief_digest(case_dir, graph))["actionable"]:
        if i.get("side") != "attacker" or not (set(i.get("use") or []) & {"block", "contain"}
                                               or i.get("category") in _ERADICATE_KINDS):
            continue
        valued |= set(i["claim_ids"])
        low = str(i["value"]).casefold()
        # Written in a step's text as a whole value: a short account name is
        # not held by a word it starts, an address not by a longer one, a
        # domain not by its subdomain or a mail address; a sentence's full
        # stop ends one.
        if low in held or (texts and _re.search(r"(?<![\w.@-])" + _re.escape(low) + r"(?![\w@-]|\.\w)",
                                                "\n".join(texts))):
            continue
        for cid in i["claim_ids"]:
            gaps.setdefault(cid, []).append(f"{i['value']} ({i.get('category')})")
    return gaps, valued


_ONE_STEP = ("claim.record_recommendation (one act per call; phase contain | eradicate | recover | harden | "
             "investigate | escalate; indicators = the value; basis_ids = {basis})")


def plan_ask(case_dir: str | os.PathLike | None, claim_id: str) -> str:
    """The note a recorded finding gets, only when one of its actionable
    attacker-side values is on no step (_value_gaps): the steps that rest
    on the finding as the plan holds them, the values no step acts on, and
    one closed ask. "" for a finding the plan covers."""
    if not case_dir or not claim_id:
        return ""
    try:
        graph = load_graph(case_dir)
        values = _value_gaps(case_dir, graph)[0].get(claim_id) or []
        if not values:
            return ""
        rows = [r for r in build_catalog(case_dir).get("recommendations") or []
                if r.get("state") == "open" and any(b.get("id") == claim_id for b in r.get("basis") or [])]
    except Exception:  # noqa: BLE001 - a note, never a failure of the record
        return ""
    several = len(values) > 1
    return ((f"The response plan already holds, resting on {claim_id}: {_named_rows(rows)}. These steps are derived "
             "from the findings and kept current; restate none of them. " if rows else "")
            + f"On no step: {_named(values, shown=MAX_PLAN_NAMED)}. If the responder must act on "
            + ("them" if several else "it") + ", record that step with "
            + _ONE_STEP.format(basis=claim_id) + "; if no step is owed, record nothing.")


# ── rows from the typed rows themselves: preservation requests, victims ──

_MAIL_PROVIDERS = {
    ("gmail.com", "googlemail.com"): "Google",
    ("outlook.com", "hotmail.com", "live.com", "msn.com", "outlook.de", "hotmail.de"): "Microsoft",
    ("yahoo.com", "ymail.com", "yahoo.de", "yahoo.co.uk"): "Yahoo",
    ("icloud.com", "me.com", "mac.com"): "Apple",
    ("protonmail.com", "proton.me", "pm.me"): "Proton",
    ("gmx.de", "gmx.net", "gmx.com", "gmx.at", "gmx.ch"): "GMX",
    ("web.de",): "WEB.DE",
    ("aol.com",): "AOL",
    ("mail.ru",): "Mail.ru",
    ("yandex.com", "yandex.ru"): "Yandex",
    ("t-online.de",): "T-Online",
    ("posteo.de",): "Posteo",
}


def _provider(value: str, kind: str, language: str = "en") -> tuple[str, bool]:
    """``(who holds the value, named)``: a well-known consumer mail provider
    by name, otherwise the mail provider of the domain (to be identified
    from its MX records), or the provider of a cloud resource or
    credential."""
    low = (value or "").strip().lower()
    if kind == "email" or (kind == "account" and "@" in low):
        domain = low.rsplit("@", 1)[-1].strip(".")
        for domains, name in _MAIL_PROVIDERS.items():
            if domain in domains:
                return name, True
        return _tx("mail_provider", language, domain=domain), False
    return _tx("provider_of", language, value=value), False


def provider_of(value: str, kind: str, language: str = "en") -> str:
    return _provider(value, kind, language)[0]


def _preserve_verb(provider: str, named: bool, language: str) -> str:
    # German: "bei Google", "beim Mailanbieter von ..."
    return _tx("preserve", language, provider=provider, bei=("bei" if named else "beim"))


def _mail_domain_is_own(assets: dict[str, Any] | None, value: str, kind: str) -> bool:
    low = (value or "").strip().lower()
    if not assets or "@" not in low or kind not in ("email", "account"):
        return False
    return _is_own(assets, low.rsplit("@", 1)[-1].strip("."), "domain")


def derive_from_typed_rows(case_dir: str | os.PathLike, claim_id: str,
                           language: str = "en") -> dict[str, Any]:
    """The rows a claim's typed indicators warrant on their own: a
    preservation request for every value a provider holds (use request,
    in either frame), and, in the subject frame, the identification of
    the victims the rows name, passed on for notification."""
    from core.claim_graph import add_recommendation, get_node
    from core.indicators import rows_of
    graph = load_graph(case_dir)
    claim = get_node(graph, claim_id)
    if not claim or claim.get("kind") not in ("claim", "conclusion"):
        return {"claim_id": claim_id, "recorded": [], "folded": []}
    frame, assets = _frame_and_assets(case_dir)
    entities = _entities(case_dir, frame, assets)
    recorded, folded = [], []
    by_provider: dict[tuple[str, bool], list[str]] = {}
    own_held: list[str] = []
    victims: list[str] = []
    for row in rows_of(claim):
        kind, value = str(row.get("type") or ""), str(row.get("value") or "")
        if not value:
            continue
        side, uses, _realm = _row_reading(row, frame, assets, entities)
        if "request" in uses:
            if _is_own(assets, value, kind) or _mail_domain_is_own(assets, value, kind):
                # The owner holds its own mailboxes: an internal step, not
                # legal process against itself.
                own_held.append(value)
            else:
                by_provider.setdefault(_provider(value, kind, language), []).append(value)
        if frame == "subject" and side == "victim" and value not in victims:
            victims.append(value)
    hosts = [claim["host"]] if claim.get("host") else None
    for (provider, named), values in by_provider.items():
        verb = _preserve_verb(provider, named, language)
        # An exact fold: a request to another provider is another row.
        r = add_recommendation(
            case_dir, action=action_text(verb, values, language), phase="investigate", scope="host",
            urgency="now", basis_ids=[claim_id], source="derived",
            rationale=f"a value a provider holds, named by {claim_id}; retention is the clock",
            hosts=hosts, indicators=values, fingerprint_action=verb, fold_exact=True, language=language)
        if r.get("success"):
            (folded if r.get("duplicate") else recorded).append(r["node_id"])
    if own_held:
        verb = _tx("legal_hold", language)
        r = add_recommendation(
            case_dir, action=action_text(verb, own_held, language), phase="investigate", scope="host",
            urgency="now", basis_ids=[claim_id], source="derived",
            rationale=f"a mailbox or account the owner holds itself, named by {claim_id}",
            hosts=hosts, indicators=own_held, fingerprint_action=verb, language=language)
        if r.get("success"):
            (folded if r.get("duplicate") else recorded).append(r["node_id"])
    if victims:
        verb = _tx("victim", language)
        r = add_recommendation(
            case_dir, action=action_text(verb, victims, language), phase="escalate", scope="host",
            urgency="now", basis_ids=[claim_id], source="derived",
            rationale=f"victims or named targets on the typed rows of {claim_id}; notification is a decision for law enforcement or counsel",
            hosts=hosts, indicators=victims, fingerprint_action=verb, language=language)
        if r.get("success"):
            (folded if r.get("duplicate") else recorded).append(r["node_id"])
    return {"claim_id": claim_id, "recorded": recorded, "folded": folded}


# ── next investigative steps, from what is still open ────────────────────

_GAP_TASK_RE = _re.compile(r"request (task-\d+) has open parts")
_GAP_UNIT_RE = _re.compile(r"^unit (.+) is unexamined")
_GAP_DUE_RE = _re.compile(r"^work item #\d+ is due")
# What a reopening appends to a step's rationale; the text before it is the
# step's source line, which the three patterns above read.
_REOPENED = "; reopened at report time: "


def _planned_read_end(item: dict[str, Any], hit: dict[str, Any] | None, tasks: dict[str, str]) -> tuple[int, str]:
    """Where a work item that is no counted due read stands, in the work
    order's own terms (work_order.report_lines): (2, why) still owed (it
    failed, its parser reports no file it processed, it is due inside
    another item), (1, why) a call read its target, (0, why) ended unread
    (its question closed, dismissed, moot, left to its classes)."""
    from core.work_order import counted
    status, basis = str(item.get("status") or ""), item.get("basis_call_id")

    def said(text: Any) -> str:
        return " ".join(str(text or "").split())[:120]
    if hit:
        return 1, f"the planned read was done by call {hit['call']}"
    if status == "resolved" and basis:
        return 1, f"the planned read was done by call {basis}"
    if status == "failed":
        return 2, f"the planned read failed (call {basis}) and its target was not read since"
    if status == "parsed":
        return 2, f"the planned read was parsed by call {basis}, which reports no file it processed"
    if status == "due":
        if counted(dict(item, folded_into=None), tasks):
            return 2, "the planned read is still due inside another planned read"
        if (item.get("source_ref") or {}).get("classes"):
            return 0, "the planned read is left to its content classes"
        return 0, "the question the planned read served was closed"
    if status == "dismissed":
        return 0, f"the planned read was dismissed against call {basis}"
    if status == "moot":
        return 0, "the planned read went moot: " + said(
            item.get("moot_reason") or f"its question was closed by call {item.get('moot_by_call_id') or '?'}")
    return 0, (f"the planned read is {status or 'not due'} in the work order"
               + (f": {said(item.get('outcome'))}" if item.get("outcome") else ""))


def _due_reads(case_dir: str | os.PathLike, language: str, wanted: frozenset[str] | set[str] = frozenset()
               ) -> tuple[dict[str, list[dict[str, Any]]], dict[str, tuple[bool, str]]] | None:
    """The work order's reads as next steps, ``(due, others)``.
    ``due``, ``{action: items}``: the reads behind the Gaps lines "Planned
    reads not done", by the same gate, log and count (work_order_on, the
    module log, work_order.counted_due: targets a call read are recounted,
    folds rebuilt, a triage bundle left to its classes). A review point is
    a statement to settle, not a read: no row.
    ``others``, ``{action: (open, why)}`` for each action of ``wanted`` (the
    stored rows) that names work items none of which is counted due: open
    while one is still owed, else the end of the one a call read, else of
    the first (_planned_read_end, over work_order.reads_of).
    None when the order is off, the log is bound to another case or the
    read fails: the caller closes and reopens nothing."""
    try:
        from core.deferred_intents import work_order_on
        if not work_order_on():
            return None
        from core.execution_log import log
        from core.work_order import _case_dir, _task_status, counted_due, is_point, reads_of, work_items
        bound = _case_dir(log)
        if not bound or os.path.realpath(bound) != os.path.realpath(case_dir):
            return None

        def action(item: dict[str, Any]) -> str:
            summary = " ".join(str(item.get("args_summary") or "").split())
            return _tx("examine", language, unit=summary) if summary and not is_point(item) else ""
        due: dict[str, list[dict[str, Any]]] = {}
        for item in counted_due(log, str(case_dir)):
            if action(item):
                due.setdefault(action(item), []).append(item)
        want = set(wanted) - set(due)
        rest = [dict(i) for i in work_items(log) if action(i) in want]
        hits = reads_of(log, str(case_dir), rest) if rest else {}
        tasks = _task_status(str(case_dir))
        ends: dict[str, tuple[int, str]] = {}
        for item in rest:
            end = _planned_read_end(item, hits.get(item.get("call_id")), tasks)
            if end[0] > ends.get(action(item), (-1, ""))[0]:
                ends[action(item)] = end
        return due, {a: (rank == 2, why) for a, (rank, why) in ends.items()}
    except Exception:  # noqa: BLE001
        return None


def _unit_end(unit: dict[str, Any]) -> tuple[bool, str]:
    """(open, why) of a ledger unit that is not among the open units of
    value, by its own status and marks: unseen and blocked are not examined
    (a block records a failed examination), and a unit a call only listed
    is not read (evidence_items.was_read's rule: under coverage honesty a
    listing, also of the folder a file lies in, identifies it without
    reading its content). Any other unit names the call that left it; one
    with neither mark keeps its status."""
    status = str(unit.get("status") or "unseen")
    if status == "unseen":
        return True, "the unit is still unexamined"
    if status == "blocked":
        note = " ".join(str(unit.get("note") or "").split())[:80]
        return True, "the unit is blocked and was not examined" + (f" ({note})" if note else "")
    read, listed = (unit.get(key) if isinstance(unit.get(key), dict) else None for key in ("read_by", "listed_by"))

    def by(mark: dict[str, Any]) -> str:
        return f" by call {mark['call_id']}" if mark.get("call_id") else ""
    if read:
        return False, f"the unit was read{by(read)}"
    if listed:
        from core.deferred_intents import coverage_honesty_on
        if coverage_honesty_on():
            return True, f"the unit was only listed{by(listed)}; its content was not read"
        return False, f"the unit was listed{by(listed)}"
    return False, f"the unit is {status} in the coverage ledger"


def _reopen_tail(reasoning: str) -> str:
    """The reopening a step's rationale records, "" when it records none."""
    _base, mark, tail = str(reasoning or "").partition(_REOPENED)
    return mark + tail.split(" (extended with ", 1)[0] if mark else ""


def _mark_checked(case_dir: str | os.PathLike, node_id: str) -> None:
    """Record on a step the run closed that the report-time pass found its
    source ended; who closed it, when and with what note stay as stored."""
    from core.claim_graph import _LOCK, get_node, save_graph
    with _LOCK:
        graph = load_graph(case_dir)
        node = get_node(graph, node_id)
        if node and node.get("response_state") == "done":
            node["state_by_run"] = "source"
            save_graph(case_dir, graph)


def _reopen_step(case_dir: str | os.PathLike, node_id: str, why: str) -> str:
    """Set a step the run closed back to open and keep what that overrides
    (who closed it, with what note) in its rationale: the state's own note
    is cleared by the reopening. One save for both; the earlier note is cut,
    at a word, to what the report prints of a rationale (400: the render
    bound). Returns the rationale's tail."""
    from core.claim_graph import _LOCK, apply_response_state, get_node, save_graph
    with _LOCK:
        graph = load_graph(case_dir)
        node = get_node(graph, node_id)
        if not node:
            return ""
        base = str(node.get("reasoning") or "").split(_REOPENED, 1)[0].split(" (extended with ", 1)[0]
        tail = f"{_REOPENED}{why}; closed earlier by {str(node.get('state_changed_by') or 'atlas')[:40]}"
        note = " ".join(str(node.get("state_note") or "").split())[:120]
        room = 400 - len(base) - len(tail) - 2
        if len(note) > room:
            note = note[:max(room, 0)].rpartition(" ")[0]
        tail += f": {note}" if note else ""
        node["reasoning"] = (base + tail)[:800]
        apply_response_state(node, "open", actor="atlas", run="source")
        save_graph(case_dir, graph)
    return tail


def derive_next_steps(case_dir: str | os.PathLike, language: str = "en") -> dict[str, Any]:
    """Record the next investigative steps at report time, from sources
    that carry a state: the request parts still open (one row per request,
    the parts as its objects), the ledger's unexamined units of value (one
    row per unit) and the work order's due reads (one row per target), at
    most a few in all, in either frame. A step whose source has since
    ended (read, answered, dropped, gone from its store) is marked done
    with the source's own end as its note. A source that is not examined
    is open, also when it stopped being owed: a blocked unit, a unit a
    call only listed, a planned read that failed or whose parser reports
    nothing it processed, so its step stays open as Evidence Gaps names it. A step the run closed (this
    pass or the model) whose source is open is set back to open, with what
    that overrides in its rationale, unless an open row of the same step
    already stands; one whose source ended is marked as checked against
    it, its actor and note kept. A person's close stands. A source that
    cannot be read closes, reopens and marks nothing."""
    from core.claim_graph import add_recommendation, set_recommendation_state
    # The class steps follow the beliefs as they stand when a report reads
    # the plan; whatever happens there, the next steps are still derived.
    _fresh_plan(case_dir)
    recorded, folded, closed, reopened = [], [], [], []
    try:
        from core.investigation_tasks import load_tasks
        from core.request_parts import open_parts
        every = [t for t in ((load_tasks(case_dir) or {}).get("tasks") or []) if isinstance(t, dict)]
        tasks = [t for t in every if t.get("status") != "dropped"]
    except Exception:  # noqa: BLE001
        every, tasks = [], []
    # A dropped request has no open parts: its row closes, with its own note.
    open_by_task = {str(t.get("id")): (open_parts(t) if t.get("status") != "dropped" else []) for t in every}
    dropped = {str(t.get("id")) for t in every if t.get("status") == "dropped"}
    units: list[str] | None
    ledger_units: dict[str, dict[str, Any]] = {}
    try:
        from core.coverage_ledger import _is_high_value_name, load_ledger, open_units
        from pathlib import Path as _P
        units = [str(u.get("path")) for u in open_units(case_dir, limit=1_000_000)
                 if _is_high_value_name(_P(str(u.get("path"))).name)]
        ledger_units = {str(u.get("path")): u for u in (load_ledger(case_dir).get("units") or {}).values()
                        if isinstance(u, dict) and u.get("path") and u.get("kind") != "derived"}
    except Exception:  # noqa: BLE001 - an unreadable ledger says nothing about its units
        units = None
    try:
        gaps = [(nid, n) for nid, n in (load_graph(case_dir).get("nodes") or {}).items()
                if isinstance(n, dict) and n.get("kind") == "recommendation" and n.get("source") == "gap"
                and n.get("status") not in ("superseded", "withdrawn")]
    except Exception:  # noqa: BLE001
        gaps = []

    def action_of(n: dict[str, Any]) -> str:
        return str(n.get("verb") or n.get("statement") or "")
    reads = _due_reads(case_dir, language, {action_of(n) for _nid, n in gaps})
    due, others = reads if reads is not None else (None, {})

    def source(n: dict[str, Any]) -> tuple[bool | None, str, str]:
        """(open, why, request id) of a step's source: None when it cannot
        be read or the row is none of these."""
        base = str(n.get("reasoning") or "").split(_REOPENED, 1)[0]
        if _GAP_DUE_RE.search(base):
            # Keyed by the action: the items on one target share one row,
            # which stays open while any of them is due or still owed.
            if due is None:
                return None, "", ""
            if action_of(n) in due:
                return True, "the planned read is still due", ""
            return (*others.get(action_of(n), (False, "no planned read of this target is in the work order")), "")
        m = _GAP_UNIT_RE.search(base)
        if m:
            if units is None:
                return None, "", ""
            if m.group(1) in units:
                return True, "the unit is still unexamined", ""
            if m.group(1) in ledger_units:
                return (*_unit_end(ledger_units[m.group(1)]), "")
            # The loader gives an empty ledger for an unreadable one: a unit
            # is known gone only when the ledger names other units.
            return (False, "the unit is no longer in the coverage ledger", "") if ledger_units else (None, "", "")
        m = _GAP_TASK_RE.search(base)
        if m and m.group(1) in open_by_task:
            tid = m.group(1)
            if open_by_task[tid]:
                return True, "the request has open parts", tid
            return False, ("the request was dropped" if tid in dropped
                           else "the request's parts were answered afterwards"), tid
        return None, "", ""

    kept: dict[str, str] = {}      # request id -> the reopening its open row records
    try:
        open_fps = {n.get("fingerprint") for _nid, n in gaps if n.get("response_state") == "open"}
        for nid, n in gaps:
            state = n.get("response_state")
            is_open, why, tid = source(n)
            if state == "open" and is_open is False:
                set_recommendation_state(case_dir, nid, "done", actor="atlas", note=why, run="source")
                closed.append(nid)
            elif state == "open" and tid:
                kept.setdefault(tid, _reopen_tail(n.get("reasoning")))
            elif state != "done" or is_open is None or not _run_close(n):
                continue                # a person's close stands; an unread source changes nothing
            elif not is_open:
                if n.get("state_by_run") != "source":
                    # The model's close, or one stored before the mark, on a
                    # source that ended: checked now, so the report counts it.
                    _mark_checked(case_dir, nid)
            elif n.get("fingerprint") not in open_fps:
                # A closed row beside an open row of the same step stays
                # closed (one row prints, not two).
                # That open twin's parts follow a fold only when a
                # part is new to the closed row (add_recommendation folds
                # into the first match); give the fold the open row first if
                # a graph with such twins must track answered parts.
                tail = _reopen_step(case_dir, nid, why)
                open_fps.add(n.get("fingerprint"))
                reopened.append(nid)
                if tid:
                    kept[tid] = tail
    except Exception:  # noqa: BLE001
        pass
    budget = MAX_NEXT_STEPS
    for t in tasks:
        parts = open_by_task.get(str(t.get("id"))) or []
        if not parts or budget <= 0:
            continue
        # The request's start stays a plain [:60]: it is in the row's exact
        # fingerprint, and a changed verb would open a second row beside the
        # one a resumed case holds. The parts are rebuilt every sync.
        verb = _tx("open_parts", language, request=" ".join(str(t.get("text") or "").split())[:60])
        objects = [_clip(p.get("text"), 80) for p in parts]
        # An exact fold on the request; the objects are rebuilt from the
        # parts still open, so an answered part leaves the row, and a
        # rebuilt rationale keeps the reopening it recorded.
        r = add_recommendation(
            case_dir, action=action_text(verb, objects, language), phase="investigate", scope="estate",
            urgency="soon", source="gap",
            rationale=f"request {t.get('id')} has open parts at report time" + kept.get(str(t.get("id")), ""),
            indicators=objects, fingerprint_action=verb, fold_exact=True, replace_objects=True, language=language)
        if r.get("success"):
            (folded if r.get("duplicate") else recorded).append(r["node_id"])
            budget -= 1
    # A row is made for an unseen unit only, so a unit already
    # blocked or only listed at the first report has none (Evidence Gaps and
    # the evidence table name it); widen `units` when that row is wanted.
    for unit in units or []:
        if budget <= 0:
            break
        verb = _tx("examine", language, unit=unit)
        # The unit's host by the ledger's pairing (coverage_ledger), so the
        # host's report lists the step; an unresolved unit keeps its row
        # (the scope is part of the fingerprint).
        try:
            from core.evidence_links import host_for_image, resolve_host_label
            unit_host = resolve_host_label(case_dir, host_for_image(unit, case_dir))
        except Exception:  # noqa: BLE001
            unit_host = ""
        r = add_recommendation(
            case_dir, action=verb, phase="investigate", scope="host", urgency="soon", source="gap",
            rationale=f"unit {unit} is unexamined at report time", hosts=[unit_host] if unit_host else None,
            fingerprint_action=verb, fold_exact=True)
        if r.get("success"):
            (folded if r.get("duplicate") else recorded).append(r["node_id"])
            budget -= 1
    if due:
        from core.evidence_links import resolve_host_label
        from core.work_order import _norm_path
        unit_paths = {_norm_path(u) for u in units or []}
        for verb, items in due.items():
            if budget <= 0:
                break
            target = items[0].get("target") or {}
            if not target.get("inner_path") and _norm_path(target.get("path") or "") in unit_paths:
                continue                # the unit's own row says it
            host = resolve_host_label(case_dir, str(target.get("host") or ""))
            why = " ".join(str(items[0].get("why") or "").split())[:160]
            r = add_recommendation(
                case_dir, action=verb, phase="investigate", scope="host" if host else "estate",
                urgency="soon", source="gap",
                rationale=(f"work item #{items[0].get('call_id')} is due at report time"
                           + (f" (and {len(items) - 1} more on this target)" if len(items) > 1 else "")
                           + (f": {why}" if why else "")),
                hosts=[host] if host else None, fingerprint_action=verb, fold_exact=True)
            if r.get("success"):
                (folded if r.get("duplicate") else recorded).append(r["node_id"])
                budget -= 1
    return {"recorded": recorded, "folded": folded, "closed": closed, "reopened": reopened}


# ── coverage: findings that should have a response step ──────────────────

def coverage_warning(case_dir: str | os.PathLike | None) -> str:
    """The pre-report advisory on what the plan does not act on, read from
    the plan as the beliefs stand now. A CONFIRMED or LIKELY current belief
    is named with its actionable attacker-side values that no step holds
    (_value_gaps), and asked for the one step that acts on each, or none. A
    belief with no such value whose techniques or wording describe initial
    access, persistence, credential access, command and control or
    exfiltration is named when no step (open, done or dismissed by a
    person) rests on it, with what to do, which is never to invent
    objects."""
    if not case_dir:
        return ""
    _fresh_plan(case_dir)
    try:
        from core.claim_graph import PLAN_ACTOR
        from core.indicators import _INDICATOR_CLASSES, _INDICATOR_TACTICS, _tactics_of
        from core.ir_playbook import classify
        graph = load_graph(case_dir)
    except Exception:  # noqa: BLE001
        return ""
    nodes = graph.get("nodes") or {}
    try:
        gaps, valued = _value_gaps(case_dir, graph)
    except Exception:  # noqa: BLE001 - no catalog: the basis rule alone
        gaps, valued = {}, set()
    covered: set[str] = set()
    for n in nodes.values():
        if isinstance(n, dict) and n.get("kind") == "recommendation" \
                and n.get("status") not in ("superseded", "withdrawn") \
                and not (n.get("response_state") == "dismissed" and n.get("state_changed_by") == PLAN_ACTOR):
            covered |= set(n.get("basis_ids") or [])
    missing: list[str] = []
    for nid, n in _current_beliefs(graph).items():
        if nid in valued or nid in covered:
            continue
        text = " ".join(str(n.get(k) or "") for k in ("statement", "reasoning"))
        tactics = _tactics_of(techniques_in(text))
        if tactics & _INDICATOR_TACTICS or set(classify(str(n.get("statement") or ""), asserted=True)) & _INDICATOR_CLASSES:
            missing.append(nid)
    parts: list[str] = []
    if gaps:
        named = [f"{nid}: {_named(values, shown=4)}" for nid, values in gaps.items()]
        parts.append(
            "Attacker-side values no response step acts on: " + "; ".join(named[:MAX_PLAN_NAMED])
            + (f"; and {len(named) - MAX_PLAN_NAMED} more findings" if len(named) > MAX_PLAN_NAMED else "")
            + ". For each value the responder must act on, record that step with "
            + _ONE_STEP.format(basis="that finding's id") + "; for a value no step is owed, record nothing. "
            "The other steps of the plan (claim.list_recommendations) are derived from the findings and kept "
            "current: restate none of them.")
    if missing:
        parts.append(
            f"Findings without a response step resting on them: {', '.join(missing[:MAX_PLAN_NAMED])}"
            + (f" and {len(missing) - MAX_PLAN_NAMED} more" if len(missing) > MAX_PLAN_NAMED else "")
            + ". Type the indicators the claim's cited output shows (claim.add_indicators), or record "
            "the step without objects with claim.record_recommendation; it is then marked to be scoped.")
    return " ".join(parts)



# ── examinations: the follow-ups the findings open ────────────────────────
#
# Typed rows that name something a third party holds records of: a mail
# provider, a registrar or site operator, an internet or hosting provider,
# the service an account lives on, the maker or seller of a device, a cloud
# provider. From prose only what extraction reads unambiguously: mail
# addresses, URLs and public addresses.
_IDENTITY_TYPES = frozenset({"email", "domain", "url", "ip", "account", "serial", "cloud_resource"})
MAX_FOLLOWUPS_NAMED = 5


def _names_identity(node: dict[str, Any]) -> bool:
    from core.entities import extract
    from core.indicators import is_private_ip, rows_of
    for row in rows_of(node):
        kind, value = str(row.get("type") or ""), str(row.get("value") or "")
        if value and kind in _IDENTITY_TYPES and not (kind == "ip" and is_private_ip(value)):
            return True
    return any(e.startswith(("email:", "url:")) or (e.startswith("ip:") and not is_private_ip(e[3:]))
               for e in extract(str(node.get("statement") or "")))


def followup_warning(case_dir: str | os.PathLike | None) -> str:
    """The pre-report advisory on an examination: when no investigative or
    escalation step rests on a current CONFIRMED or LIKELY belief, the
    beliefs that name an identity a third party holds records of are
    listed, and the model is asked for the follow-ups they open. A
    hardening lesson is no answer to it."""
    try:
        from core.case_config import is_examination
        if not is_examination(case_dir):
            return ""
        _fresh_plan(case_dir)
        nodes = load_graph(case_dir).get("nodes") or {}
    except Exception:  # noqa: BLE001 — advisory only
        return ""
    current = {
        nid: n for nid, n in nodes.items()
        if isinstance(n, dict) and n.get("kind") in ("claim", "conclusion")
        and n.get("status") not in ("superseded", "withdrawn")
        and str(n.get("confidence") or "").upper() in ("CONFIRMED", "LIKELY")
    }
    for n in nodes.values():
        if isinstance(n, dict) and n.get("kind") == "recommendation" \
                and n.get("status") not in ("superseded", "withdrawn") \
                and n.get("response_state") in ("open", "done") \
                and n.get("phase") in ("investigate", "escalate") \
                and set(n.get("basis_ids") or []) & current.keys():
            return ""
    named = [nid for nid, n in sorted(current.items(),
                                      key=lambda kv: str(kv[1].get("confidence")).upper() != "CONFIRMED")
             if _names_identity(n)]
    if not named:
        return ""
    return (f"This examination's findings name accounts, addresses or devices a third party holds "
            f"records of ({', '.join(named[:MAX_FOLLOWUPS_NAMED])}"
            + (f" and {len(named) - MAX_FOLLOWUPS_NAMED} more" if len(named) > MAX_FOLLOWUPS_NAMED else "")
            + "), and no investigative follow-up rests on any finding. Record the follow-ups they "
            "open with claim.record_recommendation (phase investigate or escalate, basis_ids = the "
            "claim id): whom to identify, which provider or operator to ask for records, what to "
            "preserve. Hardening lessons come after them.")


def basis_lost_warning(case_dir: str | os.PathLike | None) -> str:
    """The pre-report advisory for open steps whose every basis was
    withdrawn or superseded without a successor: each is named with the way
    out. Never a blocker."""
    if not case_dir:
        return ""
    _fresh_plan(case_dir)
    try:
        rows = [r for r in build_catalog(case_dir).get("recommendations") or []
                if r.get("basis_lost") and r.get("state") == "open"]
    except Exception:  # noqa: BLE001
        return ""
    if not rows:
        return ""
    return (f"{len(rows)} open recommendation(s) rest only on withdrawn findings: "
            + ", ".join(r["id"] for r in rows[:8])
            + ". Dismiss each that no longer applies with claim.update_recommendation "
            "(state dismissed, with a note), or record it again on a current belief; the "
            "report lists them apart, under a review-before-acting heading.")
