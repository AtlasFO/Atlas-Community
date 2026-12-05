"""MCP tools for the Investigation Claim Graph (epistemic state).

Namespace: claim.*
The LLM investigates with existing forensic tools; these tools promote and
structure conclusions for auditability. They do not replace investigation.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from core.tool_server import ToolServer

mcp = ToolServer("claim")


def _case_dir_or_error(case_dir: str = "") -> tuple[Optional[str], Optional[dict]]:
    from core.claim_graph import resolve_case_dir
    cd = resolve_case_dir(case_dir or None)
    if not cd:
        return None, {
            "success": False,
            "error": (
                "No case directory resolved. Start the execution log "
                "(misc.start_execution_log) or pass case_dir=."
            ),
        }
    return cd, None


def _parse_evidence(evidence_json: str = "") -> list[dict] | None:
    if not (evidence_json or "").strip():
        return None
    try:
        data = json.loads(evidence_json)
    except json.JSONDecodeError as e:
        raise ValueError(f"evidence_json must be JSON array: {e}") from e
    if not isinstance(data, list):
        raise ValueError("evidence_json must be a JSON array of objects")
    return data


@mcp.tool()
def add_observation(
    statement: str,
    evidence_json: str = "",
    confidence: str = "CONFIRMED",
    host: str = "",
    reasoning: str = "",
    case_dir: str = "",
    attrs_json: str = "",
) -> dict:
    """
    Record a single-source Observation on the claim graph (low interpretation).

    evidence_json: JSON array of {artifact, locator, call_id?} objects.
    attrs_json: optional JSON object of structured attrs (e.g. auth event_class).
    Does not replace forensic investigation — structures what you observed.
    """
    from core.claim_graph import add_observation as _add

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    try:
        evidence = _parse_evidence(evidence_json)
    except ValueError as e:
        return {"success": False, "error": str(e)}
    attrs = None
    if (attrs_json or "").strip():
        try:
            attrs = json.loads(attrs_json)
        except json.JSONDecodeError as e:
            return {"success": False, "error": f"attrs_json must be JSON object: {e}"}
        if not isinstance(attrs, dict):
            return {"success": False, "error": "attrs_json must be a JSON object"}
    return _add(
        cd, statement,
        confidence=confidence, evidence=evidence, host=host, reasoning=reasoning,
        attrs=attrs,
    )


@mcp.tool()
def add_claim(
    statement: str,
    confidence: str = "LIKELY",
    observation_ids: str = "",
    evidence_json: str = "",
    host: str = "",
    scope: str = "host",
    reasoning: str = "",
    gaps: str = "",
    temporal_qualifier: str = "",
    case_dir: str = "",
) -> dict:
    """
    Record a Claim derived from observations/evidence.

    observation_ids: comma-separated observation node IDs (e.g. O0001,O0002).
    gaps: semicolon-separated evidence gaps.
    temporal_qualifier: required later for first/earliest claims
      (e.g. "first successful authentication", "first interactive session").
    scope: host | estate — host reports must use host.
    """
    from core.claim_graph import add_claim as _add

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    try:
        evidence = _parse_evidence(evidence_json)
    except ValueError as e:
        return {"success": False, "error": str(e)}
    # A claim that says nothing a standing belief does not already say is
    # not recorded twice: the tool answers with that belief's id instead.
    try:
        from core.claim_graph import load_graph
        from tools.misc import restated_belief
        same = restated_belief(load_graph(cd).get("nodes") or {}, statement, host)
    except Exception:  # noqa: BLE001 - the check is an aid; the claim is still recorded
        same = None
    if same is not None:
        sid = str(same.get("id"))
        return {"success": True, "node_id": sid, "restates": sid,
                "existing_statement": str(same.get("statement") or "")[:200],
                "note": (f"restates {sid}; nothing was recorded. Use {sid} where you meant to "
                         f"use this claim: link it to a task part or cite it. Record a new "
                         f"claim only for something it does not say.")}
    oids = [x.strip() for x in observation_ids.split(",") if x.strip()]
    gap_list = [x.strip() for x in gaps.split(";") if x.strip()]
    return _with_same_object(cd, _add(
        cd, statement,
        confidence=confidence,
        observation_ids=oids or None,
        evidence=evidence,
        host=host,
        scope=scope,
        reasoning=reasoning,
        gaps=gap_list or None,
        temporal_qualifier=temporal_qualifier or None,
    ))


def _with_frame_note(cd: str, res: dict, tool: str) -> dict:
    """A write that switched a neutral brief's frame to incident says so
    on its own result, once (core.indicators.announce_evidence_frame)."""
    if isinstance(res, dict) and res.get("success"):
        from core.indicators import announce_evidence_frame
        note = announce_evidence_frame(cd, tool)
        if note:
            res["frame_note"] = note
    return res


def _with_same_object(cd: str, res: dict) -> dict:
    """A created claim or conclusion carries the record reply's same-object
    rows (core.same_object.record_note), as record_finding's does."""
    if isinstance(res, dict) and res.get("success") and res.get("node_id") and not res.get("restates"):
        try:
            from core.same_object import record_note
            note = record_note(cd, str(res["node_id"]))
            if note:
                res["same_object"] = note
        except Exception:  # noqa: BLE001 - the record stands without the note
            pass
    return res


@mcp.tool()
def add_hypothesis(
    statement: str,
    claim_ids: str = "",
    confidence: str = "SUSPECTED",
    host: str = "",
    reasoning: str = "",
    gaps: str = "",
    case_dir: str = "",
) -> dict:
    """Record a competing Hypothesis linked to one or more claims."""
    from core.claim_graph import add_hypothesis as _add

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    cids = [x.strip() for x in claim_ids.split(",") if x.strip()]
    gap_list = [x.strip() for x in gaps.split(";") if x.strip()]
    return _add(
        cd, statement,
        claim_ids=cids or None,
        confidence=confidence,
        host=host,
        reasoning=reasoning,
        gaps=gap_list or None,
    )


@mcp.tool()
def add_conflict(
    statement: str,
    claim_ids: str,
    possible_explanations: str = "",
    evidence_still_required: str = "",
    confidence: str = "SUSPECTED",
    host: str = "",
    reasoning: str = "",
    case_dir: str = "",
) -> dict:
    """
    Record a Conflict Finding when claims or runs disagree.

    Never silently overwrites either claim. claim_ids: comma-separated, min 2.
    possible_explanations / evidence_still_required: semicolon-separated.
    Open conflicts must appear in the main report body.
    """
    from core.claim_graph import add_conflict as _add

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    cids = [x.strip() for x in claim_ids.split(",") if x.strip()]
    explanations = [
        x.strip() for x in possible_explanations.split(";") if x.strip()
    ]
    required = [
        x.strip() for x in evidence_still_required.split(";") if x.strip()
    ]
    return _add(
        cd, statement,
        claim_ids=cids,
        possible_explanations=explanations or None,
        evidence_still_required=required or None,
        confidence=confidence,
        host=host,
        reasoning=reasoning,
    )


@mcp.tool()
def promote_conclusion(
    basis_ids: str = "",
    statement: str = "",
    confidence: str = "",
    reasoning: str = "",
    gaps: str = "",
    supersedes: str = "",
    claim_id: str = "",
    case_dir: str = "",
) -> dict:
    """Record a conclusion: one statement resting on recorded claims.

    `basis_ids`: the claim or conclusion ids it rests on, comma-separated (C0004,C0009).
    `statement`: what happened, as a plain assertion without a tier word (likely, confirmed, suspected): the tier
    goes in `confidence`, and the record may be capped below it. Every file, address, hash, URL, domain, account,
    host and time it names must appear in a basis claim. Empty, with one basis, keeps that claim's words.
    `confidence`: the tier you judge the statement at. It is recorded no higher than the weakest basis's tier,
    and the result names the recorded tier. Grade here, not with a tier word (likely, confirmed) in the statement.
    `supersedes`: the conclusion this one replaces; revise a conclusion this way.
    """
    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    gap_list = [x.strip() for x in gaps.split(";") if x.strip()]
    from core.conclusion_door import door_on, promote
    if door_on():
        from core.execution_log import log
        # A revision carries the old conclusion's typed rows to the new one.
        return _with_frame_note(cd, _with_same_object(cd, promote(
            cd, basis_ids=basis_ids, statement=statement, confidence=confidence,
            reasoning=reasoning, gaps=gap_list or None, supersedes=supersedes,
            claim_id=claim_id, log=log)), "claim.promote_conclusion")
    from core.claim_graph import promote_conclusion as _promo
    return _with_same_object(cd, _promo(
        cd, claim_id or (basis_ids.split(",")[0].strip() if basis_ids else ""),
        statement=statement or None,
        confidence=confidence or None,
        reasoning=reasoning,
        gaps=gap_list or None,
    ))


@mcp.tool()
def supersede(
    old_id: str,
    new_id: str = "",
    reason: str = "",
    case_dir: str = "",
) -> dict:
    """Retire a belief. History kept; nothing is deleted.

    `old_id`: the node being retired (C0004). `new_id`: the node that
    replaces it (C0009) - the corrected or sharper claim recorded first,
    the id `record_finding` returned as `claim_id`. `new_id` hands this
    belief's typed indicators, question links and dependants to the newer:
    use it only for a corrected or sharper version. A belief a newer one
    shows wrong is withdrawn: no new_id, a reason naming the newer
    ("shown wrong by C0009: ..."; a new_id that reason names is dropped,
    and the belief is withdrawn). Leave `new_id` empty to
    withdraw the belief with no replacement: a claim the evidence cannot
    support. `reason` is then required (what was withdrawn and why). A
    retired claim no longer counts for any report gate; its trace entry
    remains for audit.
    `old_id` may also be the call id of a refused record_finding that the
    open work lists ("call 182"): with no new_id and a reason it withdraws
    that refused finding; the report states it as refused and withdrawn,
    with the reason. It may also be a disposition's call id: withdrawn
    with a reason, its values are ruled on no more.
    A recommendation is never superseded: close it with update_recommendation
    (state done, with a note for a mandatory escalation).
    """
    from core.claim_graph import supersede as _sup

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    # A reason in the withdrawal's own form (core.claim_graph.withdraw_exit)
    # that names new_id as the belief showing old_id wrong asks for the
    # withdrawal: handed to its refuter, the refuted belief would pass it
    # its typed rows and question links. Read only as that form opens a
    # reason; a refutation worded otherwise with a new_id is a revision.
    dropped = ""
    if new_id and new_id != old_id and _names_refuter(reason, new_id):
        dropped, new_id = new_id, ""
    withdrawn = _withdraw_refused(old_id, new_id, reason, cd)
    if withdrawn is not None and not withdrawn.get("success"):
        return withdrawn
    if dropped and withdrawn is not None and "withdrawn_disposition" in withdrawn:
        withdrawn["new_id_dropped"] = _DISPOSITION_DROP.format(cid=withdrawn["withdrawn_disposition"], new_id=dropped)
    # The tier gate reads only a reason the call would store: a call the
    # graph refuses gets that refusal first, so one corrected call clears it.
    tier_refusal, tier_warning = (_reason_tier(cd, old_id, reason)
                                  if withdrawn is not None or _sup_stores(cd, old_id, new_id, reason)
                                  else (None, ""))
    if withdrawn is not None:
        return tier_refusal or _warned(withdrawn, tier_warning)
    from core.conclusion_door import door_on
    if door_on() and new_id and new_id != old_id:
        # A conclusion changes only through the door.
        from core.claim_graph import get_node, load_graph
        nodes = load_graph(cd)
        old_n, new_n = get_node(nodes, old_id) or {}, get_node(nodes, new_id) or {}
        if old_n.get("kind") == "conclusion":
            return {"success": False, "gate": "conclusion_door",
                    "error": (f"{old_id} is a conclusion: revise it with claim.promote_conclusion("
                              f"supersedes={old_id}, ...), or withdraw it with claim.supersede("
                              f"old_id={old_id}, reason=...).")}
        if new_n.get("kind") == "conclusion" and old_id in (new_n.get("basis_ids") or []):
            return {"success": False, "gate": "conclusion_door",
                    "error": f"{new_id} rests on {old_id}: a conclusion does not replace its own basis."}
    if tier_refusal:
        return tier_refusal
    keyed = False
    if new_id and new_id != old_id:
        refused, keyed = _point_key_refusal(cd, old_id, new_id)
        if refused is not None:
            return refused
    out = _warned(_sup(cd, old_id, new_id, reason=reason, named_only=keyed), tier_warning)
    if dropped and out.get("success"):
        out["new_id_dropped"] = (f"{old_id} withdrawn, not handed to {dropped}: the reason says {dropped} "
                                 f"shows it wrong, so nothing it carried passes to {dropped}")
    if out.get("success"):
        try:
            from core.execution_log import log as _elog
            from core.work_order import point_after_supersede
            left = point_after_supersede(_elog, cd, old_id)
            if left:
                out["review_point"] = left
        except Exception:  # noqa: BLE001 - the supersede stands without the line
            pass
    return _with_frame_note(cd, out, "claim.supersede")


def _point_key_refusal(cd: str, old_id: str, new_id: str) -> tuple[dict | None, bool]:
    """(refusal, keyed) for a hand revision of a claim an open review point
    asks to reword (core.work_order.wording_point_of): ``new_id``'s
    statement must pass the evidence key record_finding's replacement
    passes (tools._gates.supersedes_target.point_key, over the point's own
    calls and ``new_id``'s own calls cited before the review raised the
    point: a standing claim the review could have read is judged on its
    reads too), else the refused finding would hand the claim's rows and
    question links to a record the review never read; refused with where
    the point stands and the withdrawal (misc.wording_exits). ``keyed``: the revision passed (its rows are
    carried only where it names them). (None, False) with no such point."""
    try:
        from core.claim_graph import get_node, load_graph
        from core.execution_log import log as _elog
        from core.work_order import wording_point_of
        point = wording_point_of(_elog, cd, old_id)
        if point is None:
            return None, False
        new = get_node(load_graph(cd), new_id) or {}
        if new.get("kind", "claim") != "claim":
            return None, False
        from tools._gates.supersedes_target import point_key
        key = point_key(_elog, point, str(new.get("statement") or ""), host=str(new.get("host") or ""),
                        also=new_id)
    except Exception:  # noqa: BLE001 - no point to judge by
        return None, False
    if key["ok"]:
        return None, True
    from tools.misc import wording_exits, wording_key_clause
    return ({"success": False, "gate": "review_point_key", "point_id": point["call_id"],
             "error": (f"review_point_key: {old_id} has an open reviewer correction (P{point['call_id']}) and "
                       f"{new_id} is no correction of it on its calls: {wording_key_clause(key)}. "
                       + wording_exits(key, old_id, new_id) + ".")}, False)


def _names_refuter(reason: str, new_id: str) -> bool:
    """The reason opens in withdraw_exit's form and names ``new_id``."""
    import re
    return bool(re.match(rf"\s*shown wrong by\s+{re.escape(str(new_id).strip())}\b", reason or "", re.I))


def _sup_stores(cd: str, old_id: str, new_id: str, reason: str) -> bool:
    """Whether core.claim_graph.supersede would retire ``old_id`` and store
    the reason: none of its refusals (unknown or retired old_id, a
    recommendation, an unknown new_id, a withdrawal reason under the floor)
    and not its "already superseded by new_id" no-op."""
    from core.claim_graph import MIN_WITHDRAW_REASON, get_node, load_graph
    graph = load_graph(cd)
    old = get_node(graph, old_id) or {}
    if not old or old.get("kind") == "recommendation" or old.get("status") in ("superseded", "withdrawn"):
        return False
    if new_id and new_id != old_id:
        return bool(get_node(graph, new_id))
    return len((reason or "").strip()) >= MIN_WITHDRAW_REASON


def _warned(result: dict, warning: str) -> dict:
    if warning and result.get("success"):
        result["reason_tier_warning"] = warning
    return result


def _reason_tier(cd: str, old_id: str, reason: str) -> tuple[dict | None, str]:
    """(refusal, warning) for a reason that names a belief at a tier above
    the one the graph holds for it (core.tier_words.beside); (None, "")
    otherwise. The reason is stored and printed as written and no reader
    checks it later, so the door does, after every other wrapper refusal:
    once per retired id, naming the stored tier to send instead. The next
    call for that id passes with the warning (the refusal is read from the
    trace), so a model that cannot reword never loops here."""
    from core.tier_words import BELIEF_ID_RE, beside
    if not BELIEF_ID_RE.search(reason or ""):
        return None, ""
    from core.claim_graph import load_graph
    from core.work_order import refusal_call_id
    nodes = load_graph(cd).get("nodes") or {}
    hits = beside(reason, {nid: str(n.get("confidence") or "") for nid, n in nodes.items() if isinstance(n, dict)})
    if not hits:
        return None, ""
    said = "; ".join(f"it names {cid} as {name}, the graph holds {cid} at {stored}" for cid, name, stored in hits)
    call = refusal_call_id(old_id)
    head = f"Retiring {str(old_id).strip() if call is None else f'call {call}'}: the reason is not stored"
    try:
        from core.execution_log import log
        entries = list(getattr(log, "_entries", None) or [])
    except Exception:  # noqa: BLE001
        entries = []
    # The refusal as the middleware keeps it on the refused call's entry.
    if any(e.get("type") == "tool_call" and e.get("success") is False
           and str(e.get("cmd") or "").endswith("claim_supersede")
           and str(e.get("stderr") or "").startswith(f"[reason_tier] {head}") for e in entries):
        return None, f"The reason is stored as written: {said}."
    return {"success": False, "gate": "reason_tier",
            "error": f"{head}: {said}. Send the call again with that tier in the reason, or with no tier."}, ""


def _withdraw_refused(old_id: str, new_id: str, reason: str, case_dir: str | None = None) -> dict | None:
    """The withdrawal of a refused finding named by its refusal's call id,
    or None when ``old_id`` names none (a claim id goes to the graph). The
    withdrawal is this call's trace entry: core.work_order.refused_findings
    reads the refusal's call id and the reason from this result, at the
    bound the graph keeps a withdrawal reason at. A reason is required, at
    the floor and by the measure of a claim's withdrawal
    (core.claim_graph.MIN_WITHDRAW_REASON): the report prints the refused
    text with it, and a label explains nothing there. A withdrawal that
    would lose what no gate objected to is refused first (_rest_refusal)."""
    from core.claim_graph import MIN_WITHDRAW_REASON, WITHDRAW_REASON_CHARS
    from core.work_order import refusal_call_id
    cid = refusal_call_id(old_id)
    if cid is None:
        return None
    try:
        from core.execution_log import log
        entry = log.index().by_call_id.get(int(cid))
    except Exception:  # noqa: BLE001
        entry = None
    from core.execution_log import is_disposition
    if is_disposition(entry):
        return _withdraw_disposition(int(cid), new_id, reason)
    if str(new_id or "").strip() or not isinstance(entry, dict) or not entry.get("refused_description"):
        return None
    kept = _rest_refusal(entry, case_dir)
    if kept:
        return kept
    said = str(reason or "").strip()
    if len(said) < MIN_WITHDRAW_REASON:
        return {"success": False, "gate": "withdraw_reason",
                "error": (f"Withdrawing the finding refused at call {cid} needs a reason of at least "
                          f"{MIN_WITHDRAW_REASON} characters: what it stated and why it is not recorded. "
                          "The report prints the refused text with this reason.")}
    return {"success": True, "withdrawn_refused_finding": int(cid), "reason": said[:WITHDRAW_REASON_CHARS]}


def _withdraw_disposition(cid: int, new_id: str, reason: str) -> dict:
    """The withdrawal of the disposition recorded at call ``cid``: its
    values are ruled on no more (core.execution_log.withdrawn_dispositions
    reads this call's result). A reason is required, at the floor of a
    claim's withdrawal; a disposition is withdrawn once; a new_id is
    dropped, since a disposition hands nothing on."""
    from core.claim_graph import MIN_WITHDRAW_REASON, WITHDRAW_REASON_CHARS
    from core.execution_log import log, withdrawn_dispositions
    with log._lock:
        entries = list(log._entries)
    done = withdrawn_dispositions(entries).get(cid)
    if done is not None:
        return {"success": False, "error": f"The disposition at call {cid} is already withdrawn by call {done[0]}."}
    said = str(reason or "").strip()
    if len(said) < MIN_WITHDRAW_REASON:
        return {"success": False, "gate": "withdraw_reason",
                "error": (f"Withdrawing the disposition at call {cid} needs a reason of at least "
                          f"{MIN_WITHDRAW_REASON} characters: what it ruled out and what shows that wrong.")}
    out = {"success": True, "withdrawn_disposition": cid, "reason": said[:WITHDRAW_REASON_CHARS]}
    if str(new_id or "").strip():
        out["new_id_dropped"] = _DISPOSITION_DROP.format(cid=cid, new_id=str(new_id).strip())
    return out


_DISPOSITION_DROP = "call {cid} withdrawn, nothing handed to {new_id}: a disposition carries nothing to hand on"


def _rest_refusal(entry: dict, case_dir: str | None) -> dict | None:
    """The refusal of a withdrawal that would lose what no gate objected
    to: the refused finding's rest (core.work_order.refused_findings) names
    something no later finding records. It hands the call that records the
    rest, with the refused call's cited ids, at the refused call's tier
    with CONFIRMED (or a tier the trace does not show) lowered to LIKELY:
    the rest is words no evaluation reviewed, and a review counts only for
    the words reviewed, so CONFIRMED is refused for it. The rest is handed
    whole, JSON-quoted (a newline forges no line): it is the analyst's own
    sentences, sent once per refusal, and a middle cut would be copied into
    the record and lose the names it cut. Once per refusal (a refusal is
    its text, named by its latest call): the same withdrawal sent again
    after it is accepted (read from the trace, as _reason_tier does), so a
    model whose rest is unsupported too never loops here."""
    from core.execution_log import log
    from core.indicators import _parsed_args
    from core.work_order import _same, refused_findings
    text = _same(str(entry.get("refused_description") or ""))
    r = next((x for x in refused_findings(log, case_dir)[0] if _same(x["description"]) == text), None)
    # A grounding refusal's unbacked value may sit in the rest: its way out
    # is the withdrawal its line gives.
    if not r or r.get("grounding") or not r.get("rest") or not r.get("missing"):
        return None
    head = f"Not withdrawn: call {r['call_id']} "
    if any(e.get("type") == "tool_call" and e.get("success") is False
           and str(e.get("cmd") or "").endswith("claim_supersede")
           and str(e.get("stderr") or "").startswith(f"[withdraw_rest] {head}")
           for e in list(getattr(log, "_entries", None) or [])):
        return None
    args, _keys = _parsed_args(entry)
    args = args if isinstance(args, dict) else {}
    ids = args.get("input_call_ids")
    cited = (f", input_call_ids={json.dumps(ids)}" if isinstance(ids, list) and ids
             and all(isinstance(i, int) for i in ids) else "")
    tier = str(args.get("confidence") or "").strip().upper()
    tier = tier if tier in {"LIKELY", "SUSPECTED", "UNCONFIRMED"} else "LIKELY"
    return {"success": False, "gate": "withdraw_rest",
            "error": (f"{head}holds what the cited calls show, not on the record yet: the sentences no gate "
                      f"objected to ({', '.join(r['missing'])}). A withdrawal loses them. Record them now: "
                      f"misc.record_finding(description={json.dumps(r['rest'], ensure_ascii=False)}, "
                      f"confidence={json.dumps(tier)}{cited}). If they are not supported either, send this "
                      "withdrawal again: it is then accepted.")}


def _iso(value) -> "datetime | None":
    raw = str(value or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def made_before_review(node: dict, entries: list[dict]) -> list:
    """The call ids of ``entries`` made before the review on ``node`` was
    raised (its invalidated_at, else updated_at): reads of the evidence as
    it was, not as it is now. A call with no time counts as made after."""
    since = _iso(node.get("invalidated_at")) or _iso(node.get("updated_at"))
    if since is None:
        return []
    return [e.get("call_id") for e in entries if (_iso(e.get("ts")) or since) < since]


_ZERO_KEYS = ("matched_rows", "returned_rows", "hit_count")


def _found_nothing(entry: dict) -> bool:
    """A call whose result says it matched or returned nothing."""
    meta = entry.get("result_meta") or {}
    return isinstance(meta, dict) and any(meta.get(k) == 0 for k in _ZERO_KEYS)


def _names_any(text: str, names) -> bool:
    low = (text or "").casefold().replace("\\", "/")
    for name in names:
        n = str(name or "").casefold().replace("\\", "/").rstrip("/")
        if not n:
            continue
        base = n.rsplit("/", 1)[-1]
        if n in low or (base and base in low):
            return True
    return False


def _revalidation_refusal(node: dict, call_ids: list[int], log=None, *,
                          case_dir: str = "") -> dict | None:
    """Why a re-validation is refused, or None. The cited calls must exist
    in the trace, be evidence with recorded output rather than the run's
    own words, have found something, not predate the review that
    questioned the belief, have read what changed when the review names
    it (an image a recount corrected: read by the rule the recount counts
    by, and a belief saying that image could not be read is contradicted by
    the read and superseded instead), and show what the belief names: an
    identifier (the citation test every finding is held to) and, when the
    belief names artifacts, one of them. A belief that names neither is
    held to the artifacts its own evidence refs name."""
    from core.entities import artifact_tokens
    from tools._gates import lineage_required
    from tools._gates.citation_support import citation_supports, evidence_calls, has_output
    from tools._gates.lineage_relevance import entry_text

    if log is None:
        from core.execution_log import log as _elog
        log = _elog
    claim_id = str(node.get("id") or "")

    def refuse(why: str, gate: str = "revalidation_citation", **extra) -> dict:
        return {"success": False, "gate": gate, "claim_id": claim_id,
                "error": f"{gate}: {why}", **extra}

    # The settling exits come from core.claim_graph (rerecord_call,
    # revised_exit, refuted_exit), the report gate's review issue names the
    # same, and supersedes_target applies a replacement only on the revised
    # side: a finding the read shows with a detail changed is recorded again
    # in its place, one the read shows wrong is withdrawn naming that read.
    from core.claim_graph import refuted_exit, rerecord_call, review_exits, revised_exit
    host = str(node.get("host") or "").strip()
    rerecord = rerecord_call(claim_id, host) if node.get("kind") == "claim" else ""

    if node.get("status") != "needs_review":
        return refuse(f"{claim_id} is {node.get('status')}; only a belief under review "
                      "(needs_review) is re-validated")
    if case_dir and node.get("kind") == "conclusion":
        # By structure, before any read is judged: a conclusion whose basis
        # is withdrawn, or reworded while it keeps the old words, would
        # return to the current beliefs resting on what the graph no longer
        # says. No re-read shows anything about that.
        from core.claim_graph import load_graph
        from core.conclusion_door import basis_moved, repromote_call
        moved, standing = basis_moved(node, load_graph(case_dir).get("nodes") or {})
        if moved:
            was = "; ".join(f"its basis {b} was withdrawn" if to == "withdrawn"
                            else f"it keeps the words of {b}, which {to} replaced with other words"
                            for b, to in moved)
            return refuse(f"{claim_id} is not settled by a re-read: {was}. Record it again from "
                          f"its current basis with {repromote_call(claim_id, standing)}, or "
                          f"withdraw it with claim.supersede(old_id={claim_id}, reason=...)",
                          gate="revalidation_basis", basis=[list(m) for m in moved])
    if not call_ids:
        return refuse("call_ids required: the _atlas_call_id values of the calls that "
                      "re-read the evidence the belief rests on")
    unknown = lineage_required.check_ids(log, call_ids)
    if unknown is not None:
        bad = unknown.get("unknown_cids") or []
        return refuse(f"call id(s) {', '.join(str(c) for c in bad) or '?'} are not in the "
                      "trace; call_ids names the calls that re-read the evidence, by their "
                      "_atlas_call_id", unknown_cids=bad)
    by_id = log.index().by_call_id
    cited = [by_id[c] for c in call_ids if c in by_id]
    # Checked before the output tests: a cited read of the image that failed
    # has no output, and its answer is the way to keep a limitation that holds.
    recounted = list((node.get("invalidated_by") or {}).get("recounted") or [])
    if recounted and case_dir:
        from core.coverage_ledger import CONTAINER_KIND, image_reads, read_hint
        read, failed = image_reads(case_dir, cited, recounted)
        if not read:
            listed = ", ".join(recounted[:4]) + (", ..." if len(recounted) > 4 else "")
            how = f"To read an image, {read_hint(CONTAINER_KIND)}."
            if failed:
                return refuse(f"the review was raised by a coverage correction of {listed}, "
                              "and the cited read of it failed, so the limitation may hold: "
                              "mark the image blocked naming the failure "
                              "(coverage.mark_blocked), then record the limitation again "
                              f"citing that failed call with {rerecord_call(claim_id, host)}, "
                              f"which replaces this finding. {how}",
                              recounted_paths=recounted[:8])
            return refuse(f"the review was raised by a coverage correction of {listed}; "
                          f"none of the cited calls read one of them. {how} Read one and "
                          "cite that call: its result names the way to settle this finding",
                          recounted_paths=recounted[:8])
        from core.coverage_ledger import states_unread
        text = " ".join([str(node.get("statement") or "")]
                        + [str(g) for g in node.get("gaps") or [] if g])
        if states_unread(case_dir, text, recounted):
            at = f"call {cited[-1].get('call_id')}" if cited else "call <the read>"
            return refuse("the cited call read an image this finding states could not be "
                          "read, so the coverage it states no longer holds: when what it "
                          "states of the image's contents still holds in part, "
                          f"{revised_exit(claim_id, host)}; when the read shows it wrong, "
                          f"{refuted_exit(claim_id, at)}",
                          recounted_paths=recounted[:8])
    evidence = [e for e in evidence_calls(cited) if has_output(e)]
    shown_ids = {e.get("call_id") for e in evidence}
    own = [c for c in call_ids if c not in shown_ids]
    if own:
        return refuse(f"call id(s) {', '.join(str(c) for c in own)} carry the run's own "
                      "words or left no output; cite the calls that read the evidence "
                      "(a query, a listing, a parse) after the change that raised the "
                      "review", call_ids=own)
    empty = [e.get("call_id") for e in evidence if _found_nothing(e)]
    if empty:
        # No rows hold no corrected version of the belief: the way is the
        # withdrawal, or a read of its own evidence when this one asked for
        # something else. No re-record.
        return refuse(f"call id(s) {', '.join(str(c) for c in empty)} found nothing (0 "
                      "rows or hits): a re-read that finds nothing does not show the "
                      "belief holds. When it asked for what the belief names, it shows the "
                      f"belief wrong: {refuted_exit(claim_id, f'call {empty[-1]}')}. When it "
                      "asked for something else, read the evidence the belief cites as it "
                      "is now", call_ids=empty)
    stale = made_before_review(node, evidence)
    if stale:
        return refuse(f"call id(s) {', '.join(str(c) for c in stale)} were made before "
                      f"the review was raised ({node.get('invalidated_at') or node.get('updated_at')}); "
                      "a re-validation cites a read of the evidence as it is now",
                      call_ids=stale)
    by = node.get("invalidated_by") or {}
    changed = list(by.get("added") or []) + list(by.get("changed") or [])
    if changed:
        texts = [entry_text(e, include_file=True) for e in evidence]
        if not any(_names_any(t, changed) for t in texts):
            listed = ", ".join(changed[:4]) + (", ..." if len(changed) > 4 else "")
            return refuse(f"the review was raised by evidence that was added or changed "
                          f"({listed}); none of the cited calls read it. Cite a call that "
                          "read one of those as it is now", changed_paths=changed[:8])
    statement = str(node.get("statement") or "")
    supports = citation_supports(statement, evidence,
                                 tool_calls=evidence_calls(list(log._entries)))
    from core.evidence_resolver import _claim_anchors
    from tools._gates.citation_support import claim_terms
    anchors = sorted(_claim_anchors({"statement": statement}, demanding=True))
    if supports is False:
        # What the belief names, as the row test reads it: its strong
        # entities, and the anchors beside them.
        names = sorted({e.split(":", 1)[1] for e in claim_terms(statement)["strong"]} | set(anchors))
        named = (" (" + ", ".join(names[:6]) + ")") if names else ""
        if rerecord:
            from tools._gates.citation_support import shows_items
            at = f"call {evidence[-1].get('call_id')}"
            items = shows_items(statement, evidence, host=host, case_dir=case_dir or None)
            if items:
                own = sorted(e.split(":", 1)[1] for e in claim_terms(statement, host=host)["strong"])
                return refuse("the cited output shows the identifiers the belief names ("
                              + ", ".join(own[:6]) + ") but not the belief as it stands (a time "
                              f"or another detail differs): {revised_exit(claim_id, host)}")
            if items is None:
                return refuse("the cited output does not show the belief as it stands" + named
                              + ". " + review_exits(claim_id, host, at))
            return refuse("the cited output shows nothing the belief names" + named +
                          f": when {at} read the evidence the belief rests on, it shows the "
                          f"belief wrong: {refuted_exit(claim_id, at)}. When it read something "
                          "else, read that evidence as it is now first")
        return refuse("the cited output shows nothing the belief names" + named +
                      ": the evidence as it is now does not carry the belief. Withdraw "
                      "or replace it with claim.supersede, or record the corrected "
                      "statement with misc.record_finding and supersede this one with it")
    wanted = sorted(artifact_tokens(statement))
    if not wanted and not anchors:
        wanted = sorted({t for ev in (node.get("evidence") or []) if isinstance(ev, dict)
                         for t in artifact_tokens(str(ev.get("artifact") or ""))})
        if not wanted:
            return refuse("the belief names no identifier and no artifact a re-read "
                          "could show, so a re-validation cannot be judged; record the "
                          "belief again with what it rests on " + (
                              f"with {rerecord}, which replaces it" if rerecord else
                              "(misc.record_finding) and supersede this one with it"))
    if wanted:
        texts = [entry_text(e, include_file=True) for e in evidence]
        if not any(_names_any(t, wanted) for t in texts):
            return refuse("the cited output names none of the artifacts the belief rests "
                          f"on ({', '.join(wanted[:6])}): a re-read of something else "
                          "does not show the belief holds. Read the artifact as it is now "
                          "and cite that call; when that read shows none of what the belief "
                          f"names, {refuted_exit(claim_id, 'call <that read>')}",
                          artifacts=wanted[:8])
    return None


@mcp.tool()
def revalidate(
    claim_id: str,
    call_ids: list[int],
    note: str = "",
    case_dir: str = "",
) -> dict:
    """A belief marked needs_review was re-checked and still holds, or a
    current claim an open review point asks to reword stands as worded.

    `claim_id`: the node (C0004, N0002).
    `call_ids`: the _atlas_call_id values of the calls that show it, held
    to the citation test (the cited output must show what it names). For
    a belief under review they re-read the evidence it rests on, made
    after the change that raised the review; they must have found
    something, must show an identifier and an artifact the belief names,
    and must have read the evidence that raised the review when it names
    any. For a claim a wording point names they are the calls whose rows
    show every identifier it states, a read made before the review
    included (no re-read is needed).
    `note`: what was compared, in a sentence; for a wording point, why the
    wording stands (at least 20 characters), and the point is then stated
    beside it, not owed, until the next reason.synthesize rules it.

    The belief returns to the current beliefs with the review
    kept as history; a conclusion, recommendation or dependent claim that
    went under review only through it returns once all its bases are
    current (`also_revalidated`), and a task reopened for it is answered
    again (`restored_tasks`). When the read shows the identifiers a finding
    names with a detail changed (a time, a count, a state), the finding is
    recorded again with what it shows (misc.record_finding with
    supersedes=<its id>), which replaces it and keeps its indicators and
    question links. When none of them is in the read, or other values stand
    in their place, the read shows it wrong: withdraw it with `supersede`
    (no new_id, the reason naming that read), then record what the read
    shows, when it is a finding, without supersedes=.
    """
    from core.claim_graph import get_node, load_graph
    from core.claim_graph import revalidate as _reval

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    ids: list[int] = []
    for c in call_ids or []:
        try:
            ids.append(int(c))
        except (TypeError, ValueError):
            continue
    node = get_node(load_graph(cd), claim_id)
    if not node:
        return {"success": False, "error": f"unknown claim_id: {claim_id}"}
    if node.get("status") != "needs_review":
        from core.execution_log import log as _plog
        from core.work_order import wording_point_of
        point = wording_point_of(_plog, cd, str(node.get("id") or claim_id))
        if point is not None:
            return _decline_point(node, point, ids, note, _plog, cd)
    refusal = _revalidation_refusal(node, ids, case_dir=cd)
    if refusal is not None:
        return refusal
    import os
    from core.execution_log import log as _elog
    trace = os.path.basename(str(getattr(_elog, "_path", "") or ""))
    return _reval(cd, claim_id, call_ids=ids, note=note, trace=trace)


def decline_refusal(node: dict, ids: list[int], log) -> str:
    """Why the decline (_decline_point) refuses to keep claim ``node`` as
    worded on calls ``ids``, its note aside; "" when they show it: the
    calls are in the trace, are evidence with output, support the
    statement and hold every identifier it asserts in their rows. Any call
    of the trace counts, one made before the review too."""
    from core.claim_graph import rerecord_call
    from tools._gates import lineage_required
    from tools._gates.citation_support import citation_supports, evidence_calls, has_output, unshown_items
    cid = str(node.get("id") or "")
    statement, host = str(node.get("statement") or ""), str(node.get("host") or "")
    if not ids:
        return f"call_ids required: the calls whose rows show {cid} as worded"
    unknown = lineage_required.check_ids(log, ids)
    if unknown is not None:
        return f"call id(s) {', '.join(str(c) for c in unknown.get('unknown_cids') or []) or '?'} are not in the trace"
    by = log.index().by_call_id
    cited = [by[c] for c in ids if c in by]
    shown = [e for e in evidence_calls(cited) if has_output(e) and e.get("success") is not False]
    if not shown:
        return (f"calls {', '.join(str(c) for c in ids)} are no evidence with output (the run's own words, "
                "a lookup, or a call that printed nothing); cite the reads that show it")
    if citation_supports(statement, shown, tool_calls=shown, host=host) is False:
        return f"calls {', '.join(str(c) for c in ids)} do not show {cid}"
    missing = unshown_items(statement, shown, host=host)
    if missing:
        return (f"{cid} states {', '.join(v.partition(':')[2] for v in missing[:6])}, which no row of "
                f"calls {', '.join(str(c) for c in ids)} holds: the correction stands. Record it again "
                f"without them ({rerecord_call(cid, host)})")
    return ""


def _decline_point(node: dict, point: dict, ids: list[int], note: str, log, cd: str) -> dict:
    """claim.revalidate on a current claim an open wording point names: the
    analyst keeps the wording against the reviewer's correction. Refused
    unless the calls are in the trace, are evidence with output, support
    the statement (citation_supports not False) and hold every identifier it
    asserts in their rows (citation_support.unshown_items: "it states more
    than its evidence" is code's to refuse when the surplus is an
    identifier), and the note gives a reason. Accepted, the point carries
    the decline (core.work_order.update_point): stated, not owed, the next
    review rules it. Limit: an overstated verb over shown identifiers
    passes; the review rules it."""
    from core.claim_graph import MIN_WITHDRAW_REASON
    from core import work_order as W
    cid, pid = str(node.get("id") or ""), point["call_id"]

    def refuse(why: str) -> dict:
        return {"success": False, "gate": "review_point_decline", "claim_id": cid, "point_id": pid,
                "error": f"review_point_decline: {why}"}
    why = decline_refusal(node, ids, log)
    if why:
        return refuse(why)
    if len((note or "").strip()) < MIN_WITHDRAW_REASON:
        return refuse(f"note required (at least {MIN_WITHDRAW_REASON} characters): why {cid} stands as worded")
    W.update_point(log, pid, ref={"declined": {"calls": ids, "note": " ".join(note.split())[:400]}})
    return {"success": True, "claim_id": cid, "point_id": pid, "declined": True,
            "note": (f"P{pid} declined: {cid} stands as worded on calls {', '.join(str(c) for c in ids)}; the report "
                     "states the correction beside your reason, nothing more is owed on it, and the next "
                     "reason.synthesize rules it")}


@mcp.tool()
def resolve_conflict(
    conflict_id: str,
    winning_claim_id: str,
    reason: str = "",
    case_dir: str = "",
) -> dict:
    """Resolve a conflict: winner stays active; losers are withdrawn, shown
    wrong by the winner; nothing they carried moves to it."""
    from core.claim_graph import resolve_conflict as _res

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    return _res(
        cd, conflict_id,
        winning_claim_id=winning_claim_id,
        reason=reason,
    )


@mcp.tool()
def detect_contradictions(
    auto_create: bool = False,
    case_dir: str = "",
) -> dict:
    """
    Scan the claim graph for hard contradictions (e.g. auth success vs no success).

    Never silently overwrites. When auto_create=true, opens Conflict Findings
    for new pairs. Always prefer explicit claim.add_conflict when you understand
    the disagreement.
    """
    from core.claim_graph import detect_hard_contradictions

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    return detect_hard_contradictions(cd, auto_create=auto_create)


@mcp.tool()
def snapshot(
    case_dir: str = "",
) -> dict:
    """Return active claims, conclusions, conflicts, and hypotheses for report grounding.

    This is the **Claim Graph subset** of Current Investigation State.
    Prefer misc.current_investigation_state for the full authoritative
    snapshot (memory, journal, projection staleness, findings summary).
    Pass either snapshot to the report writer so prose stays grounded.
    """
    from core.claim_graph import graph_snapshot_for_report

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    snap = graph_snapshot_for_report(cd)
    return {"success": True, **snap}


@mcp.tool()
def record_recommendation(
    action: str,
    phase: str,
    basis_ids: str,
    scope: str = "host",
    urgency: str = "soon",
    rationale: str = "",
    hosts: str = "",
    indicators: str = "",
    case_dir: str = "",
) -> dict:
    """Record what the responder should do, resting on named beliefs.

    `action`: one imperative sentence ("Restore the share permissions of
    CORP-FILE01 from the last change record").
    `phase`: contain | eradicate | recover | harden | investigate (a next
    examination step, a preservation or legal-process request) | escalate
    (a decision handed to someone else).
    `basis_ids`: comma-separated claim/conclusion ids (C0004, N0001) this
    rests on — required. `scope`: host | network | estate; estate needs a
    basis that reaches beyond one host. `urgency`: now | soon | later.
    `hosts` / `indicators`: comma-separated. A contain, eradicate, recover
    or harden step names only addresses, domains, URLs and mail addresses a
    tool output of this case shows, and blocks a name, never an address in
    a published shared edge range or a vendor's service name. A step
    refused once for such a value is recorded without the value when it is
    sent again unchanged. A restatement of an open recommendation, or of a
    response-plan step (open or done) whose objects and hosts already hold
    the call's, is not added: `duplicate: true` names that row. On a
    victim's estate the class steps are derived from the findings and kept
    current (`claim.list_recommendations`); record only a step they do not
    say.
    """
    from core.claim_graph import add_recommendation

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    split = lambda s: [x.strip() for x in (s or "").split(",") if x.strip()]
    return add_recommendation(
        cd, action=action, phase=phase, scope=scope, urgency=urgency,
        basis_ids=split(basis_ids), source="recorded", rationale=rationale,
        hosts=split(hosts), indicators=split(indicators),
    )


@mcp.tool()
def add_indicators(
    claim_id: str,
    indicators: list[dict],
    case_dir: str = "",
) -> dict:
    """Attach typed indicators to a recorded claim or conclusion: each row
    {"type", "value", "side"} with optional "first_seen"/"last_seen", the
    same rows misc.record_finding takes. Every value needs a tool output of
    this case that read evidence and shows it, the claim's cited calls
    first; a value no such output shows is dropped and named in `dropped`. Use this when the pre-report check
    lists a finding without typed indicators, or when a finding named a
    value its rows left out."""
    from core.claim_graph import get_node, load_graph, set_claim_indicators
    from core.indicators import frame_for, validate

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    node = get_node(load_graph(cd), str(claim_id or "").strip())
    if not node or node.get("kind") not in ("claim", "conclusion"):
        return {"success": False, "error": f"not a claim or conclusion: {claim_id}"}
    cited = []
    if node.get("source_finding_call_id"):
        cited.append(int(node["source_finding_call_id"]))
    cited += [int(c) for c in (node.get("input_call_ids") or []) if c]
    cited += [int(e["call_id"]) for e in (node.get("evidence") or [])
              if isinstance(e, dict) and e.get("call_id")]
    checked = validate(indicators, call_ids=cited, case_dir=cd, frame=frame_for(cd),
                       host=str(node.get("host") or ""))
    out = {"success": True, "claim_id": node["id"], "kept": checked["kept"],
           "dropped": checked["dropped"], "resided": checked["resided"]}
    if checked["kept"] or checked["dropped"]:
        # The refused rows stay on the claim: the indicator file lists them as
        # not exported, and a later row of the value they stood for clears them.
        r = set_claim_indicators(cd, node["id"], checked["kept"], dropped=checked["dropped"])
        if (r.get("success") and checked["kept"]
                and str(node.get("confidence") or "").upper() in ("CONFIRMED", "LIKELY")):
            # The rows the claim now carries fill the steps derived from it:
            # an open row is extended in place, a closed one gets a new row.
            try:
                from core.case_config import get_report_language
                from core.recommendations import (derive_from_claim, derive_from_finding_text,
                                                   derive_from_typed_rows)
                lang = get_report_language(cd)
                touched: list[str] = []
                for res in (derive_from_finding_text(cd, node["id"], str(node.get("statement") or ""),
                                                     host=str(node.get("host") or ""), language=lang),
                            derive_from_typed_rows(cd, node["id"], lang),
                            derive_from_claim(cd, node["id"])):
                    touched += (res.get("recorded") or []) + (res.get("folded") or [])
                if touched:
                    out["recommendations"] = sorted(set(touched))
            except Exception:  # noqa: BLE001 - the rows are attached whatever the plan does
                pass
        elif r.get("success"):
            # Below LIKELY, or only refused rows: no step is derived from
            # this claim, and the class plan still follows the rows as they
            # stand now.
            try:
                from core.case_config import get_report_language
                from core.recommendations import sync_class_plan
                sync_class_plan(cd, get_report_language(cd))
            except Exception:  # noqa: BLE001 - the rows are attached whatever the plan does
                pass
        if not r.get("success"):
            return r
        out["indicators"] = r["indicators"]
    return _with_frame_note(cd, out, "claim.add_indicators")


@mcp.tool()
def update_recommendation(
    node_id: str,
    state: str,
    case_dir: str = "",
    note: str = "",
) -> dict:
    """Mark a recommendation open | done | dismissed. `note`: what was
    done; required to close a mandatory escalation, which is never
    dismissed."""
    from core.claim_graph import set_recommendation_state

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    return set_recommendation_state(cd, node_id, state, actor="investigation", note=note, run="model")


@mcp.tool()
def list_recommendations(case_dir: str = "") -> dict:
    """The current response plan, ordered: open first, then urgency, then
    how strong the basis is. Each item names the beliefs it rests on."""
    from core.recommendations import build_catalog

    cd, err = _case_dir_or_error(case_dir)
    if err:
        return err
    catalog = build_catalog(cd)
    return {"success": True, "total": catalog["total"], "open": catalog["open"],
            "open_now": catalog["open_now"],
            "recommendations": [
                {k: r[k] for k in ("id", "action", "phase", "scope", "urgency",
                                   "state", "source", "basis_confidence",
                                   "basis_ids" if "basis_ids" in r else "basis")}
                for r in catalog["recommendations"]]}

