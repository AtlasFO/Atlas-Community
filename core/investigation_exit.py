"""Investigation exit control — shared policy for leaving a run cleanly.

This module is the single source of truth for the exit-safety concerns
that would otherwise be disconnected ad-hoc behaviours:

1. **Refuse latch** (Layer 2): repeated identical phase-wrong refuses
   (e.g. reason.synthesize outside Analyze) must force an Analyze transition
   rather than burning tokens in Collect. Latch *state* lives here; DAIR is
   the sole hard phase consumer (synthesize may read the latch as escape).

2. **Blocker-extension identity** (Layer 3): wrap-up must not keep granting
   turn extensions when the blocker fingerprint is unchanged and knowledge
   progress has not moved since the last grant.

3. **Degraded report** (Layer 4): a missing/empty Attack Timeline must not
   hard-block an otherwise writable report — write a partial report with an
   explicit "Timeline unavailable" limitation instead.

4. **Finish classification** (Done owner): ``classify_finish_status`` is the
   sole contract for complete / incomplete_coverage / degraded labels.
   READY_TO_REPORT is an input signal, not a second Done owner.

Production code (tools/dair, tools/reasoning, tools/misc, agent/loop) MUST
consult this module rather than re-deriving these policies. Devtools may
import it for probes.
"""
from __future__ import annotations

import hashlib
import os
import re
import textwrap
from typing import Any

from core.envfile import env_int

# ── tunables ──────────────────────────────────────────────────────────────

REFUSE_LATCH_MAX = env_int("ATLAS_REFUSE_LATCH_MAX", 3)

# Stable reason prefix for phase-gate refuses recorded via call_abandoned.
# Format: wrong_phase:<tool>:<required_phase>
WRONG_PHASE_PREFIX = "wrong_phase:"

_TIMELINE_UNAVAILABLE_SECTION = """## Attack Timeline

**Timeline unavailable.** A curated Attack Timeline could not be built from
deterministic evidence references for this case. Findings above still stand;
do not infer event order from this section.

"""

_LIMITATIONS_HEADER = "## Limitations\n\n"


# The DAIR phases from Analyze on: reason.synthesize is callable in them
# (tools.reasoning) and the wrong-phase latch on Analyze resets once one is
# reached.
ANALYZE_ON = frozenset({"Analyze", "Scan", "Report"})


def phase_reached(phase: str, required_phase: str) -> bool:
    """Whether ``phase`` (the log's phase, never the one an assessment
    declared before its transition) is ``required_phase`` or, for Analyze,
    a phase after it: the one test the synthesize gate, rereview_due and
    the latch reset share."""
    return phase in ANALYZE_ON if required_phase == "Analyze" else bool(phase) and phase == required_phase


def wrong_phase_reason(tool: str, required_phase: str,
                       current_phase: str = "") -> str:
    """Canonical abandon-reason string for a phase-gated tool refuse."""
    cur = current_phase or "unknown"
    return f"{WRONG_PHASE_PREFIX}{tool}:{required_phase}:current={cur}"


def record_wrong_phase_refuse(tool: str, required_phase: str,
                              current_phase: str = "") -> None:
    """Persist a phase refuse so the refuse-latch valve can see it.

    Early-return refuses that never hit `_ask` / middleware would otherwise
    leave no trace — exactly the synthesize-loop failure mode.
    """
    try:
        from core.execution_log import log
        log.record_call_abandoned(
            tool, wrong_phase_reason(tool, required_phase, current_phase),
        )
    except Exception as exc:  # noqa: BLE001
        import sys
        print(f"[Atlas WARN] refuse-latch record failed: {exc!r}", file=sys.stderr)


def consecutive_wrong_phase_refuses(
    tool: str = "reason_synthesize",
    *,
    required_phase: str = "Report",
) -> int:
    """Trailing count of identical wrong-phase abandons for `tool`.

    Stops at the first non-matching abandon or any dair_call that reached
    `required_phase` (latch resets when the phase is actually entered): its
    ``dair_phase`` stamp, the log's phase after the call's transition. A
    record with no stamp left the log with no phase (a pop that emptied the
    stack) and reached nothing.
    """
    needle = f"{WRONG_PHASE_PREFIX}{tool}:{required_phase}"
    count = 0
    try:
        from core.execution_log import log
        for e in reversed(log._entries):
            etype = e.get("type")
            if etype == "dair_call":
                if phase_reached(str(e.get("dair_phase") or ""), required_phase):
                    break
                continue
            if etype != "call_abandoned":
                continue
            reason = str(e.get("reason") or "")
            if e.get("tool") == tool and reason.startswith(needle):
                count += 1
            else:
                break
    except Exception:
        return 0
    return count


def refuse_latch_tripped(
    tool: str = "reason_synthesize",
    *,
    required_phase: str = "Report",
    threshold: int | None = None,
) -> bool:
    thr = REFUSE_LATCH_MAX if threshold is None else threshold
    return consecutive_wrong_phase_refuses(
        tool, required_phase=required_phase) >= thr


# The gate's verdict is BLOCKING_ISSUES, then WARNINGS, then documented
# limitations; only the first section is the blocker set.
_BLOCKING_SECTION_RE = re.compile(
    r"BLOCKING_ISSUES\s*\(\d+\)\s*:(.*?)(?=\n\s*(?:WARNINGS|DOCUMENTED_LIMITATIONS)\s*\(|\Z)",
    re.IGNORECASE | re.DOTALL,
)


def blocker_fingerprint(conclusion: str = "") -> str:
    """Stable identity of the current READY_TO_REPORT:false blocker set.

    Uses the latest pre_report_check conclusion when `conclusion` is empty.
    Only the BLOCKING_ISSUES section is hashed: the warnings beside it
    change as findings are recorded (counts of excluded findings, unmapped
    techniques, indicators seen) while the blockers stand, and a fingerprint
    over the whole verdict never matched twice, so nothing keyed on "the same
    blockers again" could arm. Whitespace and case are normalised so a
    reformulation does not look like progress. A conclusion without the
    section (an older trace, a bare blocker line) is hashed whole, less the
    READY line.
    """
    text = conclusion
    if not text:
        try:
            from core.execution_log import log
            for e in reversed(log._entries):
                if (e.get("type") == "reason_call"
                        and e.get("tool") == "reason_pre_report_check"):
                    text = e.get("conclusion") or ""
                    break
        except Exception:
            text = ""
    m = _BLOCKING_SECTION_RE.search(text or "")
    if m:
        body = m.group(1)
    else:
        # Drop volatile READY line; keep blocker body.
        body = re.sub(
            r"READY_TO_REPORT:\s*(true|false)\s*", "", text or "",
            flags=re.IGNORECASE,
        )
    norm = " ".join(body.split()).lower()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def unchanged_blocker_verdicts(limit: int = 24) -> int:
    """How many of the newest consecutive report-gate verdicts say the same.

    Counts backwards over ``reason_pre_report_check`` conclusions while the
    blocker fingerprint matches the newest one, so a verdict that changed at
    all resets the count. Fingerprinting the gate's own output rather than
    the agent's prose is deliberate: the gate composes that text, so a run
    that reformats its blockers between passes — a section one time, inline
    items the next — cannot make a standing blocker look like a new one.

    Returns 0 when nothing has been asked yet.
    """
    try:
        from core.execution_log import log
        entries = list(log._entries)
    except Exception:
        return 0
    newest = ""
    seen = 0
    for e in reversed(entries):
        if e.get("type") != "reason_call":
            continue
        if e.get("tool") != "reason_pre_report_check":
            continue
        fp = blocker_fingerprint(e.get("conclusion") or "")
        if not newest:
            newest = fp
        elif fp != newest:
            break
        seen += 1
        if seen >= limit:
            break
    return seen


def knowledge_progressed_since_call_id(since_call_id: int) -> bool:
    """True if any dair_call after `since_call_id` recorded progress.changed."""
    if since_call_id <= 0:
        return True  # no prior extension → treat as fresh
    try:
        from core.execution_log import log
        for e in log._entries:
            if e.get("type") != "dair_call":
                continue
            if int(e.get("call_id") or 0) <= since_call_id:
                continue
            prog = e.get("progress")
            if isinstance(prog, dict) and prog.get("changed") is True:
                return True
    except Exception:
        return True  # fail open: allow extension rather than deadlocking
    return False


def should_grant_blocker_extension(
    *,
    last_fingerprint: str,
    last_extension_call_id: int,
    current_fingerprint: str | None = None,
) -> tuple[bool, str]:
    """Layer 3 policy: grant only when blockers changed or knowledge moved.

    Returns (allow, reason). `reason` is a short machine token for logging.
    """
    fp = current_fingerprint if current_fingerprint is not None else blocker_fingerprint()
    if not fp:
        return True, "no_fingerprint"
    if not last_fingerprint:
        return True, "first_extension"
    if fp != last_fingerprint:
        return True, "blocker_changed"
    if knowledge_progressed_since_call_id(last_extension_call_id):
        return True, "progress_since_extension"
    return False, "identical_blocker_no_progress"


def degraded_report_decision(readiness: dict[str, Any]) -> dict[str, Any]:
    """Layer 4: decide hard-refuse vs degraded write from timeline readiness.

    Returns:
      action: "write" | "degraded_write" | "refuse"
      limitations: list[str]
      gate: optional gate id when refusing
    """
    if readiness.get("ok"):
        return {"action": "write", "limitations": [], "gate": ""}

    finding_count = int(readiness.get("finding_count") or 0)
    error = str(readiness.get("error") or "Attack Timeline required")

    if finding_count > 0:
        return {
            "action": "degraded_write",
            "limitations": [
                "Attack Timeline unavailable — "
                + error.split(":")[0].strip()
                + ".",
                "Report written under degraded timeline policy "
                "(investigation exit Layer 4); event ordering in the "
                "Timeline section must not be treated as authoritative.",
            ],
            "gate": "",
            "timeline_section": _TIMELINE_UNAVAILABLE_SECTION,
        }

    # No findings at all — still produce a partial exit artifact rather than
    # leaving the run with no deliverable.
    return {
        "action": "degraded_write",
        "limitations": [
            "No findings were present in Current Investigation State at "
            "report time.",
            "Attack Timeline unavailable.",
            "This is a partial report documenting investigation limitations; "
            "conclusions must not be overstated.",
        ],
        "gate": "",
        "timeline_section": _TIMELINE_UNAVAILABLE_SECTION,
        "minimal_body": (
            "# Investigation Report (Partial)\n\n"
            "No findings were promoted into Current Investigation State "
            "before report generation.\n\n"
        ),
    }


# The labels classify_finish_status assigns itself. Any other value it
# returns is the raw stopped_reason echoed back — the run was cut off
# (turn cap, wall clock, deadlock, transport error) instead of reaching
# one of the loop's endings.
FINISH_STATUSES = frozenset({
    "complete",
    "incomplete_coverage",
    "exited_degraded_incomplete",
})
# The ending of a run that stopped with content classes undecided (no read
# credited, no reason recorded): outside FINISH_STATUSES by design, so no
# caller counts it as a finish; the disclosure carries the classes.
STOPPED_UNDECIDED = "stopped_undecided"
# The loop's own endings: the label is the coverage verdict, never the word.
# "stall" is a quiet stop the loop could name precisely (forensic tools
# still gated on dair_assess); "finish_deferred" is atlas_finish held back
# for a report or coverage with nothing after it; "report_stall" is a Report
# phase with no report a stall after the wrap-up, which the loop could not
# close out (the gate not ready, or the close-out wrote nothing): the exit
# path writes the report; "closed_out" is the loop writing the reports itself
# once the gate passed, that stall with a ready gate included. Why the loop
# stopped is not whether the case is complete.
LOOP_ENDINGS = ("finished", "quiet", "stall", "finish_deferred", "report_stall", "closed_out")


def ended_through_a_completion_path(finish_status: str) -> bool:
    """Did the run reach one of the loop's endings?

    ``stopped_reason`` names *how* the loop stopped, and several of its
    values — ``closed_out`` above all, the loop writing the reports itself
    once the gate passed — are endings as sound as ``finished``.
    classify_finish_status already treats them alike and lets the coverage
    verdict decide; a caller that re-reads ``stopped_reason`` to ask "did
    it finish" contradicts that and calls a clean run a failed one.
    Empty stays false, so an unset status is never mistaken for an ending.
    """
    return finish_status in FINISH_STATUSES


def classify_finish_status(
    stopped_reason: str,
    *,
    case_dir: str | os.PathLike | None,
    report_written: bool,
    synthesize_ok: bool,
    pre_report_ready: bool,
    reasons: dict[str, Any] | None = None,
    since: str = "",
) -> str:
    """Sole Done-owner contract for run completion labels.

    ``complete`` requires beliefs + soft coverage/Access floor + official
    report + usable synthesize + READY_TO_REPORT:true + no actionable tasks.
    Never invent ``complete`` when any predicate fails or raises.

    ``reasons`` (when given) gains one entry per predicate that failed,
    for every stop and either mode, so a label other than ``complete``
    says why and ``complete`` is the label exactly when it stays empty
    (finish_verdict returns both): ``run_stopped`` (a cut-off's own word),
    ``no_beliefs``, ``report_not_written``, ``synthesis_not_usable``,
    ``not_ready_to_report``, ``questions_open`` (how many),
    ``evidence_disposition`` (its detail; with undecided units always
    their count, hosts and ids, undecided_detail) and ``check_failed``
    (the checks that could not run). Under the work order also
    ``due_reads`` (the owed items' ids, _owed_due), ``review_points`` (the
    ids of the points on a class that still offers a step, _review_points)
    and ``fallback_answers`` ({question: reason}, fallback_answers); with
    it off ``ledger_floor_not_met``, ``unseen_units`` (how many) and
    ``obligations_unmet``. ``since``: the run's start (ISO): an assembly
    record older than it is another run's.
    """
    why: dict[str, Any] = {} if reasons is None else reasons
    ended = stopped_reason in LOOP_ENDINGS
    if not ended:
        # A cut-off (turn cap, wall clock, deadlock, transport error) keeps
        # its own word as the label; the predicates below still say what
        # the run left, so the label never stands without its reasons.
        why["run_stopped"] = stopped_reason
    # A content class with neither a read credited nor a reason at any of
    # these endings makes the run a stopped one, never a finished one
    # (the reason field takes no empty value). One place for the analyst
    # loop, the frontier, the close-out and the wall clock. Only a flag
    # here: the label is chosen last, from the one `why`.
    undecided = False
    try:
        from core.evidence_disposition import (
            disposition_on, undecided_classes, undecided_detail, undecided_items,
        )
        from core.coverage_ledger import load_ledger
        if case_dir and disposition_on():
            ledger = load_ledger(case_dir)
            if undecided_classes(ledger) or undecided_items(ledger):
                undecided = True
                why["evidence_disposition"] = undecided_detail(ledger)
    except Exception:  # noqa: BLE001 - a check that cannot run never says complete
        why.setdefault("check_failed", []).append("undecided")
    try:
        from core.coverage_ledger import (
            coverage_stats,
            load_ledger,
            ready_for_degraded_exit,
        )
        from core.investigation_state import build_current_investigation_state

        cis = build_current_investigation_state(case_dir) if case_dir else {}
        has_beliefs = bool(cis.get("has_beliefs"))
        ledger_ok = ready_for_degraded_exit(case_dir) if case_dir else True
        stats = coverage_stats(load_ledger(case_dir)) if case_dir else {}
        unseen = int(stats.get("unseen") or 0)
        counts = cis.get("counts") or {}
        open_tasks = int(
            counts.get("investigation_tasks_actionable")
            or cis.get("investigation_tasks_actionable")
            or 0
        )
        why.update({name: True for name, ok in (
            ("no_beliefs", has_beliefs), ("report_not_written", report_written),
            ("synthesis_not_usable", synthesize_ok), ("not_ready_to_report", pre_report_ready)) if not ok})
        if open_tasks:
            why["questions_open"] = open_tasks
        # Task soft floor may make ledger_ok true while HV units remain
        # unseen — that unlocks degraded paths only. ``complete`` still
        # requires zero unseen HV units plus critical CASE obligations
        # (e.g. winevt/Security search when disk + session/auth questions).
        from core.deferred_intents import work_order_on
        order = work_order_on()
        due: list | int = 0
        if order:
            # Under the work order `complete` is the order's: no owed read
            # (the count the finish guard and the report make, _owed_due),
            # no actionable question, no review point on a class that
            # still offers a step, no answer the composer's check refused;
            # the obligation list, the ledger floor and the unseen units
            # are disclosed beside the label (completion_disclosure), not
            # decisive.
            due = _owed_due(case_dir)
            if due:
                why["due_reads"] = due
            # Evidence disposition: no pending item or class and every left
            # one's check holding under the final scope (no finish refusal:
            # pending units are due triage items, which the order closes).
            evidence_ok, evidence_detail = True, {}
            try:
                from core.evidence_disposition import disposition_complete, disposition_on
                if disposition_on() and case_dir:
                    evidence_ok, evidence_detail = disposition_complete(case_dir)[:2]
            except Exception as e:  # noqa: BLE001 - a check that cannot run never says complete
                evidence_ok, evidence_detail = False, {"error": f"{type(e).__name__}: {e}"[:300]}
                why.setdefault("check_failed", []).append("evidence_disposition")
            if not evidence_ok:
                # Always a dict (the dashboard reads it with .get); the
                # undecided count above stands over the detail's own.
                why["evidence_disposition"] = {**evidence_detail, **(why.get("evidence_disposition") or {})}
            # A check that cannot run never says complete: it is a reason.
            try:
                owed = _review_points(case_dir)[0] if case_dir else []
                if owed:
                    why["review_points"] = owed
            except Exception:  # noqa: BLE001
                why.setdefault("check_failed", []).append("review_points")
            try:
                refused = fallback_answers(case_dir, since)[0] if case_dir else {}
                if refused:
                    why["fallback_answers"] = refused
            except Exception:  # noqa: BLE001
                why.setdefault("check_failed", []).append("fallback_answers")
        else:
            if not ledger_ok:
                why["ledger_floor_not_met"] = True
            if unseen:
                why["unseen_units"] = unseen
            try:
                from core.investigation_obligations import obligations_met_for_complete
                if case_dir and not obligations_met_for_complete(case_dir):
                    why["obligations_unmet"] = True
            except Exception:  # noqa: BLE001 - a check that cannot run never says complete
                why.setdefault("check_failed", []).append("obligations")
    except Exception:  # noqa: BLE001 - what was decided before the raise stands
        why.setdefault("check_failed", []).append("label")
        if not ended:
            return stopped_reason
        return STOPPED_UNDECIDED if undecided else "incomplete_coverage"
    # The label, last: a cut-off keeps its word, undecided units make a
    # stopped run, and `complete` holds exactly when nothing was said.
    if not ended:
        return stopped_reason
    if undecided:
        return STOPPED_UNDECIDED
    if not why:
        return "complete"
    if order:
        return "exited_degraded_incomplete" if not due and not has_beliefs else "incomplete_coverage"
    if not ledger_ok or unseen or "obligations_unmet" in why or "check_failed" in why:
        return "incomplete_coverage"
    if not has_beliefs:
        return "exited_degraded_incomplete"
    return "incomplete_coverage"

def finish_verdict(stopped_reason: str, **predicates: Any) -> tuple[str, dict[str, Any]]:
    """The run's label and why it is not ``complete`` (classify_finish_status
    with its ``reasons``; {} exactly for ``complete``)."""
    reasons: dict[str, Any] = {}
    return classify_finish_status(stopped_reason, reasons=reasons, **predicates), reasons


def _due_reads(case_dir) -> int:
    """The work items still due in the case's trace."""
    if not case_dir:
        return 0
    from core.execution_log import trace_entries
    return sum(1 for e in trace_entries(case_dir) or []
               if e.get("type") == "work_item" and e.get("status") == "due")


def _live_log(case_dir):
    """The process's execution log when it is this case's (the run's own
    process), None otherwise (another process's or a test's read of the
    case): the settled order and the open review points are that log's to
    say."""
    from core.execution_log import log
    here = log.case_dir()
    return log if here and os.path.realpath(here) == os.path.realpath(str(case_dir)) else None


def _owed_due(case_dir) -> list | int:
    """The reads the order still owes. In the run's own process: the ids of
    its counted due items, the order settled first (core.work_order
    .moot_items, then counted_due: the count the finish guard and the
    report make, so an item whose target was read before it was planned, a
    triage bundle its classes stand for, an item its question outlived and
    decided, and one no read can reach are not owed). Otherwise, and when
    that count cannot be made, the number of due items in the case's
    trace: a check that failed never counts 0."""
    if not case_dir:
        return 0
    try:
        log = _live_log(case_dir)
        if log is not None:
            from core import work_order as W
            W.moot_items(log, str(case_dir))
            return [i.get("call_id") for i in W.counted_due(log, str(case_dir))]
    except Exception:  # noqa: BLE001
        pass
    return _due_reads(case_dir)


def _review_points(case_dir) -> tuple[list, list]:
    """(owed, stated): the ids of the open review points (core.work_order
    .open_points, the finish guard's own list) of the run's own log. Owed:
    a point on a class that still offers a step (read it, query its parse,
    read the rest, or leave it with a reason). Stated: a point no step is
    left for (its class read or left, no class named, a gap, a statement):
    the report states it and a later review settles it, so it is disclosed
    beside the label and decides nothing. Raises when the list cannot be
    read: the caller records the failed check."""
    log = _live_log(case_dir)
    if log is None:
        return [], []
    from core.work_order import open_points
    owed, stated = [], []
    for p in open_points(log, str(case_dir)):
        (owed if p["kind"] not in ("gap", "statement") and p["step"] else stated).append(p["id"])
    return owed, stated


# The reasons the final assembly can change: its report is where a
# question's composed answer is kept or refused. Every other reason is the
# run's state at its end and is never read again after it.
REPORT_REASONS = frozenset({"fallback_answers"})


def _answers_record(case_dir, since: str = "") -> dict[str, Any]:
    """The last assembly's record beside the projection (answers.json,
    core.report_assemble._write_answers_stats); {} when there is none, it
    cannot be read, or it was assembled before ``since`` (the run's start:
    another run's report says nothing of this one)."""
    import json
    from datetime import datetime
    from core.report_projection import projection_dir
    try:
        rec = json.loads((projection_dir(case_dir) / "answers.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(rec, dict):
        return {}
    if since:
        try:
            if datetime.fromisoformat(str(rec.get("assembled_at"))) < datetime.fromisoformat(
                    str(since).replace("Z", "+00:00")):
                return {}
        except (TypeError, ValueError):
            return {}
    return rec


def fallback_answers(case_dir, since: str = "") -> tuple[dict[str, str], dict[str, str]]:
    """(refused, uncomposed): the questions whose printed answer is the
    scaffold, {question: reason}, from the last assembly's record
    (``fallback_tasks``). Uncomposed: the provider's side ended it (no
    call, an error, an empty or cut reply), as the composer itself marks it
    (core.answer_synthesis.compose_answer's ``uncomposed``, recorded as
    ``fallback_uncomposed``): a provider that is down at the last assembly
    says nothing of the investigation, so it is disclosed with its next
    step and decides nothing. Refused: every other one (a reply the parser
    or the check refused, or one not marked): the question has no checked
    answer, which decides the label."""
    rec = _answers_record(case_dir, since)
    tasks, marked = rec.get("fallback_tasks"), rec.get("fallback_uncomposed")
    marked = {str(t) for t in marked} if isinstance(marked, list) else set()
    refused: dict[str, str] = {}
    uncomposed: dict[str, str] = {}
    for tid, reason in (tasks.items() if isinstance(tasks, dict) else ()):
        (uncomposed if str(tid) in marked else refused)[str(tid)] = str(reason)[:160]
    return refused, uncomposed


def _report_disclosure(case_dir, since: str = "") -> dict[str, Any]:
    """What the last assembly's record says beside the label: the answers
    not composed (fallback_answers) and what the report role did not write
    of the deliverable (the record's ``narratives``: the report prints the
    recorded statement in its place and the next write asks again)."""
    out: dict[str, Any] = {}
    try:
        uncomposed = fallback_answers(case_dir, since)[1]
        if uncomposed:
            out["answers_uncomposed"] = {"tasks": uncomposed,
                                         "next_step": "atlas write-report composes them from the recorded findings"}
        narr = _answers_record(case_dir, since).get("narratives")
        if isinstance(narr, dict) and (narr.get("unwritten") or narr.get("sections")):
            out["narratives_unwritten"] = {"scope": narr.get("scope"), "host": narr.get("host"), "of": narr.get("of"),
                                           "findings": sorted(narr.get("unwritten") or {}),
                                           "sections": sorted(narr.get("sections") or {})}
    except Exception:  # noqa: BLE001 - a disclosure never blocks the close-out
        pass
    return out


def settle_after_report(case_dir, stats: dict[str, Any]) -> dict[str, Any] | None:
    """The label once the run's final assembly has written its record: the
    reasons a report decides (REPORT_REASONS) are read again, the run-state
    reasons stand as the run's end set them. They are read again for every
    label that carries reasons (a stopped or cut-off label too, so its
    reasons never keep the loop end's answers); only ``complete`` and
    ``incomplete_coverage`` move, only into each other, and an
    ``incomplete_coverage`` that rests on a run-state reason (or recorded
    none) stays whatever the report says. ``stats`` is updated in place
    (finish_status, finish_reasons, and the record's part of
    coverage_disclosure); returns {from, to, reasons} when the label
    changed, else None."""
    from core.deferred_intents import work_order_on
    label = str(stats.get("finish_status") or "")
    had = dict(stats.get("finish_reasons") or {})
    movable = label in ("complete", "incomplete_coverage")
    if not case_dir or not (movable or had) or not work_order_on():
        return None
    since = str(stats.get("started_at") or "")
    try:
        refused = fallback_answers(case_dir, since)[0]
    except Exception:  # noqa: BLE001 - the label the run set stands
        return None
    disclosure = {k: v for k, v in (stats.get("coverage_disclosure") or {}).items()
                  if k not in ("answers_uncomposed", "narratives_unwritten")}
    stats["coverage_disclosure"] = {**disclosure, **_report_disclosure(case_dir, since)}
    reasons = {k: v for k, v in had.items() if k not in REPORT_REASONS}
    # A report check that could not run at the run's end is read again here.
    failed = [c for c in reasons.get("check_failed") or [] if c not in REPORT_REASONS]
    if failed:
        reasons["check_failed"] = failed
    else:
        reasons.pop("check_failed", None)
    new = label if not movable or (label == "incomplete_coverage" and (reasons or not had)) else (
        "incomplete_coverage" if refused else "complete")
    if refused:
        reasons["fallback_answers"] = refused
    stats["finish_reasons"] = reasons
    if new == label:
        return None
    stats["finish_status"] = new
    return {"from": label, "to": new, "reasons": reasons}


def completion_disclosure(case_dir: str | os.PathLike | None, since: str = "") -> dict[str, Any]:
    """What no longer decides `complete` under the work order, stated beside
    the label: the coverage ledger's unseen units, whether its floor holds,
    the extracted outputs' file classes no call read, the obligations not
    met, the review points stated with no step left (_review_points), the
    items no read could reach (moot, ``unreachable``), and what the last
    assembly of this run (``since``: its start) left unwritten or
    uncomposed (_report_disclosure)."""
    if not case_dir:
        return {}
    out: dict[str, Any] = {}
    try:
        stated = _review_points(case_dir)[1]
        if stated:
            out["review_points_stated"] = stated
    except Exception:  # noqa: BLE001
        pass
    try:
        from core.execution_log import trace_entries
        gone = [e.get("call_id") for e in trace_entries(case_dir) or []
                if e.get("type") == "work_item" and e.get("status") == "moot" and e.get("unreachable")]
        if gone:
            out["unreachable_items"] = gone
    except Exception:  # noqa: BLE001
        pass
    out.update(_report_disclosure(case_dir, since))
    try:
        from core.coverage_ledger import coverage_stats, load_ledger, ready_for_degraded_exit
        out["unseen_units"] = int(coverage_stats(load_ledger(case_dir)).get("unseen") or 0)
        out["ledger_floor_met"] = bool(ready_for_degraded_exit(case_dir))
    except Exception:  # noqa: BLE001
        pass
    try:
        # The extracted outputs left the floor (their reads are the trace's
        # answer); what no call read in them is stated here, beside the label.
        from core.coverage_ledger import extracted_outputs
        outputs = extracted_outputs(case_dir)
        unread = sum(len(o["open"]) for o in outputs)
        if unread:
            out["extracted_classes_unread"] = unread
        # The classes a code fact left, apart: a reasoned class is not an
        # unreasoned one.
        left = sum(len(o.get("left") or {}) for o in outputs)
        if left:
            out["extracted_classes_left"] = left
    except Exception:  # noqa: BLE001
        pass
    try:
        from core.investigation_obligations import unmet_obligation_summaries
        out["obligations_unmet"] = unmet_obligation_summaries(case_dir)
    except Exception:  # noqa: BLE001
        pass
    try:
        from core.evidence_disposition import disposition_complete, disposition_on
        detail = disposition_complete(case_dir)[1] if disposition_on() else {}
        if detail:
            out["evidence_disposition"] = detail
    except Exception as e:  # noqa: BLE001 - said, never silent
        out["evidence_disposition"] = {"error": f"the evidence disposition could not be checked: {e}"[:300]}
    issues = report_gate_open(case_dir)
    if issues:
        out["report_gate_open"] = issues
    hosts = hosts_without_arrival(case_dir)
    if hosts:
        out["hosts_without_arrival"] = hosts
    return out


STOP_RECORD = "stop_record.json"


def record_stop(case_dir: str | os.PathLike, reason: str, composed: dict[str, Any] | None) -> dict[str, Any]:
    """What a stopped run leaves for its report: why it stopped, the items
    still due (count by origin, the first ones named) and whether its
    answers were composed at the stop or are projections from the
    findings. Written to .atlas/; it states how the session that wrote it
    ended and stands until the next investigator session starts
    (drop_stop_record) or a fresh start clears the run. ``composed`` None
    records a stop whose composition has not run yet: the report written
    first says its answers are projections, and the record written after
    the composition replaces it."""
    import json
    from pathlib import Path
    due: dict[str, int] = {}
    named: list[str] = []
    try:
        from core.execution_log import log
        for i in log.work_items(statuses=("due",)):
            due[str(i.get("origin") or "")] = due.get(str(i.get("origin") or ""), 0) + 1
            if len(named) < 8:
                named.append(f"{i.get('origin')}: {str(i.get('why') or '')[:120]}")
    except Exception:  # noqa: BLE001
        pass
    rec = {"reason": str(reason or "stopped"), "due": due, "due_named": named,
           "composed": dict((composed or {}).get("outcomes") or {}),
           "projections": not bool((composed or {}).get("reached", False)),
           "pending": composed is None, "hurried": bool((composed or {}).get("hurried"))}
    p = Path(case_dir) / ".atlas" / STOP_RECORD
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(rec, indent=1), encoding="utf-8")
    except OSError:
        pass
    return rec


def drop_stop_record(case_dir: str | os.PathLike) -> None:
    """Retire the stop record at the start of an investigator session: the
    record states how the session that wrote it ended, so a report states
    only a stop of the session it reports. A session that is itself stopped
    writes its own record after this. Best effort, like the write."""
    from pathlib import Path
    try:
        (Path(case_dir) / ".atlas" / STOP_RECORD).unlink(missing_ok=True)
    except OSError:
        pass


def _stop_lines(case_dir: str | os.PathLike) -> list[str]:
    import json
    from pathlib import Path
    try:
        rec = json.loads((Path(case_dir) / ".atlas" / STOP_RECORD).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    total = sum(int(v) for v in (rec.get("due") or {}).values())
    lines = [f"The run was stopped ({rec.get('reason')}) with {total} item(s) still due"
             + (": " + ", ".join(f"{k} {v}" for k, v in sorted((rec.get("due") or {}).items())) if total else "")]
    if rec.get("projections"):
        out = rec.get("composed") or {}
        projected = int(out.get("fallback") or 0)
        if rec.get("pending"):
            lines.append("Its answers are projections from the findings: the composer had not answered when "
                         "this report was written")
        elif rec.get("hurried") and projected:
            lines.append(f"{projected} answer(s) are projections from the findings: a second stop request "
                         "ended the composition")
        elif projected and (out.get("composed") or out.get("cached")):
            lines.append(f"{projected} answer(s) are projections from the findings: the composer did not "
                         "answer them at the stop")
        else:
            lines.append("Its answers are projections from the findings: the composer could not be reached "
                         "at the stop")
    return lines


RULED_OUT_CLAUSE_CHARS = 160


def ruled_out_clause(text: str, values: list[str]) -> str:
    """A disposition's clause as a report line prints it: cut at
    RULED_OUT_CLAUSE_CHARS at a word end; a cut that would drop every value
    the clause names (a word longer than the room: a URL, a path) is made
    inside the word instead."""
    if len(text) <= RULED_OUT_CLAUSE_CHARS:
        return text
    cut = textwrap.shorten(text, RULED_OUT_CLAUSE_CHARS, placeholder=" ...")
    if not any(v.casefold() in cut.casefold() for v in values):
        cut = text[:RULED_OUT_CLAUSE_CHARS - 3].rstrip() + "..."
    return cut


def _ruled_out_line(ruled: list[dict[str, Any]]) -> str:
    """The Limitations line of the recurring values only a disposition ruled
    out (ioc_pivots.ruled_out_without_finding): every value, and the clause
    that rules it out once for all the values it rules out, in the rows'
    order (ruled_out_clause). Values whose ruling cites no call that showed
    or searched them are a group of their own, marked; a value rows a
    finding cites hold carries those claim ids (rests_on)."""
    groups: dict[tuple[Any, str, bool], list[dict[str, Any]]] = {}
    for d in ruled:
        groups.setdefault((d["disposition"], d["reason"], d.get("grounded", True) is not False), []).append(d)

    def value(d: dict[str, Any]) -> str:
        ids = list(d.get("rests_on") or [])
        held = f"; rows {', '.join(ids)} cite{'s' if len(ids) == 1 else ''} hold it" if ids else ""
        return f"{d['value']} ({d['kind']}{held})"

    return f"Recurring values ruled out without a finding ({len(ruled)}): " + "; ".join(
        ", ".join(value(d) for d in rows)
        + f" - disposition call {call}: {ruled_out_clause(reason, [str(d['value']) for d in rows])}"
        + ("" if grounded else f" (cites no call that showed or searched {'it' if len(rows) == 1 else 'them'})")
        for (call, reason, grounded), rows in groups.items())


def open_limit_lines(case_dir: str | os.PathLike | None) -> list[str]:
    """The limitations code states in every report, whatever a model wrote:
    a stop with the items still due (and whether its answers are only
    projections), the report gate's issues a run ended with, the tables whose
    filtered or grouped column no row holds a value in, and the incident window's
    residual risk (every host with attacker activity and no stated start,
    which takes the estate start), in the WINDOW block's words."""
    if not case_dir:
        return []
    lines = _stop_lines(case_dir)
    try:
        from core.memory_batch import stop_lines
        lines += stop_lines(case_dir)
    except Exception:  # noqa: BLE001
        pass
    try:
        from core.vol_cache import store_answer_lines
        lines += store_answer_lines(case_dir)
    except Exception:  # noqa: BLE001
        pass
    lines += [f"The report gate was not ready at the run's end: {i}" for i in report_gate_open(case_dir)]
    lines += helper_limit_lines()
    try:
        # Tables a call filtered or grouped on a column no row holds a value
        # in: a zero or a count over it is no evidence, said once, all of them.
        from core.evidence_items import void_limit_line
        lines += [line for line in [void_limit_line(case_dir)] if line]
    except Exception:  # noqa: BLE001
        pass
    try:
        from core.coverage_ledger import load_ledger
        from core.evidence_disposition import walked_only
        walked = walked_only(load_ledger(case_dir))
        if walked:
            lines.append(f"Memory structures walked only, their scans not run (unlinked or freed objects not "
                         f"seen): {'; '.join(walked)}")
    except Exception:  # noqa: BLE001
        pass
    try:
        # Recurring values the run ruled out only in a disposition: kept out
        # of the findings and the report by design, so said here, every one.
        from core.execution_log import trace_entries
        from core.ioc_pivots import ruled_out_without_finding
        ruled = ruled_out_without_finding(trace_entries(case_dir) or [], case_dir)
        if ruled:
            lines.append(_ruled_out_line(ruled))
    except Exception:  # noqa: BLE001
        pass
    try:
        from core.claim_graph import load_graph
        from core.incident_window import incident_window, window_in_frame
        from core.indicators import frame_for
        window = window_in_frame(incident_window(load_graph(case_dir), case_dir=case_dir), frame_for(case_dir))
        hosts = list(window.get("unanchored") or [])           # every host, never cut
        if hosts and window.get("estate"):
            lines.append(f"No start stated for {', '.join(hosts)}: they take the estate start "
                         f"{window['estate'][0]}; if that start is itself before the intrusion, their earlier "
                         "activity reads as inside the window")
        elif hosts:
            lines.append("Attacker labels and no anchor stated on: " + ", ".join(hosts))
    except Exception:  # noqa: BLE001
        pass
    return lines


def hosts_without_arrival(case_dir: str | os.PathLike | None) -> list[str]:
    """Hosts the incident map labels with attacker activity and no stated
    arrival of their own (the window's unanchored hosts, which take the
    estate start), as the case's frame states them (window_in_frame), []
    when the map is off or none."""
    if not case_dir:
        return []
    try:
        from core import incident_map
        from core.incident_window import window_in_frame
        from core.indicators import frame_for
        m = incident_map.open(case_dir)
        if m is None:
            return []
        return [str(h) for h in (window_in_frame(m.window(), frame_for(case_dir)).get("unanchored") or [])]
    except Exception:  # noqa: BLE001
        return []


def helper_limit_lines() -> list[str]:
    """The steps the latest report-gate verdict recorded as limitations
    because a helper model gave no usable answer (reason_pre_report_check,
    core.reason_outcome.helper_unavailable), [] when none."""
    try:
        from core.execution_log import log
        for e in reversed(log._entries):
            if e.get("type") == "reason_call" and e.get("tool") == "reason_pre_report_check":
                return [str(x) for x in e.get("helper_limitations") or []]
    except Exception:  # noqa: BLE001
        pass
    return []


def report_gate_open(case_dir: str | os.PathLike | None) -> list[str]:
    """The report gate's blocking issues a frontier run ended with (its
    state keeps the last verdict that was not ready), [] when none."""
    if not case_dir:
        return []
    try:
        from core.frontier_queue import load_state
        return [str(i) for i in load_state(case_dir).get("gate_open") or []]
    except Exception:  # noqa: BLE001
        return []


def inject_degraded_sections(markdown: str, decision: dict[str, Any]) -> str:
    """Append/replace timeline + limitations sections for a degraded write."""
    body = markdown or decision.get("minimal_body") or "# Investigation Report\n\n"
    limitations = list(decision.get("limitations") or [])
    timeline = decision.get("timeline_section") or _TIMELINE_UNAVAILABLE_SECTION

    # If an Attack Timeline heading already exists, leave it; otherwise append.
    if not re.search(r"^##\s+Attack Timeline\b", body, re.MULTILINE | re.IGNORECASE):
        body = body.rstrip() + "\n\n" + timeline
    else:
        # Replace empty-ish timeline sections with the unavailable notice.
        body = re.sub(
            r"(^##\s+Attack Timeline\b.*?)(?=^##\s|\Z)",
            timeline,
            body,
            count=1,
            flags=re.MULTILINE | re.DOTALL | re.IGNORECASE,
        )

    lim_block = _LIMITATIONS_HEADER + "".join(f"- {x}\n" for x in limitations) + "\n"
    if re.search(r"^##\s+Limitations\b", body, re.MULTILINE | re.IGNORECASE):
        body = re.sub(
            r"(^##\s+Limitations\b.*?)(?=^##\s|\Z)",
            lim_block,
            body,
            count=1,
            flags=re.MULTILINE | re.DOTALL | re.IGNORECASE,
        )
    else:
        body = body.rstrip() + "\n\n" + lim_block
    return body
