"""Gate: a negative/absence finding must search its claim's COMPLETE source set,
and the searched logs must cover the claim's time window.

Fires only on UNCONFIRMED findings (negatives are recorded UNCONFIRMED) whose
description matches a known case-inverting category (logon/auth, identity,
persistence, exfil — see _manifests.py). A manifest source is satisfied if the
trace shows a tool_call touched it OR an explicit "<source> absent from evidence"
note. STRICT: any unsatisfied source, or a claim window outside every searched
log's coverage, is a hard refusal.

Prose absence escapes are refused when access-gated disk media is still
planned/staged (never opened) — see core.evidence_access.
"""
from __future__ import annotations

import functools
import re
from typing import Optional

from ._device_install import claim_dates, flagged_count, inventory_for
from ._manifests import MANIFESTS, classify

# Names the device-install log / USB device class — used only to honour the
# explicit "<source> absent from evidence" escape for DEVICE_INITIAL_ACCESS.
_DEVLOG_NAME_RE = re.compile(
    r"setupapi(?:\.dev)?\.log|device[- ]install log|usb device[- ]class",
    re.IGNORECASE,
)

# A date in the claim description → the window the negative is asserted over.
_DATE_RE = re.compile(r"\b(\d{4})[-/](\d{1,2})[-/](\d{1,2})\b")

# Explicit "this source is genuinely absent from the evidence" escape.
_ABSENT_RE = re.compile(
    r"(?:absent from evidence|not (?:present|collected)|not in (?:the )?(?:evidence|image|collection)"
    r"|no (?:such )?(?:log|artifact|channel|store)\b)",
    re.IGNORECASE,
)


def _tool_cmds(ctx) -> list:
    """The trace's tool calls, each with the head of its argument record
    (core.execution_log.searched_head): every check here reads a call's
    arguments as what the call searched."""
    from core.execution_log import searched_head
    by_type = getattr(ctx.idx, "by_type", {}) or {}
    return [searched_head(e) for e in by_type.get("tool_call", []) if isinstance(e.get("cmd"), str)]


def _claim_dates(text: str) -> list:
    out = []
    for y, m, d in _DATE_RE.findall(text or ""):
        try:
            out.append(f"{int(y):04d}-{int(m):02d}-{int(d):02d}")
        except ValueError:
            pass
    return out


def _case_dir(ctx) -> str | None:
    log = getattr(ctx, "log", None)
    if log is None:
        return None
    try:
        fn = getattr(log, "case_dir", None)
        if callable(fn):
            return fn() or None
        return getattr(log, "_case_dir", None) or None
    except Exception:
        return None


def _claim_scope_text(ctx) -> str:
    """What the claim is about, for scoping media checks: its words, its
    supporting evidence, and what the calls it cites were asked to read."""
    from .lineage_relevance import entry_text
    parts = [ctx.description or "", getattr(ctx, "supporting_evidence", "") or ""]
    by = getattr(getattr(ctx, "idx", None), "by_call_id", None) or {}
    cids = list(getattr(ctx, "input_call_ids", None) or [])
    linked = getattr(ctx, "linked_call_id", 0)
    if linked and linked not in cids:
        cids.append(linked)
    for cid in cids:
        e = by.get(cid)
        if isinstance(e, dict) and e.get("type") == "tool_call":
            parts.append(entry_text(e))
    return " ".join(parts)


def _access_blocks_absent_escape(ctx, media: bool = True) -> Optional[dict]:
    """Block prose 'absent from evidence' when disk never opened or winevt
    unsearched. ``media`` False: the event-log search alone, for a caller
    that judged the media itself."""
    case = _case_dir(ctx)
    if not case:
        return None
    try:
        from core.evidence_access import (
            absence_escape_blocked_by_access,
            absence_escape_blocked_for_winevt,
        )
        reason = absence_escape_blocked_by_access(case, about_text=_claim_scope_text(ctx)) if media else None
        detail = "access_not_opened"
        if not reason:
            claim = f"{ctx.description or ''} {getattr(ctx, 'supporting_evidence', '') or ''}"
            reason = absence_escape_blocked_for_winevt(case, _tool_cmds(ctx), claim)
            detail = "eventlog_not_searched"
    except Exception:
        return None
    if not reason:
        return None
    return {
        "success": False,
        "error": (
            f"Refusing UNCONFIRMED absence claim: {reason} "
            "Inspected-absent requires opened media and a real search of the "
            "event log (or access_failed); never-opened / never-searched disk "
            "is not the same as 'source absent'."
        ),
        "description": ctx.description,
        "confidence": ctx.confidence,
        "gate": "negative_completeness",
        "detail_gate": detail,
    }


# Artifact families that live *inside* a disk image rather than beside it.
# Absence of one of these says nothing until the container is opened.
# NB: NTFS metafile names start with "$", and \b never matches between a
# space and "$" (both non-word), so those alternatives sit outside the
# word-boundary group rather than inside it.
from core.eventlog_layout import log_names_regex_fragment as _log_names

_DISK_RESIDENT_RE = re.compile(
    r"(?i)(?:\b(?:evtx|event\s+log(?:s)?|" + _log_names() + r"|"
    r"winevt|registry|hive|ntuser|usrclass|amcache|"
    r"shimcache|prefetch|master\s+file\s+table|usn\s*journal|"
    r"srum|shellbag|jumplist|lnk\s+file|recycle\.bin)\b"
    r"|\$mft\b|\$j\b|\$usnjrnl\b|\$logfile\b)"
)

# Absence predicated of the artifact: "no Security.evtx", "the hives were
# not collected", "Prefetch is absent/missing/unavailable", "no EVTX is
# present". Any negation anywhere in a finding is not that: a positive
# finding about a registry value that says the machine is "NOT joined to a
# domain" mentions a hive and a negation and asserts nothing absent. The
# negation and the artifact name must be in the same sentence, with the
# negation shaped as one of existence or presence.
_ASSERTS_ABSENCE_RE = re.compile(
    r"(?i)(?:\b(?:no|without|lacks?|lacking)\s+(?:\w+\s+){0,3}?(?=ARTIFACT)"
    r"|(?:ARTIFACT)[^.;\n]{0,80}?\b(?:absent|absence|missing|unavailable|"
    r"not\s+(?:present|found|recovered|collected|available|there|exist\w*)|"
    r"(?:was|were|is|are)\s+not\s+(?:in|on|part\s+of)\b|"
    r"do(?:es)?\s+not\s+exist|never\s+(?:written|created|existed))"
    r"|\b(?:absent|absence\s+of|missing|unavailable|not\s+(?:present|found|"
    r"recovered|collected))\b[^.;\n]{0,60}?(?=ARTIFACT))"
    .replace("ARTIFACT", _DISK_RESIDENT_RE.pattern[4:])
)


# An absence stated by its grammar, whatever its subject (no family or
# artefact word): the host-bound test of _absence_before_container_opened.
# Arms: a determiner (no, zero, none, nothing, neither) and up to eight
# words that are no conjunction before an existence predicate, except after
# "with". "with no <noun> <participle>" has two readings: the absolute of
# an absence ("ended with no logs found") and a property of the noun before
# "with", which the participle or an auxiliary then belongs to ("a binary
# with no publisher found in C:\ProgramData", "a process with no parent was
# observed"). It is the absence only where the clause has its verb before
# "with", read from position, the words between taking no auxiliary:
# "with nothing/none <participle>" (a pronoun names no property); "with"
# directly after an -ed word or a comma ("closed with", "is complete,
# with"); an auxiliary earlier in the clause and the participle closing the
# clause, since a participle that modifies a noun carries a complement or
# stands in a clause with no verb ("is clean with no malware found.",
# against "Process with no parent observed."). Then: "no
# evidence/indication/sign/hits/..."; an auxiliary, not and a predicate;
# did/does/could not and a yield verb (contain, show, ...); never and a
# predicate; "not found", "does not exist", "there is no"; a source's or a
# search's yield verb and no/nothing/none/zero ("the log shows no", "the
# scan detected no", "left no logs"); absent/missing/unavailable after a
# copula, "absent/missing from", "absence of"; German kein and a predicate,
# "gibt es kein", nicht and a predicate, fehlt/fehlen.
# Limits, both directions: a predicative "unavailable"/"absent" of what is
# no source ("the service was unavailable from 02:00", "was absent on
# leave"), "contains no <property>" ("contains no obfuscation"), a dative
# "fehlt" ("dem Konto fehlt die MFA") and "zero" as a modifier ("a zero day
# exploit was found"), "was not found to be <property>", "left no doubt",
# "is not missing", an imperative ("verify that no account was created"),
# a property after "-ed with" or a comma ("created with no password
# recorded in the SAM", ", with no publisher listed in its version
# resource,"), one whose participle closes the clause after an auxiliary
# ("is a DLL with no export table found.") and one with an adverb between
# "with" and the determiner ("with apparently no signature was found")
# match, which costs one open call or leaving the sentence out while the
# host's image awaits its first open; "were not on <host>", "<verb> no
# <noun>" with a verb outside the yield list ("raised no alert"), an
# activity absence ("never logged on to", "did not access", "no ... took
# place"), "<host> has no <source>", "<source> are empty", a verbless
# "No <noun> in <place>" and the absolute where neither position holds
# ("came back with no web shell found", "is done with no web shell found
# on <host>", "was searched for the dropper with no copy found on the
# volume") do not match and are left to the family test.
_PREDICATE = (r"(?:found|present|detected|observed|identified|located|recovered|discovered|seen|recorded|"
              r"written|created|listed|collected|available|exist(?:s|ed)?)")
_CONJUNCTION = r"and|but|or|which|that|while|after|before|yet|so|because"
_AUXILIARY = r"was|were|is|are|has|have|had|been|be|could|can"
_NOT_CONJUNCTION = r"(?:(?!(?:" + _CONJUNCTION + r")\b)[\w$][\w.$:\\/'-]*\s+)"
_NOT_CLAUSE_WORD = r"(?:(?!(?:" + _CONJUNCTION + r"|" + _AUXILIARY + r")\b)[\w$][\w.$:\\/'-]*\s+)"
_YIELD = (r"(?:show(?:s|ed)?|contain(?:s|ed)?|hold(?:s)?|held|left|return(?:s|ed)?|yield(?:s|ed)?|list(?:s|ed)?|"
          r"record(?:s|ed)?|found|detected|observed|identified|located|recovered|discovered|saw|revealed|produced)")
_WITH_NO = r"with\s+(?:no|zero|none|nothing|neither)\s+" + _NOT_CLAUSE_WORD + r"{0,8}?" + _PREDICATE
_CLAUSE_ABSENCE_RE = re.compile(
    r"(?i)\bwith\s+(?:nothing|none)\s+" + _NOT_CLAUSE_WORD + r"{0,8}?" + _PREDICATE + r"\b"
    r"|(?:\b\w+ed\s+|,\s*)" + _WITH_NO + r"\b"
    r"|\b(?:" + _AUXILIARY + r")\s+" + _NOT_CONJUNCTION + r"{0,8}?" + _WITH_NO
    + r"(?=\s*(?:[.;:!?),]|$)|\s+(?:and|but|or|so|yet)\b)"
    r"|(?<!\bwith\s)\b(?:no|zero|none|nothing|neither)\s+" + _NOT_CONJUNCTION + r"{0,8}?"
    r"(?:(?:was|were|is|are|has|have|had)\s+(?:been\s+)?|(?:could|can)\s+be\s+)?" + _PREDICATE + r"\b"
    r"|\bno\s+(?:evidence|indications?|signs?|traces?|hits?|matches?|results?|records?|entries)\b"
    r"|\b(?:was|were|is|are|be|been|could|can|did|does|do)\s+not\s+(?:be\s+|been\s+)?" + _PREDICATE + r"\b"
    r"|\b(?:did|does|do|could|can)\s+not\s+(?:contain|show|include|hold|list|record|reveal|return|yield)\b"
    r"|\bnever\s+(?:been\s+)?" + _PREDICATE + r"\b|\bnot\s+found\b|\bdo(?:es)?\s+not\s+exist\b"
    r"|\bthere\s+(?:is|are|was|were)\s+no\b"
    r"|\b" + _YIELD + r"\s+(?:no|nothing|none|zero)\b"
    r"|\b(?:is|are|was|were|be|been|remains?|remained)\s+(?:\w+\s+)?(?:absent|missing|unavailable)\b"
    r"|\b(?:absent|missing)\s+from\b|\babsence\s+of\b"
    r"|\bkein\w*\s+" + _NOT_CONJUNCTION + r"{0,5}?(?:(?:wurden?|ist|sind|war(?:en)?)\s+)?"
    r"(?:gefunden|vorhanden|beobachtet|festgestellt)\b"
    r"|\bgibt\s+es\s+kein\w*|\bnicht\s+(?:gefunden|vorhanden|beobachtet|festgestellt)\b|\bfehl(?:t|en)\b"
)


def _absence_before_container_opened(ctx) -> Optional[dict]:
    """Refuse an absence while an image it rests on was never opened.

    Each sentence of the description and of the supporting evidence that
    states an absence (_CLAUSE_ABSENCE_RE or _ASSERTS_ABSENCE_RE over the
    analyst's own words) is bound to the case hosts it names, else to the
    finding's host:
      a. a bound sentence is judged on the images a statement about its
         hosts rests on (core.evidence_access.pending_media_for_hosts: the
         hosts' own, every image the Evidence Links give no host, and the
         ones the sentence names by label). One that no call opened refuses
         the claim, whatever the source, and a stated read scope ("not in
         the rows searched") does not excuse it: an image no call opened has
         no rows that were searched. objected_sentences lists every held
         description sentence; a hold from the supporting evidence alone
         quotes its first held sentence in the error.
      b. the other sentences, when they assert an absence of an artifact
         family that lives inside a disk image (_ASSERTS_ABSENCE_RE), are
         judged on the media the whole claim names and on the event-log
         search (_access_blocks_absent_escape).
      c. else a bound sentence of such a family is judged on the event-log
         search alone, its media judged in a; on the media too when a could
         not read them.
    access_failed excuses an image (collection genuinely failed). A case
    without Evidence Links and a finding without a host bind nothing: b
    alone. Limit: a host the links do not know binds only the images its
    name labels (media_named_in).
    """
    from .universal_from_truncated import analysts_words, split_sentences
    case = _case_dir(ctx)
    desc = ctx.description or ""
    supporting = getattr(ctx, "supporting_evidence", "") or ""
    own = str(getattr(ctx, "host", "") or "").strip()
    known: list = []
    if case:
        try:
            from core.forensic_citation import host_mentioned, known_case_hosts
            known = list(dict.fromkeys(known_case_hosts(case)))
        except Exception:  # noqa: BLE001 - without the links only the finding's host binds
            known = []
    bound, rest = [], []
    for written, mine in [(s, True) for s in split_sentences(desc)] + [(s, False) for s in split_sentences(supporting)]:
        words = analysts_words(written)
        hosts = []
        if _CLAUSE_ABSENCE_RE.search(words) or _ASSERTS_ABSENCE_RE.search(words):
            hosts = [h for h in known if host_mentioned(h, words)] or ([own] if own else [])
        if hosts:
            bound.append((written, hosts, mine))
        else:
            rest.append(written)
    judged = False
    if case and bound:
        try:
            held = _held_for_hosts(ctx, case, bound)
            judged = True
        except Exception:  # noqa: BLE001 - the media cannot be read: c judges them as b does
            held = None
        if held:
            return held
    # Nothing bound: the claim's own text, as it was written.
    text = " ".join(rest) if bound else desc + " " + supporting
    media = True
    if not (_DISK_RESIDENT_RE.search(text) and _ASSERTS_ABSENCE_RE.search(text)):
        text = " ".join(written for written, _h, _m in bound)
        if not (_DISK_RESIDENT_RE.search(text) and _ASSERTS_ABSENCE_RE.search(text)):
            return None
        media = not judged
    blocked = _access_blocks_absent_escape(ctx, media=media)
    if not blocked:
        return None
    # Reuse the existing refusal, but say plainly what the reader must do —
    # the finding is not wrong, it is unearned at this point in the run.
    blocked = dict(blocked)
    inner = str(blocked.get("error") or "")
    # The inner text is written for the UNCONFIRMED path; this check is
    # tier-independent, so do not mislabel a SUSPECTED claim.
    inner = inner.replace("Refusing UNCONFIRMED absence claim: ", "")
    from core.eventlog_layout import locations
    blocked["error"] = (
        f"Refusing this {ctx.tier or 'absence'} claim about disk-resident "
        f"artifacts: {inner}"
        + " Open the image and enumerate the artifact's own location "
        f"(e.g. tsk_fls over the directory holding {locations()}) before "
        "asserting it is missing. 'Not in the evidence folder' is not 'not "
        "on the disk' — the logs are inside the image."
    )
    return blocked


def _held_for_hosts(ctx, case: str, bound: list) -> Optional[dict]:
    """Step a of _absence_before_container_opened: the refusal naming the
    images no call opened that the bound sentences ``bound`` ((sentence,
    hosts, in the description)) rest on, None when none holds one. Raises
    when the media cannot be read."""
    from core.evidence_access import held_image_clause, media_hosts, open_it, pending_media_for_hosts
    media = media_hosts(case)
    images: list = []
    objected: list = []
    premises: list = []
    about: list = []
    for written, hosts, mine in bound:
        # The host's own image first: it names the host the refusal is about.
        held = sorted(pending_media_for_hosts(case, hosts, written, media=media),
                      key=lambda e: not e.get("link_host"))
        if not held:
            continue
        images += [e for e in held if all(e is not i for i in images)]
        about.append(str(held[0].get("link_host") or "") or hosts[0])
        (objected if mine else premises).append(written)
    if not images:
        return None
    first = images[0]
    whom = ", ".join(dict.fromkeys(about))
    nohost = "" if first.get("link_host") else f"; the Evidence Links give it no host, so it stands for {whom}"
    step = open_it(case, first)
    look = "; then look for the source in it (tsk_fls over its directory)" if step.startswith("Open it: ") else ""
    tier = f"{ctx.tier} " if ctx.tier else ""
    # objected_sentences names description sentences only: a hold from the
    # supporting evidence alone names its sentence here.
    quote = "" if objected else f"the supporting evidence states it ('{' '.join(premises[0].split())[:200]}'), and "
    error = (f"Refusing this {tier}absence claim about {whom}: {quote}{held_image_clause(case, images, never=True)}"
             f"{nohost}, so what it holds is unknown and no source can be called absent from it. {step}{look}. "
             "Or leave the absence out.")
    out = {"success": False, "gate": "negative_completeness", "detail_gate": "access_not_opened",
           "description": ctx.description, "confidence": ctx.confidence, "error": error}
    if objected:
        out["objected_sentences"] = objected
    return out


# The shape of an absence claim, whatever its subject. Kept broad on purpose:
# the check that uses it fires only when such a claim rests on a program that
# could not run, so a false positive here costs nothing.
_ABSENCE_SHAPE_RE = re.compile(
    r"(?i)\b(?:no|not|never|none|zero)\b[^.;]{0,80}?"
    r"\b(?:found|present|detected|observed|identified|located|recovered|"
    r"discovered|evidence|indication|traces?|hits?|matches?|results?)\b"
    r"|\babsen(?:t|ce)\b|\bnot found\b"
)

# How a call that could not run because its program is not installed looks
# in the trace: the executor's spawn failure, or a wrapper's refusal.
_PROGRAM_MISSING_RE = re.compile(
    r"(?i)(?:^|\W)tool not found\b|program_missing|is not installed\b"
)


def _program_of(entry: dict) -> str:
    cmd = str(entry.get("cmd") or "")
    if cmd.startswith("<py>:"):
        rest = cmd[5:].split()
        return rest[0] if rest else ""
    head = cmd.replace("sudo ", "", 1).split()
    return head[0].rsplit("/", 1)[-1] if head else ""


def _program_missing(entry: dict) -> bool:
    if entry.get("success"):
        return False
    blob = f"{entry.get('stderr') or ''} {entry.get('stdout_excerpt') or ''}"
    return bool(_PROGRAM_MISSING_RE.search(blob))


def _absence_on_unavailable_program(ctx) -> Optional[dict]:
    """An absence claim that rests on a search which never ran.

    A program that is not installed establishes nothing: "not found" after
    the extractor failed to start is a gap in capability, not a negative
    result. Two ways the claim can rest on such a call — it cites one, or a
    recent call to a program the claim itself names failed for that reason.
    Either way the honest record is a limitation, which the report carries
    in its own section; a finding is refused.
    """
    desc = ctx.description or ""
    if not _ABSENCE_SHAPE_RE.search(desc):
        return None
    by_call_id = getattr(getattr(ctx, "idx", None), "by_call_id", None) or {}
    cids = list(getattr(ctx, "input_call_ids", None) or [])
    linked = getattr(ctx, "linked_call_id", 0)
    if linked and linked not in cids:
        cids.append(linked)
    candidates: list[dict] = [by_call_id.get(c) or {} for c in cids]
    low = desc.lower()
    for entry in (getattr(ctx, "window", None) or []):
        if entry.get("type") != "tool_call" or entry in candidates:
            continue
        prog = _program_of(entry).lower()
        if prog and len(prog) >= 3 and prog in low:
            candidates.append(entry)
    missing = [e for e in candidates if e and _program_missing(e)]
    if not missing:
        return None
    named = sorted({_program_of(e) for e in missing if _program_of(e)})
    ids = [e.get("call_id") for e in missing]
    return {
        "success": False,
        "error": (
            f"Refusing this absence claim: it rests on {', '.join(named) or 'a program'} "
            f"which is not installed (call {ids[0]} failed to start). A search "
            "that could not run establishes nothing about what is absent. "
            "Record the gap as a limitation instead — state which program was "
            "unavailable and what it would have examined — or install it and "
            "re-run before concluding absence."
        ),
        "description": ctx.description,
        "confidence": ctx.confidence,
        "gate": "negative_completeness",
        "detail_gate": "absence_on_unavailable_program",
        "unavailable_programs": named,
        "failed_call_ids": ids,
    }


# ── an absence over a read that could not carry it ───────────────────────
# A table call that filtered or grouped on a column no row holds a value in
# is stamped in the trace (result_meta.void_sources, read by
# core.evidence_items.void_reads): its zero is what the table gives whatever
# happened. A record that states the asked value's absence over that table
# states what no read showed. void_absences finds such clauses from the
# trace alone (no gate context, so a composed answer can be checked with it
# too); _absence_on_void_read is the record gate around it.
#
# Tables, columns and values are only ever taken from the trace. Every word
# list below is English grammar (negation, concluding, the condition of a
# cell, the position a source is named in), none is knowledge about a case.
# German is not read by these lists (the shared absence grammar reads it).
_V_STOP = r"(?!\s(?:and|but|so|while|yet|because|since)\s)"
_V_TAIL = rf"(?:{_V_STOP}[^,;:])*"
# Four kinds of verb say what a read can carry. Negated, a verb of the
# first leaves the question open whatever follows ("does not exclude
# contact", "does not mean ...", "is not proven"). A verb of the second
# reports the read or an event when it takes an object ("does not show a
# connection" is an absence, "did not establish a connection" an event) and
# states a limit only before whether/if/that or under an inability
# ("cannot show"). The third are the passives of using a result ("cannot
# be used as ..."); a verb of perception among them (read, viewed,
# considered) is one only before what it is taken for ("read as ...",
# "interpreted to mean ..."), else it reports the read ("could not be read
# from either export"). The fourth are the verbs of running a read: one
# that could not be run ("cannot be searched for X", "could not check")
# found nothing and states nothing. A search verb (find, see, locate) is in
# none: "could not find X" reports a search.
_V_OPEN = (r"(?:exclude[sd]?|rule[sd]?\s+(?:[\w.-]+\s+){0,3}?(?:out|in)|means?|meant|prove[sdn]?|tells?|told|"
           r"refute[sd]?|disprove[sdn]?|impl(?:y|ies|ied)|conclude[sd]?|infer(?:s|red)?)")
_V_COMP = (r"(?:show(?:s|n|ed)?|sa(?:y|ys|id)|confirm(?:s|ed)?|indicate[sd]?|reveal(?:s|ed)?|demonstrate[sd]?|"
           r"support(?:s|ed)?|verif(?:y|ies|ied)|establish(?:es|ed)?|determine[sd]?|decide[sd]?|settle[sd]?|"
           r"answer(?:s|ed)?|know[ns]?|learn(?:s|ed|t)?|assess(?:es|ed)?|judge[sd]?|resolve[sd]?|address(?:es|ed)?|"
           r"speak\s+to|contribute[sd]?\s+to)")
_V_USE = (r"(?:used|relied\s+(?:up)?on|taken|treated|cited|counted|drawn|trusted|"
          r"(?:read|interpreted|understood|regarded|viewed|considered)"
          rf"(?=\s+(?:(?:\w+\s+)?as\b|to\s+(?:{_V_OPEN}|{_V_COMP})\b)))")
_V_RUN = (r"(?:search(?:ed)?|quer(?:y|ied)|check(?:ed)?|examine[d]?|test(?:ed)?|filter(?:ed)?|inspect(?:ed)?|"
          r"evaluate[d]?|analy[sz]e[d]?|review(?:ed)?)")
_V_ANY = rf"(?:{_V_OPEN}|{_V_COMP}|{_V_USE}|{_V_RUN})"
_V_DENY = r"(?:exclude[sd]?|rule[sd]?\s+out|refute[sd]?|disprove[sdn]?)"
_V_NOT = r"(?:\s+not|n['’]t)"
# A negated auxiliary up to its verb: only adverbs and "be" stand between.
_V_AUX = (rf"(?:do|does|did|is|are|was|were|has|have|had){_V_NOT}\s+"
          r"(?:(?:\w+ly|yet|been|be|itself|alone|therefore|thus)\s+){0,2}?")
# The words of a "no ..." phrase up to its modal. A word that opens a clause
# of its own ends the phrase: the modal after it is that clause's ("no host
# connected to X as can be verified" states the absence). A word test, no
# parse: a reduced relative ("no host connected to X can be shown") reads
# as the phrase.
_V_PHRASE = (r"(?:(?!\s(?:and|but|so|while|yet|as|which|that|who|whom|whose|when|where|because|since|if)\s)"
             r"[^,;:]){0,60}?")
# What a result is worth as evidence, what a source is fit for, what can be
# done with it. Negated, such a word rates the read ("is not conclusive",
# "not reliable for X", "not assessable"). A word for what a search gave
# (successful, positive, evident, found) is none of them: negated it is the
# absence. A word of amount (_V_AMOUNT) rates a read only by what it is not
# enough for ("not sufficient to judge whether", "not an adequate source");
# bare it measures the event ("traffic to X was not significant").
_V_WORTH = (r"(?:conclusive|definitive|decisive|dispositive|probative|indicative|informative|meaningful|"
            r"reliable|dependable|trustworthy|usable|useful|helpful|valid|"
            r"suitable|interpretable|assessable|determinable|verifiable|answerable|decidable|knowable|testable|"
            r"checkable|provable)")
_V_AMOUNT = r"(?:sufficient|adequate|enough|significant)"
_V_KNOWN = (r"(?:information|insight|basis|conclusions?|inferences?|statements?|determinations?|assessments?|"
            r"verdicts?|judge?ments?)")
# The names of a read, for a word of worth before one ("not a valid test").
_V_READ = r"(?:source|basis|test|check|measure|read|query|search|pivot|filter)"
# A negation as the subject of a hedge. One that names the read's own
# output ("the lack of hits for X", "zero rows", "no matches", "the zero for
# X") is a result: any hedge after it rates that result, so the hedge starts
# at the subject. One that names an event ("the absence of any connection
# to X", "zero connections") joins only a hedge that rates it or names the
# question (_V_RATES): before a hedge that takes an object (_V_DECLINES) the
# object may be another conclusion ("the absence of any connection to X
# does not mean the address is harmless"), and the absence stays stated.
# The words up to the hedge are taken as the subject's own (a word test, no
# parse, with the bound and the limit of _V_PHRASE). Limit: a result
# subject before a hedge that declines another conclusion, and an event
# subject before "is not evidence/proof that <another conclusion>", pass.
_V_UNIT = r"(?:match(?:es)?|hits?|rows?|results?|records?|entr(?:y|ies)|lines?|groups?|occurrences?)"
_V_SOME = r"(?:(?:any|the|a|an)\s+)?(?:(?:matching|matched|such|corresponding)\s+)?"
# A count of zero, as the word or as the numeral: every rule reads the two
# alike. The numeral stands alone, no part of a number, an address, a time
# or a path.
_V_ZERO = r"(?:\bzero|(?<![\w.:/-])0)"
_V_RESULT_SUBJECT = (rf"\b(?:(?:(?:lack|absence)\s+of|zero|no|0)\s+{_V_SOME}{_V_UNIT}"
                     rf"|{_V_ZERO}(?=\s+(?:for|over|in|on|from)\b))\b{_V_PHRASE}")
_V_NEG_SUBJECT = rf"(?:\b(?:(?:lack|absence)\s+of|{_V_ZERO})\b{_V_PHRASE}|{_V_RESULT_SUBJECT})"
_V_NEG = r"(?:\b(?:can)?not|n['’]t)"
# A rating may be said through a verb of holding ("should not be considered
# conclusive", "cannot be regarded as evidence of ...").
_V_HELD = r"(?:(?:be|been|considered|regarded|deemed|viewed|as)\s+){0,3}"
# An inability up to its verb ("cannot", "is unable to", "does not let us").
_V_UNABLE = (rf"\b(?:can\s*not|can['’]t|could{_V_NOT}|(?:unable|not\s+able|not\s+possible|impossible)\s+to"
             rf"|(?:do|does|did){_V_NOT}\s+(?:let|allow|permit|enable))\s+(?:\w+\s+){{0,2}}?(?:be\s+)?")
# What a reader must not do, up to its verb.
_V_MUST = rf"\b(?:must|should|shall|may|ought\s+to|needs?\s+to){_V_NOT}\s+(?:\w+ly\s+)?(?:be\s+)?"
# A hedge that says what its subject is worth as evidence, or names the
# question as open.
_V_RATES = (
    # a reporting verb, negated or under an inability, before whether/if; negated over an absence
    rf"\b{_V_AUX}{_V_COMP}\s+(?:\w+\s+)?(?:whether|if|either\s+way|(?:an?\s+|the\s+|any\s+)?absence)\b"
    rf"|{_V_UNABLE}{_V_COMP}\s+(?:\w+\s+)?(?:whether|if|either\s+way)\b"
    # "says/means/proves nothing"; "shows nothing of X" reports the read and is none
    rf"|\b(?:says?|said|tells?(?:\s+us)?|proves?|means?|establish(?:es)?|impl(?:y|ies))\s+nothing\b"
    # "shows nothing either way"
    rf"|\bnothing\s+(?:either\s+way|for\s+or\s+against)\b"
    # "is not a (valid) negative"; a count held against zero ("is not above zero") is the absence
    rf"|\b(?:is|are|was|were)\s+(?:therefore\s+|thus\s+)?not\s+(?:an?\s+|the\s+)?(?:\w+\s+){{0,2}}?"
    rf"(?:absence|negative|(?<!above\s)(?<!over\s)(?<!than\s){_V_ZERO}|proof|answer)\b"
    # the absence named as what the result is not ("reflects the parse rather than an absence of traffic")
    rf"|\b(?:rather\s+than|instead\s+of)\s+(?:an?\s+|the\s+|any\s+)?(?:\w+\s+)?(?:absence|lack|negative)\b"
    # the same through a verb of use ("should not be read as a negative", "cannot be taken as an absence"):
    # the two words name the one conclusion the read cannot carry, "as proof that ..." may name another
    rf"|(?:{_V_UNABLE}|{_V_MUST}){_V_USE}\s+(?:\w+\s+)?as\s+(?:an?\s+|the\s+)?(?:\w+\s+)?(?:absence|negative)\b"
    # a negated word of worth, said of the read ("is not conclusive") or before a name of the read ("not a
    # valid test"), not before what a read finds ("not a reliable trace of X")
    rf"|{_V_NEG}\s+(?:(?:\w+ly|very|yet|itself|alone|therefore|thus)\s+){{0,2}}?{_V_HELD}{_V_WORTH}\b"
    rf"|{_V_NEG}\s+(?:an?|the)\s+(?:{_V_WORTH}|{_V_AMOUNT})\s+{_V_READ}\b"
    # the verb may sit in the clause before a "therefore" ("is therefore not evidence ...")
    rf"|(?:{_V_NEG}\s+{_V_HELD}evidence\s+(?:for\s+or\s+against|either\s+way|of|that|for|against|about|the|an?|any)"
    rf"|\bno\s+evidence\s+(?:for\s+or\s+against|either\s+way))\b")
# A hedge that declines what its object names.
_V_DECLINES = (
    # an inability with any of the verbs
    rf"{_V_UNABLE}{_V_ANY}\b"
    # a negated verb that leaves the question open, with its auxiliary or without ("X: not ruled out"); a
    # reporting verb before "that"
    rf"|\b(?:{_V_AUX}|not\s+(?:(?:\w+ly|yet)\s+)?){_V_OPEN}\b"
    rf"|\b{_V_AUX}{_V_COMP}\s+(?:\w+\s+)?that\b"
    # a negated verb of proof with any object, said of the evidence or a read ("the evidence does not
    # establish any contact"); said of an actor it is the event ("the host did not establish a connection"),
    # and a verb that reports what the data holds ("does not show any connection") states the absence
    rf"|\b(?:evidence|data|exports?|logs?|outputs?|tables?|files?|sources?|results?|reads?|search(?:es)?|"
    rf"quer(?:y|ies)|this|that|it)\s+(?:[\w.-]+\s+){{0,2}}?{_V_AUX}"
    rf"(?:establish(?:es|ed)?|demonstrate[sd]?|verif(?:y|ies|ied)|confirm(?:s|ed)?|determine[sd]?)\b"
    # neither/nor: under a modal with any two verbs; else beside a verb that denies, which parks the question
    # ("does neither show nor confirm" reports the read)
    rf"|\b(?:can|could)\s+neither\s+{_V_ANY}\s+nor\s+{_V_ANY}\b"
    rf"|\bneither\s+(?:(?:{_V_OPEN}|{_V_COMP})\s+nor\s+{_V_DENY}|{_V_DENY}\s+nor\s+(?:{_V_OPEN}|{_V_COMP}))\b"
    # a negated amount before what it is not enough for ("not sufficient to judge whether", "not enough for a
    # conclusion")
    rf"|{_V_NEG}\s+(?:\w+ly\s+)?{_V_AMOUNT}\s+(?:\w+\s+){{0,2}}?"
    rf"(?:to\s+(?:\w+\s+)?{_V_ANY}|for\s+(?:an?\s+|any\s+)?(?:\w+\s+)?{_V_KNOWN})\b"
    # what a reader must not do with it ("should not be read as a negative")
    rf"|{_V_MUST}{_V_ANY}\b"
    # an inability before a verb of being there ("so the address cannot appear there"): what the source is
    # unfit to hold; a search that could not find it ("could not be found") stays an absence
    rf"|{_V_UNABLE}(?:appear|occur|show\s+up|be\s+(?:present|recorded|logged|listed))\b")
# What a clause says a read cannot carry, or what a reader must not do with
# it: no unseen row and no empty column makes it false, so the negation in
# it is no absence. The words go to the clause's end, or to the next "and"
# or "because", where an absence of its own can follow ("cannot be
# confirmed as ... because no host connected to it"). The rules after the
# first two lines say what is not known in words that can also draw the
# conclusion ("zero rows for X leave no basis for the claim"): the subject
# before them stays read.
_V_HEDGE_RE = re.compile(
    rf"(?i)(?:{_V_NEG_SUBJECT})(?:{_V_RATES}){_V_TAIL}"
    rf"|(?:{_V_RESULT_SUBJECT})?(?:{_V_DECLINES}|{_V_RATES}){_V_TAIL}"
    # "no way to/of" with any verb
    rf"|\bno\s+(?:\w+\s+)?(?:way|means)\s+(?:to|of)\b{_V_TAIL}"
    # "no ... can be shown", "nothing can be concluded", "no statement ... is possible": the phrase's own modal
    rf"|\b(?:no|none|neither|nothing)\b{_V_PHRASE}\b(?:(?:can|could)\s+(?:\w+ly\s+)?(?:be\s+)?{_V_ANY}"
    rf"|(?:is|are|was|were)\s+possible)\b{_V_TAIL}"
    # "nothing in the export rules out contact": no denial is as open as a denied denial
    rf"|\b(?:nothing|none)\b{_V_PHRASE}\b{_V_DENY}\b{_V_TAIL}"
    # "follow" as inference only: "a connection did not follow" is an event
    rf"|\b(?:nothing\s+(?:\w+ly\s+)?follows?|(?:does|did){_V_NOT}\s+follow\s+(?:that|from))\b{_V_TAIL}"
    # the nouns of knowing and of worth; "no answer for X" can be an event and needs its own preposition
    rf"|\bno\s+(?:\w+\s+)?{_V_KNOWN}\s+(?:about|on|into|regarding|as\s+to|for|whether|either\s+way|can|could|"
    rf"is\s+possible)\b{_V_TAIL}"
    rf"|\bno\s+(?:\w+\s+)?(?:(?:visibility|bearing)\s+(?:of|on|into|over|for)|weight"
    rf"|(?:evidential|evidentiary|probative)\s+(?:value|worth|force))\b{_V_TAIL}"
    rf"|\bno\s+(?:\w+\s+)?answer\s+(?:about|on|regarding|as\s+to|whether|either\s+way)\b{_V_TAIL}"
    # "does not allow a conclusion", "a statement on X is not possible"
    rf"|\b{_V_AUX}(?:allow|permit|support|warrant|justif(?:y|ie)|enable|give|provide|offer|yield)(?:s|ed)?\s+"
    rf"(?:us\s+)?(?:an?\s+|any\s+)?(?:\w+\s+)?{_V_KNOWN}\b{_V_TAIL}"
    rf"|\b{_V_KNOWN}\b{_V_PHRASE}\b(?:is|are|was|were){_V_NOT}\s+(?:\w+ly\s+)?possible\b{_V_TAIL}"
    # any other thing a reader must not do
    rf"|\b(?:must|should|shall|may|ought\s+to|needs?\s+to){_V_NOT}\b{_V_TAIL}"
    # an indirect question asserts nothing ("whether X was contacted is not answered by ...")
    rf"|\bwhether\b(?!\s+or\s+not\b){_V_TAIL}")
# What a search of a table's text returned, said of the search ("a grep
# for X returned 0 hits", "the string does not appear anywhere in the raw
# file"): it read the bytes, not the column, so an empty column does not
# void it, and it states the search's own result (match, hit, row), not
# what happened. "A grep found no connection" names no unit of the search
# and stays an absence; so does a search of unnamed kind ("the searches
# did not find X"), which may be the filter on the empty column.
_V_TEXT_READ_RE = re.compile(
    r"(?i)\b(?:(?:[a-z]+_)*(?:greps?|strings?)|raw(?:[- ]text)?\s+(?:search(?:es)?|scans?|reads?)|text\s+search(?:es)?)\b"
    r"[^;:]{0,80}?\b(?:(?:(?:does|did|do)\s+not|never)\s+(?:appears?|occurs?|match(?:es)?|shows?\s+up)\b"
    r"[^;:]{0,60}?\b(?:raw|file|text|bytes|data|export|log|rows?|cells?)\b"
    r"|(?:matche[sd]?|found|returned|gave|hit)\s+(?:nothing|none|0|zero|no)\s*"
    r"(?:match(?:es)?|rows?|hits?|results?|entr(?:y|ies)|records?|lines?|occurrences?)?"
    r"(?:\s+of\s+(?:the\s+)?(?:[\w.:/'\"-]+\s+){0,2}?[\w.:/'\"-]+)?(?=\s*(?:$|[,.;)]|\b(?:in|across|"
    r"within|for|on|anywhere|there)\b))"
    r"|(?:0|zero)\s+(?:matches|hits|rows|occurrences))"
    r"|\bno\s+occurrences?\s+of\s+(?:the\s+)?(?:string|pattern|term|text)\b[^;:,]{0,40}?\b(?:raw|file|text|bytes)\b"
    r"(?:\s+(?:file|text|bytes|data))?")
# A parenthesis that carries its clause on ("(or in the other export)").
_V_CARRIES_RE = re.compile(r"(?i)^\(\s*(?:or|and|nor|also|plus|likewise|as\s+well\s+as|as\s+in|same)\b")
# Any negated predicate. Read only in a clause that covers a void table and
# is bound to a value asked on its empty column, so the breadth costs
# nothing elsewhere (the argument of _ABSENCE_SHAPE_RE). "cannot" is the
# negation written as one word (what is left of it after the hedges is a
# search or an event that could not be: "cannot be found"), "the absence
# of" the negation said as a noun.
_V_ABSENCE_RE = re.compile(
    r"(?i)(?<!or\s)\b(?:can)?not\b(?!\s+only\b)|n['\u2019]t\b|\b(?:never|nothing|neither|nor|nowhere)\b"
    # zero before a word is a count ("zero rows hold it", "0 connections to X"), not the name of a result ("the
    # zero over that table", "the CORP-FW01 zero has no weight") and not the low end of a range ("rows 0 to 40").
    # Limit: a numeral that numbers the word before it ("session 0 traffic", "at 0 UTC offset") reads as a count.
    rf"|(?<!the\s)(?<!this\s)(?<!that\s)(?<!its\s)(?<!\ba\s){_V_ZERO}\s+"
    r"(?!(?:over|is|was|has|have|had|does|did|can|could|cannot|should|must|may|might)\b|(?:to|and|or)\s+\d)[^\W\d]"
    r"|\b0\s+(?:rows?|matches|hits|results?|records?|entries|groups?|lines?)\b"
    r"|\b(?:absent|missing)\s+from\b|\black(?:s|ed|ing)?\b|\babsence\s+of\b|\bnon-?existent\b"
    r"|\b(?:free|devoid)\s+of\b")
# A count of zero as the predicate that ends its clause: the whole clause
# after a colon or a dash ("Connections to X in either export: 0"), or after
# a form of "be" or "=" ("the number of connections to X was 0"). Limit:
# another verb of amount is not read ("totalled 0"), and any quantity said
# so of a clause bound to the value is read as its count ("the return code
# of the filter for X was 0").
_V_ZERO_ENDS_RE = re.compile(rf"(?i)(?:^|(?:\b(?:is|are|was|were|be|been)|=)\s+)\W*{_V_ZERO}\W*$")
# A clause without a term of its own states the asked value's absence only
# when it points back at it (a pronoun, a bare "none" or a participant named
# with "the" after the negation, an elliptical neither/nor) or reports a
# search result without saying of what; "the export records no
# destinations" does neither and says what the source lacks. A clause that
# points back means whatever the text names, inside a hedge too ("could not
# confirm a connection to X; the address appears in neither export"); a bare
# result is bound only to what the text asserts ("returned no rows, so it
# cannot show whether X was contacted" is the limitation). A pronoun as the
# subject before the negation ("It does not appear") is not read: it is
# the source as often as the value (pinned as a limit).
_V_SOURCE_NOUN = r"(?:exports?|logs?|outputs?|tables?|files?|sources?|columns?|fields?|reads?|calls?|results?|rows?)"
_V_REFERS_RE = re.compile(
    rf"(?i)\b(?:it|them|such|either|same|likewise|too)\b|\b(?:this|that|these|those)\b(?!\s+{_V_SOURCE_NOUN}\b)"
    rf"|\bnone\b(?!\s+of\s+(?:(?:the|its|their|these|those|all)\s+)*{_V_SOURCE_NOUN}\b)"
    # "from the CORP-FW01 export" names a source, "to the address" a participant
    rf"|\b(?:to|with|from|by|for|of|against|towards?)\s+the\s+"
    rf"(?!(?:(?!(?:in|on|of|from|to|for|at|by|with)\b)[\w.-]+\s+){{0,3}}?{_V_SOURCE_NOUN}\b)\w+")
_V_RESULT_RE = re.compile(
    r"(?i)\b(?:nothing|none)\b|\bnot\s+found\b|\b(?:no|zero|0)\s+(?:(?:matching|such|corresponding|other|further)\s+)?"
    + _V_UNIT + r"\b")
_V_ELLIPSIS_RE = re.compile(r"(?i)^\W*(?:and\s+)?(?:neither|nor)\b")
# An absence that is only a read's own zero, as its asserted words open: a
# zero of a search's unit ("0 hits", "no rows matched"), or nothing / none /
# not found in a clause with a verb of a result ("returned nothing"), or a
# text the table does not hold ("has no X string"). An event's absence ("no
# host connected", "nothing connected to X") is none.
_V_BARE_RE = re.compile(rf"(?i)^\W*(?:((?:no|zero|0)\s+{_V_SOME}{_V_UNIT}\b|no\s+(?:[^\s,;:]+\s+)?strings?\b)"
                        r"|((?:nothing|none)\b)|not\s+found\b)")
# What says a zero carries nothing (_V_HEDGE_RE's ratings and declines), or
# holds it to less than it seems to show ("this only confirms ...", "shows
# only that ..."). The latter takes back a read's own zero and hedges nothing
# else: what it says is shown is still said ("shows only that no host
# connected to X" states the absence).
_V_DISCOUNT_RE = re.compile(rf"(?i){_V_RATES}|{_V_DECLINES}|\b(?:only|merely|just)\s+{_V_COMP}\b|\b{_V_COMP}\s+only\b")
_V_RESULT_VERB_RE = re.compile(r"(?i)\b(?:found|matched|returned|came\s+back|gave|yielded)\b")
# What a source lacks, said with a verb of holding ("its export holds no
# destination data", "it does not record the field", "the log lacks it"). A
# count of its rows or results ("has no rows before 10:00") is a read's
# result and no lack. Read only in a clause after a contrast word, of the
# source a read's own zero was said of (void_absences).
_V_LACKS_RE = re.compile(
    rf"(?i)\b(?:(?:holds?|held|has|had|have|records?|recorded|contains?|contained|carr(?:y|ies|ied)|logs?|logged|"
    rf"lists?|listed|stores?|stored|captures?|captured|includes?|included)\s+(?:no|nothing|{_V_ZERO})\b"
    rf"(?!\s+(?:[\w-]+\s+)?{_V_UNIT}\b)"
    rf"|(?:do|does|did){_V_NOT}\s+(?:hold|have|record|contain|carry|log|list|store|capture|include)\b"
    r"|\black(?:s|ed)?\b(?!\s+of\b))")
# A clause opened by a contrast takes back what the clause before it said
# ("has no row with X, but its export holds no destination data").
_V_CONTRAST_RE = re.compile(r"(?i)^\W*(?:but|yet|however|although|though|whereas|still)\b")
# What a source is called without its name: a pronoun or a noun of a source.
_V_SOURCE_REF_RE = re.compile(r"(?i)\b(?:it|its|they|their|them)\b|\b(?:the|this|that|these|those)\s+(?:[\w-]+\s+)?"
                              r"(?:exports?|logs?|files?|tables?|sources?|columns?|fields?)\b")
# The first words of a sentence that point back at a read's result ("That is
# not evidence ...", "This zero ...", "The result is inconclusive").
_V_POINTER_RE = re.compile(r"(?i)^\W*(?:this|that|it|these|those|such|the\s+(?:same\s+)?(?:\w+\s+)?"
                           r"(?:result|zero|search|grep|query|match(?:es)?|hits?))\b")


def _bare_result(clause: str, absent: str, own: bool = False) -> bool:
    """The clause's absence (``absent``, _absence_in) is a read's own zero
    (_V_BARE_RE) and no further negation follows it. With ``own``, a nothing /
    none counts only as the read's own count (_V_OWN_COUNT_RE): "found nothing
    connected to X" is an event the read is said to show."""
    from .universal_from_truncated import _P_ABSENCE_RE
    m = _V_BARE_RE.match(absent)
    rest = absent[m.end():] if m else ""
    return bool(m and (m.group(1) or _V_RESULT_VERB_RE.search(clause))
                and not (own and m.group(2) and not _V_OWN_COUNT_RE.match(absent))
                and not (_V_ABSENCE_RE.search(rest) or _P_ABSENCE_RE.search(rest)))
# A clause after a colon or a dash whose asserted words open with the
# negation has its subject before the colon ("X: not observed in either
# export"). A negated predicate (group 1) is said of the value those words
# state. Where they only hedge about the value and name a source, it is the
# reason of the hedge and said of the source ("CORP-FW01 cannot show
# whether X was contacted: not parsed"; limit: "...: never seen there"
# passes too); where they name no source, of the value the hedge names.
# "no ..." may be what a source lacks ("CORP-FW01: no destinations"), so it
# is said of the words before the colon only when they name no source.
_V_HEADLESS_RE = re.compile(r"(?i)^\W*(?:(not|never|absent|missing)|no|none|nothing|zero|0)\b")
# A pronoun stands for a source only where a source stands: a scope ("its
# rows", "in it", "there", not existential) or the subject of a verb of
# holding or showing ("it shows no connection", "it has no row"). As the
# subject of the event ("it was never contacted") or its object ("connected
# to it") it is the value as often as the source and carries none. Rows
# with a determiner as the clause's subject ("all 120 rows show ...", "the
# rows hold ...") are the rows of the source before them, as "its rows". A
# verb of being in a record with no place after it ("X does not appear.",
# "is not listed") leaves its place unsaid: the source before it, as "there".
_V_SOURCE_VERB = (r"(?:show(?:s|ed)?|holds?|held|records?|recorded|contains?|contained|lists?|listed|logs?|logged|"
                  r"ha[sd]|have|carr(?:y|ies|ied)|includes?|included|stores?|stored|captures?|captured|returns?|"
                  r"returned|lacks?|lacked|reveals?|revealed|yields?|yielded|gives?|gave)")
_V_SOURCE_SUBJECT = (r"(?:it|they)\s+(?:(?:also|still|only|likewise|itself|themselves)\s+)?"
                     rf"(?:(?:do|does|did)(?:\s+not|n['’]t)\s+)?{_V_SOURCE_VERB}\b")
_V_PRONOUN_RE = re.compile(
    rf"(?i)\b(?:its|their)\s+(?:[\w-]+\s+)?(?:{_V_SOURCE_NOUN}|records?|entr(?:y|ies)|lines?|cells?|values?|data|"
    r"contents?)\b|\b(?:in|on|within|inside)\s+(?:it|them)\b|\bthere\b(?!\s+(?:is|are|was|were|exists?|existed)\b)"
    rf"|\b{_V_SOURCE_SUBJECT}"
    r"|^\W*(?:all|every|each|the|these|those)\s+(?:\d[\d,]*\s+)?(?:rows?|records?|entr(?:y|ies)|lines?)\b"
    r"|(?:\b(?:do|does|did)\s+not\s+|\b(?:do|does|did)n['’]t\s+|\bnever\s+)(?:appear|occur|show\s+up)\W*$"
    r"|\b(?:is|are|was|were)(?:\s+not|n['’]t|\s+never)\s+(?:present|listed|logged|recorded|seen|found)\W*$")
# A clause whose subject is a read ("a regex search for X returned 0
# matches", "the pivot on dst=X returned no groups") reports that read: it
# speaks of the reads the record cites, not of all the evidence. Only where
# its absence is the read's own count (_V_OWN_COUNT_RE).
_V_READ_SUBJECT_RE = re.compile(
    r"(?i)^\W*(?!(?:no|not|none|neither|nothing|zero)\b)(?:(?:a|an|the|this|that|each|every|one)\s+)?"
    r"(?:[\w.\"'/=-]+\s+){0,3}?(?:greps?|search(?:es)?|quer(?:y|ies)|pivots?|filters?|scans?|sweeps?|extractions?|"
    r"(?:table|strings)_\w+)\b")
# A read's own count as the absence opens: a zero of a result unit or of a
# text's occurrence, up to two words before it ("0 unparsed lines", "no
# matching rows", "no reference to X"), none of its units ("none of the 120
# rows"), or nothing / none as the whole object: at the clause's end, before
# a scope or topic word ("nothing for X", "nothing regarding X") or a verb of
# what a text holds ("nothing matching X", "nothing that names X"), after at
# most one word that rates the result ("nothing suspicious", "nothing of
# note"). Anything else after it is a predicate, an event the read is said
# to show ("shows no host connected to X", "found nothing connected to X",
# "nothing indicating ...", "nothing to suggest ...", "none of the hosts"):
# said of the evidence, as in a clause with no read. The rating words are a
# closed English list; one outside it refuses.
_V_OWN_COUNT_RE = re.compile(
    rf"(?i)^\W*(?:(?:no|zero|0)\s+(?:[\w-]+\s+){{0,2}}?(?:{_V_UNIT}|references?|mentions?|instances?|traces?)\b"
    rf"|none\s+of\s+(?:(?:the|these|those|its|their)\s+)?(?:\d[\d,]*\s+)?(?:[\w-]+\s+)?{_V_UNIT}\b"
    r"|(?:nothing|none)(?:\s+(?:else|further|more|new|relevant|suspicious|unusual|notable|significant|whatsoever"
    r"|of\s+(?:note|interest|relevance|significance)))?"
    r"(?=\s*(?:[,.;:)]|$)|\s+(?:for|on|about|in|at|within|across|from|under|with|regarding|concerning)\b"
    r"|\s+(?:(?:that|which)\s+)?(?:match|contain|nam|mention|refer|equal|relat|involv|pertain)\w*\b))")
# A conclusion drawn from the count in the same clause, joined by a relative
# or a participle of a verb of concluding (", which means ...", ", meaning
# ...", ", which is consistent with ..."). A negation after it states what
# the count is taken to show and is the read's own count only when it is one
# itself (", meaning no matching entries"). A remark on the result with its
# own negation (", which is not surprising", ", which does not mean ...") is
# no conclusion. Limit: the verbs are a closed English list; a conclusion
# through another verb stays in the count.
_V_CONCLUDES_RE = re.compile(
    r"(?i),\s+(?:which\s+(?:(?:\w+ly|only|in\s+turn|would|could|can|must|may|might|should|will)\s+){0,2}"
    r"(?:(?:mean|meant|show|indicat|confirm|suggest|prov|impl|demonstrat|establish|signif|tell|told)\w*"
    r"|(?:is|are|was|were)\s+(?:\w+ly\s+)?(?:consistent|compatible|in\s+line|in\s+keeping)\s+with)"
    r"|(?:mean|indicat|confirm|show|suggest|prov|impl|demonstrat|establish|signif|tell)\w*ing)\b(?:\s+us)?"
    r"(?:\s+that)?\s*")


def _own_count_only(absent: str) -> bool:
    """The absence opens with the read's own count (_V_OWN_COUNT_RE) and a
    conclusion joined to it (_V_CONCLUDES_RE) negates nothing but such a
    count. A further zero with no connector ("no rows and no errors") is
    left to the count."""
    from .universal_from_truncated import _P_ABSENCE_RE
    m = _V_OWN_COUNT_RE.match(absent)
    rest = absent[m.end():] if m else ""
    c = _V_CONCLUDES_RE.search(rest)
    tail = rest[c.end():] if c else ""
    hits = [h.start() for h in (_V_ABSENCE_RE.search(tail), _P_ABSENCE_RE.search(tail)) if h]
    return bool(m and (not hits or _V_OWN_COUNT_RE.match(tail[min(hits):])))


# The same pronoun as the subject of the absence ("it was never contacted",
# "It does not appear") stands for the value, so the clause points back;
# unless its verb is one of holding or showing, of a read or of the cells'
# condition ("it holds no row", "it was not parsed", "it is not populated"):
# then it stands for the source.
_V_SUBJECT_PRONOUN_RE = re.compile(r"(?i)\b(?:it|they)(?:\s+[\w'’]+){0,2}\s*$")
_V_SOURCE_PREDICATE_RE = re.compile(
    rf"(?i)(?:{_V_SOURCE_SUBJECT}|(?:it|they)\s+(?:is|are|was|were|has\s+been|have\s+been)(?:\s+not|n['’]t)?\s+"
    r"(?:\w+ly\s+)?(?:never\s+)?(?:parsed|read|searched|queried|checked|scanned|indexed|examined|filtered|loaded|"
    r"ingested|processed|populated|filled|set|blank|empty|available|readable|usable|complete|conclusive)\b)")
# The same source again, by a demonstrative ("in this export", "the same
# log"): the source the text named last.
_V_SAME_SOURCE_RE = re.compile(r"(?i)\b(?:this|that|the\s+same)\s+(?:[\w-]+\s+)?"
                               r"(?:export|log|table|file|source|output|dataset|capture)\b")
# The sources but the one named last ("in the other exports", "any other
# log", "the rest of the files").
_V_OTHER_SOURCES_RE = re.compile(r"(?i)\b(?:other|remaining|rest\s+of\s+the)\s+(?:[\w'’-]+\s+){0,2}?"
                                 r"(?:exports?|logs?|outputs?|tables?|files?|sources?)\b")
# A parenthesis that holds a name alone ("(CORP-FW02)", "(the CORP-FW02
# export)"): an apposition of its clause's subject.
_V_NAME_ONLY_RE = re.compile(rf"(?i)\s*(?:the\s+)?[^\s,;:]+(?:\s+{_V_SOURCE_NOUN})?\s*")
# A sentence that opens with its scope ("In CORP-FW02, a filter matched 0
# rows, and a pivot returned no groups"): a preposition of place, a name of
# up to four words with its parenthesis, a comma. Each clause of the
# sentence that names no source speaks of it.
_V_OPENING_SCOPE_RE = re.compile(r"(?i)^\W*(?:in|on|within|across)\s+(?:[^\s,;:()]+\s+){0,3}?[^\s,;:()]+"
                                 r"(?:\s*\([^()]*\))?\s*,\s")
# An absence said of the columns that are not the empty one ("not in the
# columns that hold values", "no such IP in other columns", "the populated
# columns do not hold it"): as a scope of the absence or as its subject.
_V_COLUMN_SET = (r"(?:(?:other|remaining|populated|non-?empty|filled)\s+(?:columns?|fields?|cells?)"
                 r"|(?:columns?|fields?|cells?)\s+(?:(?:that|which)\s+(?:holds?|held|carr(?:y|ies)|contains?|ha(?:ve|s)"
                 r"|had)|holding|carrying|containing|with)\s+(?:any\s+|a\s+)?(?:values?|data)"
                 r"|(?:columns?|fields?|cells?)\s+other\s+than\b)")
_V_COLUMNS_SCOPE_RE = re.compile(rf"(?i)\b(?:in|within|across|among|inside|(?:absent|missing)\s+from)\s+"
                                 rf"(?:(?:any|all|each|none)\s+of\s+)?(?:(?:the|its|their|those|these|all|any)\s+)?"
                                 rf"{_V_COLUMN_SET}")
_V_COLUMNS_SUBJECT_RE = re.compile(rf"(?i)\b(?:the|its|their|those|these|all)\s+{_V_COLUMN_SET}(?:\s+[\w'’]+){{0,2}}\s*$")
# The sources named together ("in either export", "across all logs", "in
# the supplied exports", "according to these logs"): a clause that says so
# speaks of more than the source named before its colon, and one that names
# no source by name ranges over every table the trace read (covered). "The
# other exports" is a narrowing and ranges over nothing.
_V_TOGETHER_RE = re.compile(
    r"(?i)\b(?:(?:either|both|neither|all|any|every|each)\s+(?:of\s+)?(?:(?:the|these|those)\s+)?"
    r"(?:[\w'\u2019-]+\s+){0,3}?(?:exports?|logs?|outputs?|tables?|files?|sources?)"
    r"|(?:the|these|those)\s+(?!(?:other|remaining|rest)\b)(?:[\w'\u2019-]+\s+){0,3}?"
    r"(?:exports|logs|outputs|tables|files|sources))"
    r"\b(?!\s+(?:lines?|rows?|entr|records?))"
    # a place word that ranges over every source ("no host anywhere connected to X")
    r"|\b(?:anywhere|nowhere|everywhere)\b")
# The ellipsis proper repeats the clause before it with a new subject ("and
# neither does CORP-FW01", "nor can the other export"): it states what that
# clause states, a limit as much as an absence. "Neither returned a row" has
# its own predicate.
_V_ECHO_RE = re.compile(r"(?i)^\W*(?:and\s+)?(?:neither|nor)\s+(?:do|does|did|can|could|is|are|was|were|has|have|"
                        r"had|will|would|should|may|might)\b")
# A cell condition given as the cause of a zero ("returned no rows because
# the column is empty") makes the whole clause the limitation.
_V_BECAUSE = r"\b(?:because|since|as|due\s+to|given(?:\s+that)?|owing\s+to)\s+"
_V_CAUSE_RE = re.compile(rf"(?i){_V_BECAUSE}(?:[\w\"'.-]+\s+){{0,3}}$")
_V_CAUSE_IN_RE = re.compile(rf"(?i){_V_BECAUSE}")
# The reason a hedge gives, to the end of its clause or the next clause word
# ("is not evidence of absence because the destination is not logged").
_V_REASON_RE = re.compile(rf"(?i)\s*,?\s*{_V_BECAUSE}((?:{_V_STOP}[^,;:])*)")
# What follows a cell condition's span: a word of relation, and the next
# words of the phrase (_counts_a_value).
_V_OF_VALUE_RE = re.compile(r"(?i)\s*((?:for|matching|equal(?:s|ling)?(?:\s+to)?|like|naming)\s+)?"
                            r"((?:[^\s,;:]+[^\S\n]*){0,3})")
# A dash parts clauses as a colon does: an em dash, an en dash, a hyphen
# with a space on both sides. Between two digits an en dash or a hyphen is
# a range of numbers ("10.0.0.1 - 10.0.0.50", "09:00\u201317:00") and parts
# nothing.
_V_SPACED = r"\s+(?:\u2013|-{1,2})\s+"
_V_DASH = (rf"\s*\u2014\s*|(?<![\d\s]){_V_SPACED}|(?<!\s){_V_SPACED}(?![\d\s])"
           r"|(?<=[^\s\d])\u2013(?=[^\s\d])")
_V_CLAUSE_RE = re.compile(
    r"(?i)(;\s+|:\s+|" + _V_DASH + r"|,\s+(?:and|but|yet|while|whereas|although|though)\s+"
    r"|\s+(?:but|while|whereas|although|though)\s+"
    r"|,?(?<!\sis)(?<!\sare)(?<!\swas)(?<!\swere)\s+(?:so(?!\s+far)|therefore|hence|thus)\s+)")
# Two dashes may hold an aside ("No host - as both exports show - connected
# to X"): the words around the first pair are read once more as one clause.
_V_ASIDE_RE = re.compile(rf"(?s)^(.*?\S)(?:{_V_DASH})(.*?)(?:{_V_DASH})(\S.*)$")
_V_PARENS_RE = re.compile(r"\([^()]*\)")
# Inside a parenthesis no break is read until it is lifted out.
_V_HOLD = str.maketrans(" \u2014\u2013", "\x00\x01\x02")
_V_FREE = str.maketrans("\x00\x01\x02", " \u2014\u2013")
# A date, a time of day or a plain count is no value a clause is about.
_V_COUNT_RE = re.compile(r"^(?:\d{4}-\d{2}-\d{2}|\d{1,2}:\d{2}(?::\d{2})?|\d[\d,]*)$")
_V_DIGITS_RE = re.compile(r"^[\d\W_]+$")


def _cell_condition_re(columns) -> re.Pattern:
    """The condition of a column's cells, as a span of a clause: a word for
    a column (column, field, cell, values) or a column name the trace stamps
    void, beside a word that says it holds nothing. The span is cut from a
    clause that names no asked value and the rest is read for an absence, so
    "the field is blank and no host reached it" stays one. A count of zero
    is the condition only as a count of the column's own cells: of its
    values or entries with the column named ("has 0 dst values", "the count
    of values in dst is 0"), or of the rows that hold a value ("0 of 320
    rows hold a value in dst"). A count that names no column, or one of
    another unit ("the dst count was 0", "0 matching entries"), is a
    search's result and stays read."""
    names = "|".join(re.escape(c) for c in sorted({str(c).lower() for c in columns if c}, key=len, reverse=True))
    name = rf"|(?<![\w-])(?:{names})(?![\w-])" if names else ""
    col = rf"(?:\b(?:columns?|fields?|cells?|values)\b{name})"
    own = rf"(?:\b(?:columns?|fields?|cells?)\b{name})"
    has = r"(?:holds?|has|have|carr(?:y|ies)|contains?|records?)"
    cells = (rf"(?:(?:[\w-]+\s+)?{own}\s+(?:[\w-]+\s+)?(?:values?|entries)\b"
             rf"|(?:values?|entries)\s+(?:in|under|of)\s+(?:[\w\"'.-]+\s+){{0,3}}?{own})")
    empty = (r"(?:empty|blank|void|unpopulated|unfilled|not\s+populated|not\s+filled|without\s+(?:a\s+|any\s+)?values?"
             rf"|(?:absent|missing)(?!\s+from\b)|{has}\s+(?:nothing|(?:no|{_V_ZERO})\s+(?:data|values?|entries)))")
    where = rf"(?:\s+(?:in|for|under|of)\s+(?:[\w\"'.-]+\s+){{0,3}}?{col})?"
    return re.compile(
        rf"(?i)\bno\s+(?:[\w-]+\s+){{0,2}}?values?\b{where}"
        rf"|(?:\bno|{_V_ZERO})\s+(?:of\s+(?:[\w-]+\s+){{0,4}}?)?rows?\b[^;:,]{{0,80}}?\b(?:{has}|with|holding|"
        rf"having|containing)\s+(?:a\s+|an\s+|any\s+)?(?:[\w-]+\s+){{0,2}}?values?\b{where}"
        rf"|\b{has}\s+{_V_ZERO}\s+{cells}"
        rf"|\b(?:count|number|total)\s+of\s+{cells}(?:\s+(?:in|of|on|under|across)\s+(?:[\w\"'.-]+\s+){{0,3}}?"
        rf"[\w\"'.-]+)?\s+(?:is|are|was|were)\s+{_V_ZERO}\b(?![.,]\d)"
        rf"|{col}[^;:,]{{0,60}}?\b{empty}"
        rf"|\b(?:empty|blank|void|unpopulated|unfilled)\s+(?:[\w\"'-]+\s+){{0,2}}?{col}"
        rf"|\bno\s+data\s+(?:in|for|under)\s+(?:[\w\"'.-]+\s+){{0,3}}?{col}"
        # the condition said as a noun ("the lack of dst values", "the absence of a destination column")
        rf"|\b(?:lack|absence)\s+of\s+(?:(?:a|an|any|the)\s+)?(?:[\w-]+\s+){{0,2}}?{col}"
        # or as what the source lacks ("the file lacks a dst column", "has no destination field")
        rf"|\b(?:lack(?:s|ed)?|(?:has|have|had)\s+no)\s+(?:(?:a|an|any|the)\s+)?(?:[\w-]+\s+){{0,2}}?{own}")


def _void_sentences(text: str) -> list[str]:
    """split_sentences, with a sentence that ends inside an open parenthesis
    joined to the next: a semicolon or an abbreviation's dot there lists
    within the parenthesis ("(time, dst; 120 rows) has no row ...", "(dst
    populated, e.g. 198.51.100.1) contains no row ...") and ends no
    sentence, so the source before it stays the clause's."""
    from .universal_from_truncated import split_sentences
    out: list[str] = []
    for s in split_sentences(text):
        if out and out[-1].count("(") > out[-1].count(")"):
            out[-1] += " " + s
        else:
            out.append(s)
    return out


def _void_clauses(sentence: str, aside: bool = True, seps: Optional[list] = None) -> list[tuple[str, str]]:
    """A sentence's clauses, each with its place: "colon" after a colon or
    a dash, "paren" out of a parenthesis, else "". ``seps``, when given, is
    filled with the break before each clause ("" for the first, a
    parenthesis's and the aside's own). The breaks: a semicolon,
    a colon, a dash, a consequence, a contrast, or a comma with a
    coordinator. What follows a colon or a dash speaks of what stands
    before it ("CORP-FW02: no connection to X"), so the caller scopes it by
    that clause when it names no source of its own; a dash that opens the
    sentence (a list item) has no such clause. A parenthesis is read as
    clauses of its own, after its clause, so a source or a hedge inside it
    scopes nothing outside it; one that carries its clause on ("(or in
    ...)", "(nor ...)") stays in it. The words around a pair of dashes are
    read both ways: as the clauses the dashes part, and as one clause the
    pair interrupts (the first pair of a sentence only)."""
    held = _V_PARENS_RE.sub(lambda m: m.group(0).translate(_V_HOLD), sentence)
    out: list[tuple[str, str]] = []
    marks: list[str] = []
    pieces = _V_CLAUSE_RE.split(held)
    carried = False                        # the last clause outside a parenthesis is under a colon
    for i, piece in enumerate(pieces):
        if i % 2 or not piece.strip():
            continue
        piece = piece.translate(_V_FREE)
        lifted = [m.group(0) for m in _V_PARENS_RE.finditer(piece) if not _V_CARRIES_RE.match(m.group(0))]
        for par in lifted:
            piece = piece.replace(par, " ", 1)
        sep = pieces[i - 1].strip()[:1] if i else ""
        scoped = bool(out) and (sep in (":", "-", "\u2014", "\u2013") or carried)
        carried = scoped
        out.append((piece, "colon" if scoped else ""))
        marks.append(pieces[i - 1] if i else "")
        for par in lifted:
            inner = [(c, "paren") for j, c in enumerate(_V_CLAUSE_RE.split(par[1:-1])) if j % 2 == 0 and c.strip()]
            out += inner
            marks += [""] * len(inner)
    pair = _V_ASIDE_RE.match(held) if aside else None
    if pair:
        joined = _void_clauses(f"{pair.group(1)} {pair.group(3)}".translate(_V_FREE), aside=False)
        new = [c for c in joined if c not in out]
        out += new
        marks += [""] * len(new)
    keep = [k for k, c in enumerate(out) if c[0].strip()]
    if seps is not None:
        seps[:] = [marks[k] for k in keep]
    return [out[k] for k in keep]


def _asserted(text: str, searched: bool = False) -> str:
    """What a text states of the evidence: without what it says a read
    cannot carry (_V_HEDGE_RE), and without quotations, hedges, conditions,
    the analyst's progress, what it disclaims and what it says of the
    call's own output (the shared grammar, beyond_view). What a text search
    returned (_V_TEXT_READ_RE) is no absence either and is left out, unless
    ``searched``: the value such a span names is one the text is about, so
    a clause that points back can mean it."""
    from .universal_from_truncated import beyond_view
    text = text or ""
    return beyond_view(_V_HEDGE_RE.sub(" ", text if searched else _V_TEXT_READ_RE.sub(" ", text)), whole_output=True)


def _counts_a_value(clause: str, m: re.Match, values) -> bool:
    """The span of a cell condition is said of a value: it names one of
    ``values``, or a value or a pronoun follows it at once or after a word
    of relation ("holds no entries for X", "0 rows hold the value X",
    "has 0 entries for it"). That is the value's count on the column, not
    the column's condition. Limit: a pronoun inside the span is not read
    ("no values for it in dst")."""
    related, near = _V_OF_VALUE_RE.match(clause, m.end()).groups()
    told = f"{m.group(0)} {near}".lower()
    return any(v in told for v in values) or bool(related and re.search(r"(?i)\b(?:it|them)\b", near))


def _absence_in(clause: str, cell_re=None, bound=()) -> str:
    """The clause's asserted words from its first negation on, '' when it
    states no absence. ``cell_re`` reads the condition of the column's cells
    first; a span said of a value is none (_counts_a_value). In a clause
    that names no asked value its spans are cut, and one given as the cause
    of a zero makes the whole clause the limitation. In a clause that names
    asked values (``bound``, lowercase) only a condition given as a cause
    is cut, with its causal word ("the question of X stays open because dst
    holds no value"): any other span may be the absence itself ("no value X
    in dst"). A count that ends such a clause is the read's own result
    given with its cause ("the count for X was 0 because dst holds no
    values") and no absence."""
    from .universal_from_truncated import _P_ABSENCE_RE
    causes = []
    if cell_re is not None:
        spans = [m for m in cell_re.finditer(clause) if not _counts_a_value(clause, m, bound)]
        for m in spans:
            ahead = _V_CAUSE_RE.search(clause[:m.start()])
            # A span that began at an earlier column word holds its causal word inside
            # ("on dst because the column holds no values").
            inside = None if ahead else _V_CAUSE_IN_RE.search(m.group(0))
            if ahead or inside:
                causes.append((ahead.start() if ahead else m.start() + inside.start(), m.end()))
        if bound:
            for a, b in reversed(causes):
                clause = clause[:a] + " " + clause[b:]
        elif causes:
            return ""
        else:
            for m in reversed(spans):
                clause = clause[:m.start()] + " " + clause[m.end():]
    said = _asserted(clause)
    found = (_P_ABSENCE_RE.search(said), _V_ABSENCE_RE.search(said), None if causes else _V_ZERO_ENDS_RE.search(said))
    hits = [m.start() for m in found if m]
    return said[min(hits):] if hits else ""


def _call_args(entry: dict) -> dict:
    from core.indicators import _parsed_args
    args = _parsed_args(entry)[0]
    return args if isinstance(args, dict) else {}


def _path_args(entry: dict) -> list[str]:
    from core.paths import is_path_param
    out: list[str] = []
    for k, v in _call_args(entry).items():
        if is_path_param(k):
            out += [p for p in (v if isinstance(v, list) else [v]) if isinstance(p, str) and p]
    return out


def _result_sources(text) -> Optional[tuple]:
    """((source, void columns, rows a bounded void pass read), ...) as a
    result text names its table sources (a stack's ``sources``, a one-table
    call's ``path``), () for a result that names none, None when the text is
    no whole result."""
    import json
    try:
        res = json.loads(text) if isinstance(text, str) and text.lstrip().startswith("{") else None
    except ValueError:
        res = None
    if not isinstance(res, dict):
        return None
    rows = [s for s in res["sources"] if isinstance(s, dict) and s.get("source")] \
        if isinstance(res.get("sources"), list) else \
        [{**res, "source": res["path"]}] if isinstance(res.get("path"), str) and res["path"] else []
    return tuple((str(s["source"]), tuple(str(c) for c in s.get("void_columns") or ()),
                  s["void_rows_read"] if type(s.get("void_rows_read")) is int else 0) for s in rows)


@functools.lru_cache(maxsize=256)
def _saved_sources(spill: str, size: int) -> Optional[tuple]:
    """_result_sources of a call's saved output, read once per file and
    size: a finished call's output does not change."""
    try:
        with open(spill, encoding="utf-8", errors="replace") as fh:
            return _result_sources(fh.read())
    except OSError:
        return None


def _call_sources(entry: dict) -> Optional[dict]:
    """``{source: (void columns, rows a bounded void pass read or 0)}`` as
    the call's own result names its table sources, None when the trace holds
    no whole result: the excerpt is tried first, then the saved output (an
    excerpt is a cut of a larger result)."""
    import os
    found = _result_sources(entry.get("stdout_excerpt"))
    spill = str(entry.get("stdout_file") or "")
    if found is None and spill:
        try:
            size = os.path.getsize(spill)
        except OSError:
            size = -1
        found = _saved_sources(spill, size) if 0 <= size <= 8_000_000 else None
    return {s: (list(cols), rows) for s, cols, rows in found} if found else None


def _call_asks(entry: dict) -> list[tuple]:
    """(column, operator, value) per where item of the call that names a
    value, parsed by the tool's own tokenizer; a regex value is compiled as
    the tool compiles it. An ordered comparison names no value."""
    from tools.tabular import split_where_item
    where = _call_args(entry).get("where")
    out = []
    for raw in where if isinstance(where, list) else []:
        try:
            col, op, val = split_where_item(raw, forms=False)
            if op in ("~", "!~"):
                val = re.compile(val, re.IGNORECASE)
        except (ValueError, re.error):
            continue
        if op in ("=", "!=", "~", "!~") and (not isinstance(val, str) or len(val.strip()) >= 2):
            out.append((col, op, val))
    return out


def _same_column(asked: str, stamped: str, table: str, root: str) -> bool:
    """Whether a where item's column is the stamped one: the same name, or
    the header the tool rewrites the asked name to in that table."""
    import os
    from tools.tabular import _alnum_fold, _canonicalize_names, _peek_headers
    if _alnum_fold(asked) == _alnum_fold(stamped):
        return True
    try:
        path = table if os.path.isabs(table) else os.path.join(root, table)
        return _canonicalize_names([asked], _peek_headers(path, None))[0] == stamped
    except Exception:  # noqa: BLE001 - a table that cannot be read rewrites nothing
        return False


def _value_named(low: str, terms, op: str, val) -> str:
    """The asked value as a text names it ('' when it does not): a literal
    as a whole word, also where the text quotes it as an escaped search
    pattern ("a grep for 203\\.0\\.113\\.9"), a pattern by the first term of
    the text it matches."""
    if op in ("~", "!~"):
        return next((t for t in sorted(terms) if val.search(t)), "")
    v = str(val).strip().casefold()
    low = re.sub(r"\\([^\w\s])", r"\1", low) if "\\" in low else low
    return str(val).strip() if re.search(rf"(?<![\w.-]){re.escape(v)}(?![\w-])", low) else ""


def _table_forms(table: str, host: str) -> tuple[set, set]:
    """(strong, weak) names of a table. Strong, named anywhere in a clause:
    its base name, and every form of its path's names and of its host's
    label that has the shape of a machine's short name (a letter and a
    digit). Weak, named only where a source stands: the forms that are
    plain words (a folder "hosts", a stem "security"), which a clause also
    uses as words. A form of digits and separators (a date stem) names
    nothing: it is the day a clause speaks of."""
    from core.entities import artifact_tokens
    from core.forensic_citation import host_name_forms
    base = table.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
    strong, weak = ({base} if base and not _V_DIGITS_RE.match(base) else set()), set()
    for tok in {*artifact_tokens(table), base, str(host or "").lower()}:
        for form in host_name_forms(tok) if tok else ():
            if _V_DIGITS_RE.match(form):
                continue
            (strong if any(c.isdigit() for c in form) and any(c.isalpha() for c in form) else weak).add(form)
    # The base name's stem is a weak name at any length ("dns" of dns.log, which host_name_forms drops
    # under four letters); a one-letter stem is a word of every text and names nothing.
    stem = base.split(".", 1)[0]
    if len(stem) > 1 and not _V_DIGITS_RE.match(stem):
        weak.add(stem)
    return strong, weak - strong


def _named(form: str, low: str) -> bool:
    return bool(re.search(rf"(?<![a-z0-9-]){re.escape(form)}(?![a-z0-9-])", low))


def _named_as_source(form: str, low: str) -> bool:
    """The form stands where a clause names a source: after in, on, within
    or across, as a possessive, or before export, log, output, table, file."""
    f = re.escape(form)
    return bool(re.search(
        rf"\b(?:in|on|within|across)\s+(?:(?:the|a|an|its|their|both|either)\s+)?(?:[\w.-]+\s+){{0,2}}?{f}(?![a-z0-9-])"
        rf"|(?<![a-z0-9-]){f}['\u2019]s?(?![a-z0-9-])"
        rf"|(?<![a-z0-9-]){f}\s+(?:[\w-]+\s+)?(?:exports?|logs?|outputs?|tables?|files?)\b", low))


def void_absences(text: str, cited_ids, entries: list, case_dir) -> list[dict]:
    """The clauses of ``text`` that state an absence over a table whose
    asked column holds no value: ``[{sentence, clause, table, columns,
    calls, value, rows_read, others, complete}]``, one per clause and table
    (the words around a pair of dashes are read twice and count once).

    A clause is such a statement when all of these hold.
    It covers the table: it names it (_table_forms; a name several tables
    share names those the clause does not tell apart), or it names sources
    together ("either export", "the supplied logs", "anywhere",
    _V_TOGETHER_RE), or it names no source: the void table is covered
    whatever the record cites, and the clause rests on the void read too,
    so a valid read releases it only where the sentence names its column.
    "The other exports" cover the void tables but the one named last. A
    clause names its source also by the sentence's opening scope ("In
    CORP-FW02, ..., and ..."), by a parenthesis that holds a name alone,
    and by a demonstrative or a pronoun for the source named last ("in
    this export"). A clause after a colon (to the next semicolon), or after
    a semicolon when it opens with its negation, or with a pronoun for its
    source (a scope or the subject of a verb of holding or showing,
    _V_PRONOUN_RE), speaks of the source the clause before it names. A
    clause that names another source covers nothing; a host or file outside
    the read tables counts as one only where a source stands
    (_named_as_source), and an asked value never does. A void table no
    cited call read is named by its strong names only.
    It states an absence (_absence_in): any negated predicate left after
    what the clause says a read cannot carry, and after the condition of
    the column's cells when the clause names no asked value; one said of
    the columns that are not the empty one ("not in the columns that hold
    values") is narrowed off it unless the clause names the empty column.
    It is bound to a value a void call asked on the empty column (the where
    items of the stamped calls): named in the clause outside what it hedges
    (or inside it, when the negation left points back); or, for a clause with
    no term of its own, named in its sentence, else in the whole text: in
    any words of it when the clause points back, in the asserted words when
    it reports a bare result; or, for a clause after a colon or a dash that
    opens with its negation, named before that colon ("X: not observed in
    either export"). A pronoun as the subject of the absence points back
    at the value ("it was never contacted"), unless its verb is one of
    holding, showing, a read or the cells' condition, where it is the
    source. A clause whose own terms are other values is
    bound by nothing. An elliptical clause ("and neither does ...") states
    an absence only when the clause before it does. A read's own zero
    ("returned 0 hits", "has no X string") taken back is no absence: by what
    rates or declines it (_V_DISCOUNT_RE) in its sentence, in a sentence
    that names its source, the sentence before it that ends with a
    semicolon, or the next one when it points back at it; or by its
    source's lack said after a contrast word (discounted). The reason a
    hedge gives, when it names no asked value and points back at none, is
    said of the source and no absence.
    No cited read of the table asked that value on a column that holds
    values (that read carries the absence); when the record cites the void
    read as well, the sentence has to name that column.

    A stamp that reached its bound (void_sources_cut) names its first
    sources only; the others are read from the call's own result, which
    names each source with its void columns. Limits, each pinned in
    tests/tools/test_absence_on_void_read.py: a void read that only grouped
    on the empty column asked no value and binds nothing; a clause without
    a term that neither points back nor reports a result is not bound
    across sentences, and a text that names no asked value binds nothing;
    a name for a source the table names do not hold ("the resolver logs"
    for dns.log) is sources named together; "this export" and a pronoun
    take the source named last, right or not; a read with no void stamp (a
    raw text read of a table nothing stamped) is not known here; the
    sources past a stamp's
    bound are unknown when the trace no longer holds the call's whole
    result; a releasing column whose name is a plain word of the sentence
    counts as named; a clause naming one source beside sources named together
    ranges over the one; a comma splice of two sources ("CORP-FW02 shows
    none, CORP-FW01 cannot be assessed") is one clause over both; of several
    pairs of dashes in a sentence only the first is read as an aside."""
    import os
    from core.evidence_items import _case_path, void_reads, void_under
    from core.evidence_links import host_of_path
    from core.forensic_citation import host_name_forms, known_case_hosts
    from core.entities import artifact_tokens
    from .universal_from_truncated import _specific_terms, incomplete_reason
    entries = [e for e in entries or [] if isinstance(e, dict)]
    voids, cut = void_reads(case_dir, entries)
    if not voids:
        return []
    root = os.path.realpath(str(case_dir))
    calls = {e["call_id"]: e for e in entries if isinstance(e.get("call_id"), int)}

    read_memo: dict = {}

    def reads(entry: dict) -> tuple[set, bool]:
        """(tables the call read, whether its result named them)."""
        key = entry.get("call_id")
        if key not in read_memo:
            named = _call_sources(entry)
            read_memo[key] = ({_case_path(root, p) for p in (named if named is not None else _path_args(entry))},
                              named is not None)
        return read_memo[key]

    # Per void table and stamping call: the rows a bounded pass read of that table.
    voids = {t: {c: list(ids) for c, ids in cols.items()} for t, cols in voids.items()}
    rows_read: dict[tuple, int] = {}
    for cid in {c for cols in voids.values() for ids in cols.values() for c in ids}:
        per = ((calls.get(cid) or {}).get("result_meta") or {}).get("void_source_rows")
        for source, n in per.items() if isinstance(per, dict) else ():
            if type(n) is int and n > 0:
                rows_read[(_case_path(root, str(source)), cid)] = n
    # A stamp that reached its bound names its first sources only. The call's
    # own result names every source with its void columns, so the sources
    # past the bound are read from it and no other source is taken as void.
    # A result the trace no longer holds whole names none: they stay unknown
    # and are not counted.
    for cid in cut:
        for source, (cols, n) in (_call_sources(calls.get(cid) or {}) or {}).items():
            table = _case_path(root, source)
            for col in cols:
                ids = voids.setdefault(table, {}).setdefault(col, [])
                if cid not in ids:
                    ids.append(cid)
                    if n > 0:
                        rows_read.setdefault((table, cid), n)
    # Per void table: the values asked on its empty columns.
    asks: dict[str, list[tuple]] = {}
    for table, cols in voids.items():
        for col, ids in cols.items():
            for cid in ids:
                asks.setdefault(table, []).extend((col, op, val, cid) for c, op, val in _call_asks(calls.get(cid) or {})
                                                  if _same_column(c, col, table, root))
    cited = [calls[c] for c in dict.fromkeys(int(c) for c in cited_ids or [] if c)
             if c in calls and calls[c].get("success") is not False]
    cited_reads: set = set()
    cited_void: set = set()
    for entry in cited:
        read = reads(entry)[0]
        cited_reads |= read
        cited_void |= {t for t in voids if t in read}
        for p in _path_args(entry):
            cited_void |= set(void_under(voids, p, case_dir))
    universe = set(voids) | cited_reads
    for cid in {c for cols in voids.values() for ids in cols.values() for c in ids}:
        universe |= reads(calls.get(cid) or {})[0]
    hosts = known_case_hosts(case_dir)
    strong: dict[str, set] = {}
    weak: dict[str, set] = {}
    for table in universe:
        strong[table], weak[table] = _table_forms(table, host_of_path(case_dir, table, hosts))
        if table not in cited_reads | cited_void:
            weak[table] = set()
    source_words = set().union(*strong.values(), *weak.values()) if universe else set()
    outside_hosts = [f for h in hosts for f in host_name_forms(h) if not set(host_name_forms(h)) & source_words]
    drop = source_words | {f for h in hosts for f in host_name_forms(h)} | {h.lower() for h in hosts}
    drop |= {str(c).lower() for cols in voids.values() for c in cols}
    every_ask = [a for rows in asks.values() for a in rows]
    cell_re = _cell_condition_re(c for cols in voids.values() for c in cols)

    def covered(clause: str) -> tuple[set, bool, bool]:
        """(void tables the clause covers, whether it names a source, whether
        it covers them as sources named together)."""
        low = clause.lower()
        terms = _specific_terms(clause)
        value_words = {_value_named(low, terms, op, val).lower() for _c, op, val, _i in every_ask} - {""}
        other = any(_named_as_source(f, low) for f in outside_hosts if f not in value_words)
        other = other or any(_named_as_source(t, low) for t in artifact_tokens(clause)
                             if t not in source_words and not any(t in v or v in t for v in value_words))
        said: dict[str, set] = {}
        for table in universe:
            for form in strong[table]:
                # Beside a source outside the read tables a base name may be that source's.
                if _named(form, low) and not (other and "." in form):
                    said.setdefault(form, set()).add(table)
            for form in weak[table]:
                if _named_as_source(form, low):
                    said.setdefault(form, set()).add(table)
        if not said:
            if other:
                return set(), True, False
            # "The other exports" narrow off the source named last: every void table but its.
            if _V_OTHER_SOURCES_RE.search(clause):
                return set(voids) - (last_named or set()), True, False
            # Sources named together range over every table the trace read: the void tables
            # among them are covered whether a cited call read them or not.
            if _V_TOGETHER_RE.search(clause):
                return set(voids), False, True
            # A clause that names no source is said of all the evidence: it covers every void table,
            # whatever the record cites (the value it binds picks the tables that asked it).
            return set(voids), False, False
        named: set = set()
        for form, held in said.items():
            # A name several tables share names those another name in the clause tells apart.
            narrower = set().union(*(h for g, h in said.items() if g != form and h < held)) & held
            named |= narrower or held
        return named & set(voids), True, False

    def own_terms(clause: str) -> set:
        return {t for t in _specific_terms(clause)
                if t not in drop and not _V_COUNT_RE.match(t) and not any(f in t for f in source_words if len(f) >= 4)}

    def bound_in(text_: str, tables) -> list[tuple]:
        low, terms = text_.lower(), _specific_terms(text_)
        out = []
        for table in sorted(tables):
            for col, op, val, cid in asks.get(table, ()):
                value = _value_named(low, terms, op, val)
                if value:
                    out.append((table, col, cid, value))
        return out

    def released(table: str, text_: str, sentence_: str, beside_void: bool) -> bool:
        """A cited read of the table that asked a value the text names on a
        column that holds values. ``beside_void``, the record also cites the
        void read of that value: its basis then holds a zero that carries
        nothing and one that does, so the sentence has to name the column
        of the read that carries it (as asked, or as the table's header
        writes it). A record that rests on the valid read alone needs no
        such word."""
        from tools.tabular import _canonicalize_names, _peek_headers
        low, terms, where = text_.lower(), _specific_terms(text_), sentence_.lower()
        for entry in cited:
            if table not in reads(entry)[0] and table not in {t for p in _path_args(entry)
                                                              for t in void_under({table: {}}, p, case_dir)}:
                continue
            for col, op, val in _call_asks(entry):
                if op not in ("=", "~") or not _value_named(low, terms, op, val) \
                        or any(_same_column(col, c, table, root) for c in voids.get(table, ())):
                    continue
                if not beside_void:
                    return True
                names = {col.lower()}
                try:
                    path = table if os.path.isabs(table) else os.path.join(root, table)
                    names.add(str(_canonicalize_names([col], _peek_headers(path, None))[0]).lower())
                except Exception:  # noqa: BLE001 - a table that cannot be read rewrites nothing
                    pass
                if any(_named(n, where) for n in names if n):
                    return True
        return False

    def asserted_of(text_: str) -> str:
        return " ".join(_asserted(c, searched=True) for s in _void_sentences(text_) for c, _place in _void_clauses(s))

    def lack_of(clause_: str, tables_: set) -> bool:
        """The clause states what the source of ``tables_`` lacks
        (_V_LACKS_RE), of no asked value and no other term: it names one of
        those tables, or calls its source by a pronoun or a source noun."""
        if not _V_LACKS_RE.search(_asserted(clause_)) or bound_in(clause_, tables_) or own_terms(clause_):
            return False
        tabs, names, _ranged = covered(clause_)
        return bool(tabs & tables_) if names else bool(_V_SOURCE_REF_RE.search(clause_))

    def discounted(k: int, i: int, tables_: set) -> bool:
        """A read's own zero (clause ``i`` of sentence ``k``, over
        ``tables_``) is taken back, before or after it. In its sentence: by
        what rates or declines it (a clause before it that names another
        source takes nothing back), or by a clause after a contrast word
        that states the source's lack ("has no row with X, but its export
        holds no destination data"). In another sentence that names one of
        those tables, in the one before when it ends with a semicolon, or in
        the next one when it points back at the result ("That is not
        evidence ..."): by what rates or declines; in a later one opening
        with a contrast word, by the source's lack. A zero opened by a
        contrast word is set against what stands before it, which then
        takes nothing back."""
        clauses_, seps_ = parted[k]
        # A zero set against what stands before it ("cannot show it via the column; however, a grep
        # returned 0 hits") is offered as the answer the hedge before it withholds.
        against = bool(_V_CONTRAST_RE.match(seps_[i]) or _V_CONTRAST_RE.match(clauses_[i][0]))
        for j, (c, _p) in enumerate(clauses_):
            if _V_DISCOUNT_RE.search(c) and not (j < i and against):
                cv = covered(c) if j < i else None
                if cv is None or not (cv[1] and not cv[0] & tables_):
                    return True
        if any(_V_CONTRAST_RE.match(seps_[j]) and lack_of(clauses_[j][0], tables_)
               for j in range(i + 1, len(clauses_))):
            return True
        for n in range(len(parted)):
            other = [c for c, _p in parted[n][0]]
            if n == k or not other:
                continue
            names = any(cv[1] and cv[0] & tables_ for cv in map(covered, other))
            near = (n == k + 1 and _V_POINTER_RE.match(other[0])) or (n == k - 1 and sentences[n].endswith(";"))
            if (names or near) and not (n < k and against) and any(_V_DISCOUNT_RE.search(c) for c in other):
                return True
            if n > k and (names or n == k + 1) and _V_CONTRAST_RE.match(other[0]) \
                    and any(lack_of(c, tables_) for c in other):
                return True
        return False

    whole: dict = {}
    out: list[dict] = []
    sentences = _void_sentences(text or "")
    parted = []
    for sentence in sentences:
        seps: list = []
        parted.append((_void_clauses(sentence, seps=seps), seps))
    carry = None                            # (before, head, sourced) of a sentence that ended with a semicolon
    last_named = None                       # what the last clause outside a parenthesis that named a source covers
    for k, sentence in enumerate(sentences):
        clauses = list(parted[k][0])
        before: set = set()                # what the last clause outside a parenthesis covers
        head = ("", False, False)           # its words, whether it names a source, whether it ranges
        sourced = False                     # whether what it covers is a source the text names
        opening = _V_OPENING_SCOPE_RE.match(sentence)
        scope = covered(opening.group(0)) if opening else None
        scope = scope[0] if scope and scope[1] else None
        if carry and clauses and clauses[0][1] == "":
            # After a semicolon (split_sentences parts there) a clause that opens with its negation
            # ("Searched CORP-FW02 for X; no rows matched") or has a pronoun for its source speaks
            # of what the clause before the semicolon names.
            if _V_HEADLESS_RE.match(clauses[0][0]):
                before, head, sourced = carry
                clauses[0] = (clauses[0][0], "colon")
            elif _V_PRONOUN_RE.search(clauses[0][0]):
                before, head, sourced = carry
        seen: set = set()
        for i, (clause, place) in enumerate(clauses):
            tables, names_source, ranged = covered(clause)
            inherited = False
            if not names_source and not ranged and place != "paren":
                # A parenthesis of the clause that holds only a source's name names its source
                # ("the only source with a destination field (CORP-FW02) shows no connection to X").
                for par, p in clauses[i + 1:]:
                    if p != "paren":
                        break
                    if _V_NAME_ONLY_RE.fullmatch(par) and covered(par)[1]:
                        tables, names_source, ranged = covered(par)
                        break
            if not names_source and not ranged and (place == "colon" or (
                    place == "" and sourced and _V_PRONOUN_RE.search(clause))):
                # After a colon, or with a pronoun or "there" for its source ("CORP-FW02 holds dst; its
                # rows show no X", "..., so no connection is shown there"), the clause speaks of the
                # source the clause before it names, or took from the clause before that.
                tables, inherited = before, True
            # What a clause takes from one that named no source and ranged over none ("Result: no
            # host ...") is no source: it stays open to its own scope words.
            taken = inherited and (sourced or head[2])
            if not names_source and not ranged and not taken:
                # The sentence's opening scope ("In CORP-FW02, ..., and ..."), else a demonstrative or
                # a pronoun for the source named last ("in this export", "It shows no connection").
                if scope is not None:
                    tables, names_source = scope, True
                elif last_named is not None and (_V_SAME_SOURCE_RE.search(clause) or _V_PRONOUN_RE.search(clause)):
                    tables, names_source = last_named, True
            # A clause that names no source is said of all the evidence, the void read among it.
            unscoped = not names_source and not ranged and not taken
            if names_source and place != "paren":
                last_named = tables
            lead = head if place == "colon" else ("", False, False)
            if place != "paren":
                before, head, sourced = tables, (clause, names_source, ranged), names_source or (inherited and sourced)
            if not tables:
                continue
            # A value named only inside what the clause hedges ("whether X appears", "no connection
            # to X can be ruled out") is what the hedge is about: the negation left beside it is said
            # of something else ("the field was not read"), unless it points back at the value.
            # The reason a hedge gives ("is not evidence of absence because the destination is not
            # logged") is said of the source: a negation in it that names no asked value and points
            # back at none is no absence ("... because no host connected to it" keeps one).
            cuts: list = []
            for m in _V_HEDGE_RE.finditer(clause):
                why = _V_REASON_RE.match(clause, m.end())
                if why and m.start() >= (cuts[-1][1] if cuts else 0) and not bound_in(why.group(1), tables) \
                        and not _V_REFERS_RE.search(why.group(1)):
                    cuts.append((m.end(), why.end()))
            read = clause
            for a, b in reversed(cuts):
                read = read[:a] + " " + read[b:]
            bound, basis = bound_in(_V_HEDGE_RE.sub(" ", read), tables), clause
            absent = _absence_in(read, cell_re, {b[3].lower() for b in bound})
            if not bound and absent and _V_REFERS_RE.search(absent):
                bound = bound_in(read, tables)
                absent = _absence_in(read, cell_re, {b[3].lower() for b in bound})
            if not absent:
                continue
            said_ = _asserted(read)
            subject = said_[:said_.rfind(absent)] if absent in said_ else ""
            if (_V_COLUMNS_SCOPE_RE.search(absent) or _V_COLUMNS_SUBJECT_RE.search(subject)) and not any(
                    _named(str(c).lower(), read.lower()) for t in tables for c in voids.get(t, ())):
                # Said of the columns that hold values and not of the empty one ("X is not in the
                # columns that hold values"): narrowed off it, as an absence narrowed to another source.
                continue
            if unscoped and (_bare_result(read, absent, own=True) or (_V_READ_SUBJECT_RE.match(read)
                                                                       and _own_count_only(absent))):
                # A read's report that names no source ("a regex search for X returned 0 matches")
                # speaks of the reads the record cites: their void tables only.
                tables = tables & cited_void
                bound = [b for b in bound if b[0] in tables]
                if not tables:
                    continue
            if _bare_result(read, absent) and discounted(k, i, tables):
                # A read's own zero ("a search for X returned 0 hits") given with what takes it back
                # (discounted): "..., but that result is not evidence of absence". A hedge that uses
                # the zero for another conclusion ("leaves no basis for the claim") or a "whether ...
                # or ..." discounts nothing.
                continue
            if i and _V_ECHO_RE.search(clause) and not _absence_in(clauses[i - 1][0]):
                # "... cannot show whether X was contacted, and neither can the other export".
                continue
            if not bound and lead[0] and not own_terms(clause):
                opens = _V_HEADLESS_RE.match(_asserted(clause))
                if opens and (opens.group(1) or not lead[1]):
                    # A lead that names a source binds only the value it states (_V_HEADLESS_RE).
                    bound = bound_in(_asserted(lead[0]) if lead[1] else lead[0], tables)
                    basis = f"{lead[0]} {clause}"
            if not bound:
                pronoun = _V_SUBJECT_PRONOUN_RE.search(subject)
                points = bool(_V_ELLIPSIS_RE.search(clause) or _V_REFERS_RE.search(absent) or (
                    pronoun and not _V_SOURCE_PREDICATE_RE.match(subject[pronoun.start():] + absent)))
                if own_terms(clause) or not (points or _V_RESULT_RE.search(absent)):
                    continue
                # A clause that points back means what the text names anywhere; a bare result only what it asserts.
                said = str if points else asserted_of
                basis = said(sentence)
                bound = bound_in(basis, tables)
                if not bound:
                    if points not in whole:
                        whole[points] = said(text or "")
                    bound, basis = bound_in(whole[points], tables), whole[points]
            per: dict[str, dict] = {}
            cited_ids_ = {e.get("call_id") for e in cited}
            for table, col, cid, value in bound:
                # A clause over sources named together, or over no source named, rests on every read
                # of them, the void read beside the one that releases it whether cited or not.
                if released(table, basis, sentence,
                            ranged or unscoped or any(c in cited_ids_ for t, _c, c, _v in bound if t == table)):
                    continue
                hit = per.setdefault(table, {"sentence": sentence, "clause": clause.strip(), "table": table,
                                             "columns": [], "calls": [], "value": value})
                hit["columns"] += [col] if col not in hit["columns"] else []
                hit["calls"] += [cid] if cid not in hit["calls"] else []
            for table, hit in per.items():
                if (table, hit["value"], tuple(hit["calls"])) in seen:
                    continue
                seen.add((table, hit["value"], tuple(hit["calls"])))
                # The stamping call a reader is pointed to: a cited one when there is one.
                cid = next((c for c in hit["calls"] if any(e.get("call_id") == c for e in cited)), hit["calls"][0])
                entry = calls.get(cid) or {}
                named, known = reads(entry)
                stamped = {_case_path(root, str(s)) for s in ((entry.get("result_meta") or {}).get("void_sources") or {})}
                hit["call"] = cid
                hit["rows_read"] = rows_read.get((table, cid), 0)
                # Way out by the other sources only when the call's view of them was whole: its result
                # named each source (with its void columns, so a stamp at its bound hides none). It
                # names those a cited call read (all of them when the stamping call is cited), so the
                # narrowed statement rests on a read the record already cites.
                hit["complete"] = bool(known and not incomplete_reason(entry))
                # Also each table a whole cited read that stamped no void asked the value of (a DNS log
                # queried for the address beside the firewall pivot); a void read's other sources are the
                # ones above, known only when its view was whole.
                asked = {t for e in cited if not incomplete_reason(e)
                         and not (e.get("result_meta") or {}).get("void_sources") for t in reads(e)[0] - set(voids)
                         if any(op in ("=", "~") and _value_named(hit["value"].lower(), _specific_terms(hit["value"]),
                                                                 op, val) for _c, op, val in _call_asks(e))}
                hit["others"] = sorted(((named - stamped - set(voids)) & cited_reads if hit["complete"] else set())
                                       | asked)
                out.append(hit)
        carry = (before, head, sourced) if sentence.rstrip().endswith(";") else None
    return out


def void_clause(hit: dict) -> str:
    """The fact of one void read as a sentence a record can carry: the
    column is empty (in the rows a bounded pass read), so the table cannot
    show whether the value was there. Worded so that no record gate reads it
    as an absence of its own, whether the call's view was cut or not."""
    from core.coverage_ledger import shown_name
    col, table = shown_name(hit["columns"][0], limit=80), shown_name(hit["table"], limit=160)
    where = (f"Column {col} is empty in the first {hit['rows_read']} rows read of {table}" if hit.get("rows_read")
             else f"Column {col} of {table} is empty")
    return f"{where} (call {hit['call']}), so it cannot show whether {hit['value']} was there"


def _absence_on_void_read(ctx) -> Optional[dict]:
    """An absence stated over a table whose asked column holds no value
    (void_absences), at any tier: the zero of such a read is no negative,
    whatever the record's confidence. The statement rests on the calls the
    analyst cited (the rule of universal_from_truncated: the cited ids when
    given, else the inferred lineage); a conclusion rests on its bases'."""
    case = _case_dir(ctx)
    entries = list((getattr(getattr(ctx, "idx", None), "by_type", None) or {}).get("tool_call", []))
    if not case or not any(isinstance((e.get("result_meta") or {}).get("void_sources"), dict) for e in entries):
        return None
    analyst = [int(c) for c in (getattr(ctx, "analyst_call_ids", None) or []) if c]
    if getattr(ctx, "basis_nodes", None) is not None or not analyst:
        cited = [int(c) for c in (ctx.input_call_ids or []) if c]
        if getattr(ctx, "linked_call_id", 0):
            cited.append(int(ctx.linked_call_id))
    else:
        cited = analyst
    refusal = void_refusal(ctx.description or "", cited, entries, case)
    if refusal is None:
        return None
    return {**refusal, "description": ctx.description, "confidence": ctx.confidence}


def void_refusal(text: str, cited, entries: list, case) -> Optional[dict]:
    """The refusal of ``text`` when it states an absence over a void read
    (void_absences, with the calls ``cited``), else None. The record gate
    and a disposition note (tools.misc.record_agent_message) read the same
    words the same way."""
    try:
        hits = void_absences(text, cited, entries, case)
    except Exception:  # noqa: BLE001 - a trace this cannot read refuses nothing
        return None
    if not hits:
        return None
    from core.coverage_ledger import shown_name
    first = hits[0]
    table = shown_name(first["table"], limit=160)
    # A refusal listed after another gate's is cut to its first 400
    # characters (tools.misc), so the head is short and the first way out is
    # the clause that states the fact (column, table, call): the cut form
    # holds it whole while the table's name and the value stay under about
    # 190 characters together. The head says in a few words that a wider
    # search does not help; the full form says why, of the column and value.
    col = shown_name(first["columns"][0], limit=80)
    ways = [f"say the limit in these words: {void_clause(first)}"]
    if first["others"]:
        ways.append("state the absence only for the sources whose rows hold the column, and name them: "
                    + ", ".join(shown_name(t) for t in first["others"][:5]))
    ways.append(f"cite a read of {table} that asks {first['value']} on a column that holds values, and name that "
                "column in the statement (table_schema lists the columns)")
    more = list(dict.fromkeys(void_clause(h) for h in hits[1:] if h["table"] != first["table"]))
    error = ("This record states an absence over a table whose asked column is empty; a search of all cells "
             "cannot show it either. Ways out, any of them: "
             + " ".join(f"({i}) {w[0].upper()}{w[1:]}." for i, w in enumerate(ways, 1))
             + (" The same holds for: " + "; ".join(more[:3]) + "." if more else "")
             + f" Why a search of every cell does not change this: {col} holds no value in the rows read, so "
             f"{first['value']} cannot stand in {col} in any row, and a table_grep or strings_grep that finds no "
             f"{first['value']} shows only that the columns holding values do not hold it; say {'(1) or (2)' if first['others'] else '(1)'} instead."
             + f" The absence read: {first['clause'][:160]!r}.")
    return {
        "success": False,
        "error": error,
        # Its own name as the gate: the completeness contract keeps a checker's
        # gate as the refusal's detail_gate (contracts._as_contract).
        "gate": "absence_on_void_read",
        "detail_gate": "absence_on_void_read",
        "objected_sentences": list(dict.fromkeys(h["sentence"] for h in hits)),
        "void_call_ids": sorted({h["call"] for h in hits}),
        "void_clause": void_clause(first),
    }


# Grammar and absence words left out of an absence sentence's class words
# (English and German function words; no artefact or case vocabulary).
_CLASS_STOP = frozenset((
    "no", "not", "none", "never", "nothing", "any", "was", "were", "is", "are", "be", "been", "the", "a", "an",
    "of", "on", "in", "at", "for", "from", "to", "by", "with", "and", "or", "that", "this", "these", "those",
    "found", "present", "seen", "observed", "detected", "recorded", "exists", "exist", "existed", "absent",
    "missing", "there", "it", "its", "has", "have", "had", "evidence", "host", "system", "kein", "keine",
    "nicht", "nie", "auf", "im", "in", "der", "die", "das", "gefunden", "vorhanden", "beobachtet"))
_CLASS_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.$-]{2,}")
# A statement of what was read, not of the host: the gate's own remedy.
_READ_SCOPE_RE = re.compile(r"(?i)\b(?:exports?|rows|tables?|timeline)\s+searched\b|\bin the (?:rows|exports?) "
                            r"(?:read|searched)\b")


def _profile_gate_on() -> bool:
    from core.envfile import env_flag
    return env_flag("ATLAS_ABSENCE_GATE_V2")


def _args_text(entry: dict) -> str:
    args = entry.get("args")
    return args if isinstance(args, str) else ""


def _profile_shortfall(ctx, sid: str, rx, hits: list, blob: str) -> Optional[str]:
    """None when a hit is credited (a read of the log itself, an export whose
    profile carries the channel and the claim's event ids, or an export with
    no profile row, with an advisory); else the refusal sentence."""
    from core.envfile import env_flag
    if not env_flag("ATLAS_ABSENCE_GATE_V2") or not str(sid).startswith(("security", "sessions")):
        return None
    case = _case_dir(ctx)
    if not case:
        return None
    from core.export_profile import claim_event_ids, export_covers
    ids = claim_event_ids(blob)
    shortfalls = []
    for e in hits:
        ok, why = export_covers(case, e, rx, ids)
        if ok:
            return None
        if ok is None:
            notes = getattr(ctx, "notes", None)
            if isinstance(notes, dict):
                notes["export_profile_advisory"] = why
            return None
        shortfalls.append(why)
    from core.contents_index import handle_clause
    return ("The searches cited read " + "; ".join(shortfalls) + ". Read the log itself (" + handle_clause()
            + "), or state the absence as what was read ('not in the <export> rows searched'), not as absent "
              "from the host.")


def _index_absence(ctx) -> Optional[dict]:
    """An absence about a host is checked against the case's own index
    (the contents index): when the index lists files on that host that the
    sentence's class words name and that no call read, the claim is refused
    with the count, an example and a handle (ATLAS_ABSENCE_GATE_V2)."""
    from core.envfile import env_flag
    if not env_flag("ATLAS_ABSENCE_GATE_V2"):
        return None
    case = _case_dir(ctx)
    if not case:
        return None
    try:
        from core.contents_index import class_absence_candidates, index_on
        from core.forensic_citation import host_mentioned, known_case_hosts
    except Exception:  # noqa: BLE001
        return None
    if not index_on():
        return None
    desc = ctx.description or ""
    if _READ_SCOPE_RE.search(desc):
        return None
    hosts = list(dict.fromkeys(known_case_hosts(case)))
    from .universal_from_truncated import _P_ABSENCE_RE, analysts_words
    for written in re.split(r"(?<=[.;!?])\s+", " ".join(desc.split())):
        # The analyst's own claim, as the universal gate reads it: a quote, a
        # hedge, a condition or the run's own progress states no absence.
        sentence = analysts_words(written)
        if not _P_ABSENCE_RE.search(sentence):
            continue
        named = [h for h in hosts if host_mentioned(h, sentence)]
        if not named and getattr(ctx, "host", ""):
            named = [ctx.host]
        if not named:
            continue
        host_words = {w.casefold() for h in named for w in re.split(r"[^A-Za-z0-9]+", h) if w}
        words = [w.strip(".-").casefold() for w in _CLASS_WORD_RE.findall(sentence)]
        words = [w for w in dict.fromkeys(words) if w and w not in _CLASS_STOP and w not in host_words
                 and not any(host_mentioned(h, w) for h in named)]
        for host in named:
            cands = class_absence_candidates(case, host, words)
            if not cands:
                continue
            ex = cands[0]
            return {
                "success": False, "gate": "negative_completeness", "detail_gate": "index_absence",
                "description": ctx.description, "confidence": ctx.confidence, "objected_sentences": [written],
                "error": (f"The case's index lists {len(cands)} file(s) matching '{' '.join(words)}' on {host} "
                          f"(for example {ex['path']}), none read. Read one ({ex['handle'] or ex['path']}) or "
                          "state the absence as 'not in the exports searched'."),
            }
    return None


def check(ctx) -> Optional[dict]:
    """The refusal names the sentences it objects to: the finding's absence
    sentences, unless the check named its own (core.work_order keeps the
    rest of a refused finding on the table)."""
    out = _check(ctx)
    if out is not None and not out.get("objected_sentences"):
        from .universal_from_truncated import _P_ABSENCE_RE, analysts_words, split_sentences
        absent = [s for s in split_sentences(ctx.description or "") if _P_ABSENCE_RE.search(analysts_words(s))]
        if absent:
            out = {**out, "objected_sentences": absent}
    return out


def _check(ctx) -> Optional[dict]:
    # An absence asserted on the strength of a program that never ran is a
    # capability gap wearing a finding's clothes — any tier, any category.
    unavailable = _absence_on_unavailable_program(ctx)
    if unavailable:
        return unavailable

    # An absence on a host whose listed image holds unread files the
    # sentence names: the case's own index answers before any manifest.
    indexed = _index_absence(ctx)
    if indexed:
        return indexed

    # Tier- and category-independent: an artifact that lives *inside* a disk
    # image cannot be declared absent while that image has never been
    # opened. This runs before the tier test on purpose — the guard it uses
    # already existed and was correct, but only UNCONFIRMED findings in a
    # manifest category ever reached it, so a SUSPECTED "no Security.evtx /
    # no System.evtx / no Prefetch" would pass straight through and become
    # the premise of the rest of the run. Confidence does not repair an
    # unexamined container.
    unopened = _absence_before_container_opened(ctx)
    if unopened:
        return unopened

    # After the unread-evidence checks, whose remedy is to read: an absence
    # over a table whose asked column holds no value, at any tier.
    void = _absence_on_void_read(ctx)
    if void:
        return void

    if ctx.tier != "UNCONFIRMED":
        return None
    desc = ctx.description or ""
    category = classify(desc)
    if not category:
        return None

    spec = MANIFESTS[category]
    cmds = _tool_cmds(ctx)
    blob = desc + " " + (ctx.supporting_evidence or "")

    # OS / channel alternative that waives the required list (e.g. a Linux host
    # satisfies LOGON_AUTH via wtmp/last instead of the Windows event channels).
    alt = spec.get("alt_satisfies")
    if alt and any(alt.search(e["cmd"]) for e in cmds):
        return None

    # DEVICE_INITIAL_ACCESS: a "no BadUSB" negative must be grounded on a COMPLETE
    # structured device-install inventory (misc.device_install_inventory parses the
    # whole setupapi.dev.log), not a keyword grep over a truncated/windowed dump.
    # And the negative cannot stand if that inventory FLAGGED a device. An explicit
    # "<log> absent from evidence" note still escapes — unless disk access stage
    # says the image was never opened.
    if category == "DEVICE_INITIAL_ACCESS":
        if _ABSENT_RE.search(blob) and _DEVLOG_NAME_RE.search(blob):
            blocked = _access_blocks_absent_escape(ctx)
            if blocked:
                return blocked
            return None
        inv = inventory_for(ctx, claim_dates(blob))
        if inv is None:
            return {
                "success": False,
                "error": (
                    f"Refusing UNCONFIRMED {category} finding: it asserts no BadUSB / "
                    f"HID-injection device, but no COMPLETE device-install inventory "
                    f"covering the window exists in the trace. USBSTOR / mass-storage "
                    f"enumeration and keyword greps over setupapi.dev.log can silently "
                    f"miss a device — run misc.device_install_inventory to enumerate "
                    f"every device, or record an explicit 'setupapi.dev.log absent from "
                    f"evidence' finding, before concluding absence."
                ),
                "description": ctx.description,
                "confidence": ctx.confidence,
                "gate": "negative_completeness",
            }
        fc = flagged_count(inv)
        if fc > 0:
            return {
                "success": False,
                "error": (
                    f"Refusing UNCONFIRMED {category} finding: it asserts no BadUSB, "
                    f"but the structured device-install inventory FLAGGED {fc} "
                    f"keystroke-injection-capable device(s) in the window (a device "
                    f"exposing both HID/keyboard and mass-storage interfaces). "
                    f"A 'no BadUSB' negative cannot stand over an inventory that "
                    f"flagged a device — disposition the flagged device(s) explicitly "
                    f"(benign, with reasons) or record it as a positive finding."
                ),
                "description": ctx.description,
                "confidence": ctx.confidence,
                "gate": "negative_completeness",
            }
        return None

    # 1) Manifest completeness — every required source touched or proven absent.
    # A category whose sources depend on what the media is (the Windows
    # event-log layout) resolves them from the trace and the claim.
    required = spec["required"]
    if callable(required):
        required = required(cmds, blob)
    where = spec["where"]
    if callable(where):
        where = where(cmds, blob)
    missing = []
    profile_refusals: list[str] = []
    for _sid, rx, hint in required:
        # What the call was asked to read: its command line and arguments
        # (a typed tool's command line names only the tool).
        hits = [e for e in cmds if rx.search(e["cmd"]) or (_profile_gate_on() and rx.search(_args_text(e)))]
        if hits:
            # A table read of an export counts for an event-log source only
            # for the channels and event ids the export's profile shows.
            why = _profile_shortfall(ctx, _sid, rx, hits, blob)
            if why is None:
                continue
            profile_refusals.append(why)
            continue
        if _ABSENT_RE.search(blob) and rx.search(blob):
            blocked = _access_blocks_absent_escape(ctx)
            if blocked:
                return blocked
            continue
        missing.append(hint)
    if profile_refusals and not missing:
        return {"success": False, "gate": "negative_completeness", "detail_gate": "export_profile",
                "description": ctx.description, "confidence": ctx.confidence,
                "error": " ".join(profile_refusals)}
    if missing:
        return {
            "success": False,
            "error": (
                f"Refusing UNCONFIRMED {category} finding: it asserts absence but the "
                f"trace never searched {len(missing)} required source(s) — "
                f"{'; '.join(missing)}. A negative is only valid over the COMPLETE "
                f"source set for the claim; absence from the subset you happened to "
                f"search is not evidence of absence. Search {where}, or record "
                f"an explicit '<source> absent from evidence' finding, before "
                f"concluding absence."
            ),
            "description": ctx.description,
            "confidence": ctx.confidence,
            "gate": "negative_completeness",
        }

    # 2) Coverage window — if the claim names a date, at least one searched source
    #    carrying a coverage_window must span it. A silent (out-of-coverage) log
    #    cannot ground a negative.
    dates = _claim_dates(blob)
    covered = [e for e in cmds if isinstance(e.get("coverage_window"), dict)]
    if dates and covered:
        def _spans(cw: dict, day: str) -> bool:
            s = (cw.get("start") or "")[:10]
            e = (cw.get("end") or "")[:10]
            return bool(s and e and s <= day <= e)

        if not any(_spans(e["coverage_window"], day) for e in covered for day in dates):
            ranges = ", ".join(
                f"{(e['coverage_window'].get('start') or '?')[:10]}→"
                f"{(e['coverage_window'].get('end') or '?')[:10]}"
                for e in covered[:4]
            )
            claim = ", ".join(dates[:4])
            return {
                "success": False,
                "error": (
                    f"Refusing UNCONFIRMED {category} finding: the searched log(s) cover "
                    f"{ranges} but the claim window ({claim}) is OUTSIDE that coverage — a "
                    f"negative cannot be drawn from a log that is silent about the window. "
                    f"Search a source that covers it: TerminalServices logs, Volume Shadow "
                    f"Copies, or carved EVTX from unallocated/pagefile/hiberfil."
                ),
                "description": ctx.description,
                "confidence": ctx.confidence,
                "gate": "negative_completeness",
            }

    return None
