"""Gate: the calls a finding cites must be about the evidence it describes.

``lineage_required`` proves every cited call_id exists. This gate asks the
next question: does the cited work concern the artifacts the finding names?
A finding about a document carved from a disk image that cites only packet
searches over a capture carries a valid-looking citation and no support —
and because the hash chain and the id check both hold, nothing downstream
notices. A meaningless link is worse than a missing one: it survives review.

The judgement is made on concrete artifact references only, never on prose.
The file and path names in the description (and supporting evidence),
``core.entities.artifact_tokens``, are searched for by name in what the
trace recorded about each cited call: its command, evidence reference,
arguments, result excerpt and the head of the output kept on disk
(``names_in_entry``). A search, not a second extraction: a table read shows
a file as row cells (a relative ``.\\Users\\...`` folder, a bare file name)
that the extractor reads as no path, while the name is in them. It refuses
only when the finding names artifacts, a cited call names others (the
extractor over the call's recorded text, its spill left out) and no cited
call shows a described name. A finding without a concrete path, a cited
reason/correlate call that names none, and a call whose result the trace
cut and kept nowhere else are left alone: there is nothing to compare, or
the rows past the cut were never read, and an unjustified refusal blocks
real work.

Lineage that Atlas inferred (the agent omitted ``input_call_ids``) is never
refused here: the agent did not choose those citations, so relevance is
enforced where they are chosen — ``tools.misc._infer_input_call_ids`` prefers
recent calls that name the finding's artifacts, by the same search.

``ATLAS_LINEAGE_RELEVANCE=0`` disables the gate.
"""
from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Optional

from core.entities import _STRUCTURAL_DIRS, artifact_tokens

# How much of a call's spilled output is searched for the described names.
# At least core.paths.OUTPUT_CAP (pinned by a test): the head covers all the
# model was shown of the call, so a name it saw in a late row is found.
SPILL_HEAD_CHARS = 200_000


# A command names what ran, not always what it was about: a wrapper may
# hand the tool a staged alias, or a typed tool's subprocess may name only
# a working copy. The evidence reference and arguments the trace stamped on
# the call say what the analyst asked for, so relevance is judged on those
# too.
def entry_text(entry: dict, *, include_file: bool = False) -> str:
    """What a call was asked to read and what it returned. With
    ``include_file`` the head of the output kept on disk is read too: a
    parser run over a directory lists the artifacts it read in its output,
    and a long listing carries most of them past the trace excerpt."""
    parts = [str(entry.get(k) or "")
             for k in ("cmd", "evidence_ref", "args", "stdout_excerpt")]
    sf = entry.get("stdout_file") if include_file else None
    if sf:
        try:
            with open(str(sf), encoding="utf-8", errors="replace") as fh:
                parts.append(fh.read(SPILL_HEAD_CHARS))
        except OSError:
            pass
    return " ".join(parts)


# ── searching a call's text for the described names ─────────────────────
# Lexical shapes only: word boundaries, path separators and the string
# escapes of a JSON or repr text (a result excerpt is the result's JSON, so
# a path in it reads C:\\Users\\x and a line break reads \n).

_ESCAPES = ("n", "r", "t", '"')


def _sep(low: str, i: int) -> bool:
    """``low[i]`` separates path segments: a slash, either backslash of an
    escaped pair, or a lone backslash that starts no string escape. Limit: a
    lone backslash before n, r, t or a quote is read as an escape, so a
    plain-text folder named n... directly below one is not seen as one."""
    c = low[i]
    if c == "/":
        return True
    if c != "\\":
        return False
    nxt = low[i + 1:i + 2]
    return nxt == "\\" or (i > 0 and low[i - 1] == "\\") or nxt not in _ESCAPES


def _escapes(low: str, i: int) -> bool:
    """``low[i]`` follows an odd run of backslashes: the last one starts a
    string escape (``\\n``), where an even run is escaped backslashes and
    ``low[i]`` starts the next segment (``C:\\\\x\\\\ta.exe`` names
    ``ta.exe``)."""
    j = i
    while j > 0 and low[j - 1] == "\\":
        j -= 1
    return (i - j) % 2 == 1


def _occurrences(low: str, name: str, is_file: bool = False):
    """Where ``name`` stands as a whole word in ``low``: no letter, digit,
    underscore, dot or hyphen before it (a string escape such as \\n may
    be), no letter, digit or underscore after it, and for a folder no
    hyphen either. A dot after it is allowed (``x.exe`` is shown by
    ``x.exe.bak`` and ``x.exe:stream``), and so is a hyphen after a file
    name: an extension carries none, as core.entities reads it, so a
    Prefetch name ``X.EXE-1A2B3C4D.pf`` shows ``x.exe``."""
    n = len(name)
    after = "_" if is_file else "_-"
    i = low.find(name)
    while i >= 0:
        e = i + n
        b = low[i - 1] if i else ""
        a = low[e] if e < len(low) else ""
        if ((not b or not (b.isalnum() or b in "_.-")
             or (b in "nrt" and _escapes(low, i - 1)))
                and not (a and (a.isalnum() or a in after))):
            yield i, e
        i = low.find(name, i + 1)


def _in_path(low: str, s: int, e: int) -> bool:
    """The name at ``low[s:e]`` stands in a path: a folder with something
    below it, or one below a folder, a root (``\\Users\\x``, ``C:\\x``,
    ``.\\x``, ``/x``) or a folder every system has (``users/x``, the
    structural folders of core.entities). Any other bare segment before it
    (``EXAMPLE\\jane.doe``, a domain and an account) is no path. Limit: a segment holding a space is
    cut there, so a folder below one (``John Smith\\x``) needs a separator
    after it to count."""
    if e < len(low) and _sep(low, e):
        return True
    j = s
    while j > 0 and _sep(low, j - 1):
        j -= 1
    if j == s:
        return False
    k = j
    while k > 0 and not (low[k - 1].isspace() or low[k - 1] in "\"'\\/"):
        k -= 1
    if k > 0 and _sep(low, k - 1):
        return True
    seg = low[k:j]
    return (seg in ("", ".", "..", "~") or (len(seg) == 2 and seg[1] == ":")
            or seg in _STRUCTURAL_DIRS)


def _shows(low: str, name: str, is_file: bool) -> bool:
    if name not in low:
        return False
    return any(is_file or _in_path(low, s, e) for s, e in _occurrences(low, name, is_file))


def described_names(text: str) -> dict[str, bool]:
    """The artifact names ``text`` refers to (``artifact_tokens``), each
    with how a call's text is searched for it: True for a file name (a
    dotted name the text writes at a path's end or alone), found as a whole
    word; False for a folder or a dotless name, found only inside a path,
    so a listing that names an account the way a profile folder is named
    does not show the folder. Limit: a dotted folder that ends a path in
    the text (``C:\\Users\\jane.doe``) is taken for a file name."""
    low = (text or "").lower()
    return {
        n: "." in n and any(not (e < len(low) and _sep(low, e))
                            for _, e in _occurrences(low, n, True))
        for n in artifact_tokens(text)
    }


# Per spill file state (real path, size, mtime) and (name, kind): whether
# its head shows the name. A scan over the trace's recent past runs several
# times per finding (lineage inference, the evidence auto-fill, this gate's
# fallback); a spill is read once per name it is asked about. Bounded by
# clearing, like the other per-process caches.
_SPILL_SHOWS: dict[tuple[str, int, int], dict[tuple[str, bool], bool]] = {}


def _spill_shows(entry: dict, names: list[str], wanted: Mapping[str, bool]) -> set[str]:
    from core.indicators import spill_file
    sf = spill_file(entry)
    try:
        st = os.stat(sf)
    except OSError:
        return set()
    key = (os.path.realpath(sf), st.st_size, st.st_mtime_ns)
    known = _SPILL_SHOWS.get(key)
    if known is None:
        if len(_SPILL_SHOWS) >= 5000:
            _SPILL_SHOWS.clear()
        known = _SPILL_SHOWS[key] = {}
    todo = [n for n in names if (n, wanted[n]) not in known]
    if todo:
        try:
            with open(sf, encoding="utf-8", errors="replace") as fh:
                low = fh.read(SPILL_HEAD_CHARS).lower()
        except OSError:
            return {n for n in names if known.get((n, wanted[n]))}
        for n in todo:
            known[(n, wanted[n])] = _shows(low, n, wanted[n])
    return {n for n in names if known.get((n, wanted[n]))}


def names_in_entry(entry: dict, wanted: Mapping[str, bool], *,
                   spill: bool = True) -> set[str]:
    """The ``wanted`` names (``described_names``) a call's recorded text
    shows: its command, evidence reference, arguments and result excerpt,
    then, with ``spill``, the head of its spilled output (found through
    ``core.indicators.spill_file``, so a moved or copied case still reads
    its spills). Every row the model was shown is searched, in the shape the
    call printed it."""
    if not wanted:
        return set()
    low = entry_text(entry).lower()
    found = {n for n, f in wanted.items() if _shows(low, n, f)}
    rest = [n for n in wanted if n not in found]
    if spill and rest and entry.get("stdout_file"):
        found |= _spill_shows(entry, rest, wanted)
    return found


def _unread(entry: dict) -> bool:
    """The trace cut the call's result (an excerpt at its length bound) and
    no readable spill keeps the rest: what the call showed past the cut was
    never read, so it is not judged against the finding."""
    from core import execution_log
    from core.indicators import spill_file
    if len(str(entry.get("stdout_excerpt") or "")) < execution_log.TRACE_EXCERPT_CHARS:
        return False
    sf = spill_file(entry)
    return not (sf and os.path.isfile(sf) and os.access(sf, os.R_OK))


def judged_calls(cited: list[tuple[int, dict]],
                 wanted: Mapping[str, bool]) -> list[tuple[int, dict, frozenset[str]]] | None:
    """How the cited calls stand to the described names. None when a cited
    call shows one of them; else the cited tool calls judged against the
    finding, with the artifacts each names: those whose recorded text
    without the spill names artifacts and whose result was read. Empty when
    no cited call can be judged."""
    judged = []
    for cid, entry in cited:
        if entry.get("type") != "tool_call":
            continue
        if names_in_entry(entry, wanted):
            return None
        tokens = frozenset(artifact_tokens(entry_text(entry)))
        if tokens and not _unread(entry):
            judged.append((cid, entry, tokens))
    return judged


def check(ctx) -> Optional[dict]:
    if os.environ.get("ATLAS_LINEAGE_RELEVANCE", "1").strip() == "0":
        return None
    if getattr(ctx, "lineage_inferred", False):
        return None

    described = described_names(
        f"{ctx.description or ''} {ctx.supporting_evidence or ''}")
    if not described:
        return None

    cids = list(getattr(ctx, "input_call_ids", None) or [])
    linked = getattr(ctx, "linked_call_id", 0)
    if linked and linked not in cids:
        cids.append(linked)
    # The calls Atlas located beside the citation name artifacts too.
    for cid in getattr(ctx, "located_call_ids", None) or []:
        if cid not in cids:
            cids.append(cid)
    by_call_id = getattr(getattr(ctx, "idx", None), "by_call_id", None) or {}

    judged = judged_calls([(cid, by_call_id.get(cid) or {}) for cid in cids], described)
    if not judged:
        return None
    cited: set[str] = set().union(*(tokens for _, _, tokens in judged))
    cited_calls = [(int(cid), str(entry.get("cmd") or "")[:80]) for cid, entry, _ in judged]
    # The calls the trace holds about the described artifacts would pass the
    # citation once (the earlier repair put them in place of the cited ids):
    # the refusal rate stays what it was, and a finding that passes only
    # through them is disclosed as not shown by its citation status.
    try:
        from tools.misc import _LINEAGE_LOOKBACK, _calls_about
        lookback = list(getattr(getattr(ctx, "log", None), "_entries", None) or [])[-_LINEAGE_LOOKBACK:]
        if _calls_about(lookback, described):
            return None
    except Exception:  # noqa: BLE001
        pass

    return {
        "success": False,
        "error": (
            "The cited calls are not about the artifacts this finding "
            f"describes. Finding names {sorted(described)[:6]}; the cited "
            "calls name "
            + "; ".join(f"call {cid}: {cmd}" for cid, cmd in cited_calls[:4])
            + ". Cite the call that read or produced the described artifact "
            "(its _atlas_call_id), or drop the unrelated ids — or omit "
            "input_call_ids and let Atlas infer lineage from the calls that "
            "touched these artifacts."
        ),
        "description": ctx.description,
        "confidence": ctx.confidence,
        "gate": "lineage_relevance",
        "described_artifacts": sorted(described),
        "cited_artifacts": sorted(cited),
    }
