"""The values a limitation denies, for the cite check's row demand.

confidence_and_citation asks a printed row for every value the description
and supporting_evidence share (_printed_by_no_call). A value the sentence
denies ("CORP-FW02 conn.csv shows no connection to 203.0.113.9") can have no
such row, so a right limitation was lowered or refused at every model. A
value is let through here (lifted) only when every one of these holds:

- (a) every sentence that names the value denies it at each place it stands:
  the analyst's words (analysts_words) hold each occurrence the raw sentence
  holds (a quoted, hedged or conditional value is never denied), and the
  words left of it back to the clause break hold the absence grammar
  (universal_from_truncated._P_ABSENCE_RE) or a search unit's zero ("zero
  rows with dst V") and no other typed value than the read sources' names;
  or the words right of it open, after at most one word, with a search
  unit's zero (negative_completeness' _V_ZERO, _V_SOME, _V_UNIT: "dst=V
  returned 0 rows");
- (b) a cited, complete call with output searched for it by the tool's own
  matcher (a pattern alternative, a where item "=" or "~");
- (c) every such search read files, and each file a sentence rests on is a
  table with a data row and no column empty in every row among the ones the
  search asked;
- (e) no form of the value (held_span's forms; for a path or a registry key
  also the stem of its last segment, which a table that splits the value
  keeps whole) stands in a file the sentences rest on;
- (d) the sentences name only sources those searches read: no known host's
  form and no case file's strong form that no read file carries, at least
  one read source, and the names a read file carries pick out read files
  only (a host alone only when the whole host was read). The case files are
  one walk per case part (evidence, analysis, exports) per part state.

The files a sentence rests on (_rests) are the read files its names pick
out: those whose named forms no other read file's named forms strictly hold
("CORP-FW02 conn.csv" rests on that host's conn.csv, not on another host's
file of the same name). A cited search of another source (the record's
other statement, a void table) then says nothing about the source the
sentence denies over. A sentence that names no source and calls it by a
demonstrative ("in this export", negative_completeness._V_SAME_SOURCE_RE,
as the void gate reads it) speaks of the source the sentence before it
named (_referred); one that names sources together or the other sources,
or that has no such sentence before it, names no read source. One that
names no source and is a read's report (a read its subject, its own count
its absence: the void gate's rule) speaks of that read only.

Telling what a denial covers needs the sentence's meaning, so a LIKELY record
that carries a lifted value is read by the adversarial evaluation
(tools.misc.record_finding); CONFIRMED needs one anyway.

Limits, each keeping the value owed (no lift, today's outcome): a value
before its denial ("V does not appear in ..."), a quoted value, a zero two
or more words after the value; a pattern search over a table with any
column empty in every row, also one that cannot hold the value's kind; a
search that read through a mounted image (the image entry is no table); a
case part above MAX_CASE_FILES (the walk is cut); a read file reached by a
file link of another name (its storage path names no case host).
"""
from __future__ import annotations

import array
import bisect
import functools
import os
import re

_PAT_KEYS = ("pattern", "patterns", "regex")
# Clause breaks left and right of an occurrence, beside the two existing
# clause splitters (negative_completeness._V_CLAUSE_RE,
# universal_from_truncated._CLAUSE_SPLIT_RE).
_PUNCT = re.compile(r"[;:,()\[\]]")
_PARTS = ("evidence", "analysis", "exports")


def lifted_values(ctx, values: list[str]) -> list[str]:
    """The values among ``values`` (no row prints them) the record's
    sentences deny over cited complete searches that read them absent."""
    if not values:
        return []
    from ._citation import extract_claims, held_form
    from .citation_support import complete_view, evidence_calls, has_output
    from .negative_completeness import _case_dir
    from .universal_from_truncated import split_sentences
    case = _case_dir(ctx)
    entries = list(getattr(getattr(ctx, "log", None), "_entries", None) or [])
    if not case or not entries:
        return []
    cited = {int(c) for c in list(getattr(ctx, "input_call_ids", None) or [])
             + [getattr(ctx, "linked_call_id", 0) or 0] if c}
    # Ceiling: a window read whose one cut is its window
    # (universal_from_truncated.window_backs) lifts nothing here; (c) counts
    # the whole file, rows outside the window included.
    calls = [e for e in evidence_calls(entries) if e.get("call_id") in cited and has_output(e) and complete_view(e)]
    sents = split_sentences(ctx.description or "")
    kinds = {x.lower(): k for k, x in extract_claims(ctx.description or "")}
    root = os.path.realpath(str(case))
    out = []
    for v in values:
        naming = [s for s in sents if held_form(v, s.lower())]
        searches = [e for e in calls if _asked(v, e)] if naming else []
        reads = [_reads(e, case) for e in searches]
        if not searches or not all(reads):
            continue
        files = sorted({p for r in reads for p in r})
        scope = set()
        for p in files:
            scope |= {(os.path.relpath(p, root) if p.startswith(root + os.sep) else p).lower(),
                      os.path.basename(p).lower()}
        if any(not _governed(v, s, scope) for s in naming):
            continue
        kind = kinds.get(v.lower(), "")
        pairs = [(e, p) for e, r in zip(searches, reads) for p in r]
        said = _referred(sents, naming, files, case, v, scope)
        # (c) and (e) over every read first; where one fails, over the files
        # the sentences rest on only (a subset, so the first pass implies it).
        if not all(_reads_absent(e, p, v, kind) for e, p in pairs):
            rest = _rests(said, files, case)
            if not rest or not all(_reads_absent(e, p, v, kind) for e, p in pairs if os.path.realpath(p) in rest):
                continue
        if _unscoped(said, files, case):
            continue
        out.append(v)
    return out


def _asked(v: str, e: dict) -> bool:
    """(b) The tool's own matchers searched v: a pattern alternative matches
    it, or a where item is "=" v or "~" a regex matching v."""
    from core.evidence_identity import call_args
    from core.table_rows import split_alternatives

    from .negative_completeness import _call_asks
    args = call_args(e)
    for k in _PAT_KEYS:
        vals = args.get(k)
        for pat in [vals] if isinstance(vals, str) else [x for x in vals or [] if isinstance(x, str)]:
            if any(rx.search(v) for _s, rx in split_alternatives(pat, args.get("ignore_case", True) is not False)):
                return True
    return any((op == "=" and str(val).strip().casefold() == v.casefold()) or (op == "~" and val.search(v))
               for _c, op, val in _call_asks(e))


def _reads(e: dict, case) -> list[str]:
    """Every file the call read (core.provenance.call_provenance, its
    ``sources`` included), resolved."""
    from core.provenance import call_provenance
    return sorted(str(p) for p in (call_provenance(e, case).get("paths") or ()))


def _governed(v: str, sentence: str, scope_forms: set[str]) -> bool:
    """(a) Every occurrence of v in the sentence is denied by its own clause."""
    return _denials(v, sentence, scope_forms) is not None


def _denials(v: str, sentence: str, scope_forms: set[str]) -> list[str] | None:
    """Per occurrence of v, what denies it: "absence" for the absence
    grammar left of it, "zero" for a search unit's zero alone ("zero rows
    with dst V", "no row matched V", "V matched 0 rows": a read's own
    result); None when one occurrence is not denied."""
    from ._citation import extract_claims, held_spans
    from .negative_completeness import _V_CLAUSE_RE, _V_SOME, _V_UNIT, _V_ZERO
    from .universal_from_truncated import (
        _CLAUSE_SPLIT_RE,
        _P_ABSENCE_RE,
        analysts_words,
    )
    said = analysts_words(sentence).lower()
    occ = held_spans(v, said)
    if not occ or len(held_spans(v, sentence.lower())) != len(occ):
        return None
    # A zero after "than" is a comparison's bound ("more than 0 rows with dst V"), no count.
    zero = re.compile(rf"(?i)(?<!\bthan\s)(?:{_V_ZERO}|\bno)\s+{_V_SOME}{_V_UNIT}\b")
    out = []
    for p in occ:
        left = said[:p]
        cut = max([0] + [m.end() for rx in (_PUNCT, _V_CLAUSE_RE, _CLAUSE_SPLIT_RE) for m in rx.finditer(left)])
        span = left[cut:]
        if _P_ABSENCE_RE.search(zero.sub(" ", span)):
            out.append("absence")
        elif zero.search(span):
            out.append("zero")
        elif _right_zero(said[p + len(v):]):
            out.append("zero")
            continue
        else:
            return None
        if any(x.lower() != v.lower() and not any(f in x.lower() for f in scope_forms)
               for _k, x in extract_claims(span)):
            return None
    return out


def _right_zero(right: str) -> bool:
    """The words right of an occurrence, to its clause's end, open (after
    at most one word) with a search unit's zero."""
    from .negative_completeness import _V_CLAUSE_RE, _V_SOME, _V_UNIT, _V_ZERO
    from .universal_from_truncated import _CLAUSE_SPLIT_RE
    ends = [m.start() for rx in (_PUNCT, _V_CLAUSE_RE, _CLAUSE_SPLIT_RE) for m in rx.finditer(right)]
    right = right[:min(ends)] if ends else right
    return bool(re.match(rf"(?i)^\W*(?:[\w-]+\s+)?(?:{_V_ZERO}|no)\s+{_V_SOME}{_V_UNIT}\b", right))


@functools.lru_cache(maxsize=512)
def _count(path: str, mtime_ns: int, size: int, pattern: str) -> dict:
    """count_matches per file version and pattern. Ceiling: a rewrite of
    the same size within one tick of a coarse file clock reads as the
    version before."""
    from tools.tabular import count_matches
    return count_matches(path, pattern, True)


def _count_pattern(v: str, kind: str) -> str:
    """Every form held_span reads, and for a composite kind (path,
    registry_key) the stem of its last segment."""
    from ._citation import _path_forms, value_forms
    anywhere, anchored = _path_forms(v)
    forms = [*value_forms(v), *anywhere, *anchored]
    if kind in ("path", "registry_key"):
        segs = [s for s in re.split(r"[\\/]+", v) if s]
        if segs:
            leaf = segs[-1]
            forms.append(leaf.rsplit(".", 1)[0] if "." in leaf.strip(".") else leaf)
    return "|".join(re.escape(f) for f in dict.fromkeys(f.lower() for f in forms if f))


def _reads_absent(e: dict, path: str, v: str, kind: str) -> bool:
    """(c) and (e): the file is a table with a data row, no asked column
    (every column for a pattern search) is empty in every row, and no form
    of v stands in it. Unreadable is not absent."""
    from core.evidence_identity import call_args
    from tools.tabular import (
        _canonicalize_names,
        _empty_columns,
        _iter_rows,
        _peek_headers,
        _refuse_nontabular,
        split_where_item,
    )
    args = call_args(e)
    sheet = args.get("sheet") if isinstance(args.get("sheet"), str) else None
    try:
        if not os.path.isfile(path) or _refuse_nontabular(path):
            return False
        if next(iter(_iter_rows(path, sheet)), None) is None:
            return False
        heads = list(_peek_headers(path, sheet))
        cols = [c for c in (_where_column(split_where_item, w) for w in args.get("where") or []
                            if isinstance(w, str)) if c]
        cols = heads if (any(args.get(k) for k in _PAT_KEYS) or not cols) else _canonicalize_names(cols, heads)
        if _empty_columns(path, sheet, cols)[0]:
            return False
        st = os.stat(path)
        n = _count(os.path.realpath(path), st.st_mtime_ns, st.st_size, _count_pattern(v, kind))
        return not (n.get("error") or n.get("scan_capped") or n.get("matched_rows"))
    except Exception:  # noqa: BLE001 - unreadable is not absent
        return False


def _where_column(split, item: str) -> str:
    """The column a where item asks, '' for one the tool cannot split."""
    try:
        return split(item)[0]
    except Exception:  # noqa: BLE001 - an item the tool cannot split asks no column
        return ""


# ── (d) the case's files, one walk per part state ─────────────────────────

class _Index:
    """The case's files for (d): their relative paths, the lowered paths
    and the dash-less ones joined (one substring search per form), the files
    per base name, and, filled lazily, each file's strong forms, realpath and
    each form's candidate files."""


_MEMO: dict = {}          # one case root: a run reads one case
STATS = {"walks": 0, "exact": 0}


def _listing(d: str):
    try:
        return hash(frozenset(os.listdir(d)))
    except OSError:
        return None


def _fresh(part: dict) -> bool:
    """A part stands while no directory its walk entered gained, lost or
    renamed an entry: the mtime first, and on a changed mtime the listing
    (an atomic replace, as the trace's save, changes the mtime and not the
    names). Ceilings: a part whose listing changed is walked again whole;
    a change within one tick of a coarse directory clock is seen at the next
    check."""
    for row in part["dirs"]:
        try:
            m = os.stat(row[0]).st_mtime_ns
        except OSError:
            return False
        if m != row[1]:
            if _listing(row[0]) != row[2]:
                return False
            row[1] = m
    return True


def _walk(case, sub: str) -> dict:
    from core.evidence_catalog import iter_case_files
    STATS["walks"] += 1
    cut, dirs = [], []
    rel = [r for r, _ab in iter_case_files(case, (sub,), cut=cut, dirs=dirs)]
    if not dirs:
        # An absent part: the case folder's listing shows its creation.
        try:
            dirs = [(str(case), os.stat(str(case)).st_mtime_ns, _listing(str(case)))]
        except OSError:
            dirs = []
    return {"rel": rel, "cut": bool(cut), "dirs": [list(d) for d in dirs]}


def case_index(case) -> _Index:
    """The memoised index of the case: a part is walked again only when it
    changed (_fresh), the index is rebuilt when a part or the Evidence Links
    file changed."""
    from core.evidence_links import linked_hosts, links_path, load_evidence_links
    from core.forensic_citation import host_name_forms, known_case_hosts
    root = os.path.realpath(str(case))
    try:
        stamp = links_path(case).read_bytes()
    except OSError:
        stamp = b""
    ix = _MEMO.get(root)
    parts = dict(ix.parts) if ix is not None else {}
    changed = ix is None or ix.links_stamp != stamp
    for sub in _PARTS:
        if sub not in parts or not _fresh(parts[sub]):
            parts[sub] = _walk(case, sub)
            changed = True
    if not changed:
        return ix
    ix = _Index()
    ix.parts, ix.links_stamp, ix.case, ix.root = parts, stamp, str(case), root
    ix.links, ix.hosts = load_evidence_links(case), known_case_hosts(case)
    ix.rel = [r for sub in _PARTS for r in parts[sub]["rel"]]
    ix.cut = any(parts[s]["cut"] for s in _PARTS)
    low = [r.lower() for r in ix.rel]
    ix.by_base = {}
    for i, r in enumerate(low):
        ix.by_base.setdefault(r.rsplit("/", 1)[-1], []).append(i)
    ix.low, ix.starts = _joined(low)
    ix.nodash, ix.nd_starts = _joined([r.replace("-", "") for r in low])
    # path_label's rows: a file under a linked path is that label's host
    ix.link_forms = [(str(e.get("path") or "").replace("\\", "/").casefold().rstrip("/"),
                      {f.casefold() for f in host_name_forms(str(e.get("label") or ""))})
                     for e in list(ix.links.get("entries") or []) + list(ix.links.get("derived") or [])
                     if e.get("label") and e.get("path") and e.get("kind") not in ("alias", "principal")]
    labels = {*ix.hosts, *linked_hosts(case, links=ix.links)}
    ix.label_forms = [{f.casefold() for f in host_name_forms(h)} for h in labels if h]
    ix.host_forms = {f for h in ix.hosts for f in host_name_forms(h)}
    ix.forms, ix.real, ix.carry = {}, {}, {}
    _MEMO.clear()
    _MEMO[root] = ix
    return ix


def _joined(paths: list[str]):
    """The paths joined by newlines, and each one's start offset."""
    starts, pos = array.array("q"), 0
    for p in paths:
        starts.append(pos)
        pos += len(p) + 1
    return "\n".join(paths) + "\n", starts


def _strong(ix: _Index, rel: str) -> frozenset:
    """A file's strong forms, as the void gate names a table (_table_forms
    over host_of_path)."""
    from core.evidence_links import host_of_path

    from .negative_completeness import _table_forms
    return frozenset(_table_forms(rel, host_of_path(ix.case, rel, ix.hosts, links=ix.links))[0])


def _forms(ix: _Index, i: int) -> frozenset:
    got = ix.forms.get(i)
    if got is None:
        STATS["exact"] += 1
        got = ix.forms[i] = _strong(ix, ix.rel[i].lower())
    return got


def _real(ix: _Index, i: int) -> str:
    got = ix.real.get(i)
    if got is None:
        got = ix.real[i] = os.path.realpath(os.path.join(ix.case, ix.rel[i]))
    return got


def _starting(text: str, starts, needle: str) -> set[int]:
    """The paths of a joined text that hold the needle."""
    out, n, pos = set(), len(starts), text.find(needle)
    while pos >= 0:
        i = bisect.bisect_right(starts, pos) - 1
        out.add(i)
        pos = text.find(needle, starts[i + 1]) if i + 1 < n else -1
    return out


def _may_carry(ix: _Index, x: str) -> list[int]:
    """Every file that can carry form x, a superset: a strong form is a base
    name or a dash suffix of a path component or of a host label
    (host_name_forms, with or without dashes), so its dash-less spelling
    stands in the dash-less path; or it is a form of a host label one of
    whose forms the path spells (host_of_path's token rule); or it is a form
    of a linked path's own label and the file lies under that path
    (path_label). Only these files get their exact forms."""
    got = ix.carry.get(x)
    if got is None:
        nd = x.replace("-", "")
        found = _starting(ix.nodash, ix.nd_starts, nd) if nd else set()
        needles = {f for fs in ix.label_forms if x in fs for f in fs} | {p for p, fs in ix.link_forms if p and x in fs}
        for f in needles:
            found |= _starting(ix.low, ix.starts, f)
        got = ix.carry[x] = sorted(found)
    return got


def _spans(low: str) -> set[str]:
    """Every substring _named can match: it starts after a character that
    is not [a-z0-9-] and ends before one (120 characters at most)."""
    edge = [i for i, c in enumerate(low) if not (c.isascii() and (c.isalnum() or c == "-"))]
    b = [0] + [i + 1 for i in edge]
    e = edge + [len(low)]
    return {low[i:j] for i in b for j in e if 0 < j - i <= 120 and low[i:j].strip()}


def _read_rels(ix: _Index, f: str) -> list[str]:
    """The case paths of a read file: the walk's paths whose realpath it is
    (evidence attached by link carries its case path's host), else its path
    under the case root, else the path itself."""
    real = os.path.realpath(f)
    names = {os.path.basename(f).lower(), os.path.basename(real).lower()}
    got = [ix.rel[i] for b in names for i in ix.by_base.get(b, ()) if _real(ix, i) == real]
    if got:
        return sorted(set(got))
    return [os.path.relpath(real, ix.root) if real.startswith(ix.root + os.sep) else f]


def _read_forms(ix: _Index, files: list[str]) -> list[frozenset]:
    """Per read file, the strong forms of its case paths."""
    return [frozenset().union(*(_strong(ix, r) for r in _read_rels(ix, f))) for f in files]


def _rests(sents: list[str], files: list[str], case) -> set[str]:
    """The read files (realpaths) the sentences rest on: per sentence, the
    read files whose forms it names and whose named forms no other read
    file's named forms strictly hold. Two files it names alike both count.
    Empty when a sentence names no read file or the walk was cut (owed)."""
    from .negative_completeness import _named
    ix = case_index(case)
    if ix.cut:
        return set()
    strong = _read_forms(ix, files)
    out: set[str] = set()
    for s in sents:
        low = s.lower()
        nf = [frozenset(x for x in forms if _named(x, low)) for forms in strong]
        if not any(nf):
            return set()
        out |= {os.path.realpath(f) for f, n in zip(files, nf) if n and not any(n < m for m in nf)}
    return out


def _referred(sents: list[str], naming: list[str], files: list[str], case, v: str,
              scope_forms: set[str]) -> list[str]:
    """The naming sentences as their sources are read, for (c), (e) and (d).
    One that names no source (sources together or the other sources are
    named) is: joined to the nearest sentence before it that names a source
    when it calls its source by a demonstrative (_V_SAME_SOURCE_RE: the
    source named last, as the void gate reads "in this export"); left out
    when a search unit's zero alone denies v in it and the sentence is a
    read's report (_read_report: "a grep for V matched 0 rows", the cited
    read's own result, of no source beyond it); else kept as it is (names
    no read source, owed). Limit: a read's report with a universal tail
    ("a grep for V matched 0 rows on every firewall") is left out too; the
    evaluation the lift requires reads that tail."""
    from .negative_completeness import (
        _V_OTHER_SOURCES_RE,
        _V_SAME_SOURCE_RE,
        _V_TOGETHER_RE,
    )

    def bare(s: str) -> bool:
        # _unscoped tests for an unread name before the read ones, so its
        # "no read source" means the sentence names no source at all.
        return _unscoped([s], files, case) == "names no read source"
    out = []
    for s in naming:
        if _V_TOGETHER_RE.search(s) or _V_OTHER_SOURCES_RE.search(s) or not bare(s):
            out.append(s)
        elif _V_SAME_SOURCE_RE.search(s):
            at = next((i for i, t in enumerate(sents) if t is s), -1)
            prior = next((t for t in reversed(sents[:max(at, 0)]) if not bare(t)), None)
            out.append(f"{prior} {s}" if prior is not None else s)
        elif set(_denials(v, s, scope_forms) or ["absence"]) != {"zero"} or not _read_report(s, v):
            out.append(s)
    return out


def _read_report(sentence: str, v: str) -> bool:
    """Every clause of the sentence that holds v (the void gate's clauses)
    is a read's report by the void gate's own rule: a read is its subject
    (negative_completeness._V_READ_SUBJECT_RE) and its absence is that
    read's own count (_own_count_only). "No records for V exist in the
    environment" or "zero results across all hosts" has no read as its
    subject and says what the evidence holds. The absence is read as
    negative_completeness._absence_in reads it, with what a text search
    returned kept (_asserted's ``searched``): the void gate takes that out
    because a grep reads bytes, not a column, while here it is the report."""
    from ._citation import held_form
    from .negative_completeness import (
        _V_ABSENCE_RE,
        _V_READ_SUBJECT_RE,
        _V_ZERO_ENDS_RE,
        _asserted,
        _own_count_only,
        _void_clauses,
    )
    from .universal_from_truncated import _P_ABSENCE_RE

    def absence(clause: str) -> str:
        said = _asserted(clause, searched=True)
        hits = [m.start() for m in (rx.search(said) for rx in (_P_ABSENCE_RE, _V_ABSENCE_RE, _V_ZERO_ENDS_RE)) if m]
        return said[min(hits):] if hits else ""
    held = [c for c, _p in _void_clauses(sentence) if held_form(v, c.lower())]
    return bool(held) and all(_V_READ_SUBJECT_RE.match(c) and _own_count_only(absence(c)) for c in held)


def _unscoped(sents: list[str], files: list[str], case) -> str:
    """(d) Why the sentences name a source the reads did not cover, '' when
    they do not: a known host's form or a case file's strong form that no
    read file carries, no read source at all, or names of a read file that
    also pick out an unread file."""
    from .negative_completeness import _V_DIGITS_RE, _named
    ix = case_index(case)
    if ix.cut:
        return "the case walk was cut"
    read = {os.path.realpath(f) for f in files}
    strong = _read_forms(ix, files)
    for s in sents:
        low = s.lower()
        nf = [frozenset(x for x in forms if _named(x, low)) for forms in strong]
        on_read = frozenset().union(*nf)
        hostf = {f for f in ix.host_forms if _named(f, low)} - on_read
        if hostf:
            return f"names an unread source {sorted(hostf)}"
        for t in sorted(_spans(low)):
            if t in on_read or _V_DIGITS_RE.match(t) or not _named(t, low):
                continue
            if t in ix.by_base:
                return f"names an unread source {t!r}"
            # a component's or a label's strong form has a digit and a letter
            # and four characters at least (host_name_forms)
            if (len(t) >= 4 and any(c.isdigit() for c in t) and any(c.isalpha() for c in t)
                    and any(_real(ix, i) not in read and t in _forms(ix, i) for i in _may_carry(ix, t))):
                return f"names an unread source {t!r}"
        if not on_read:
            return "names no read source"
        if not any(n and not any(_real(ix, i) not in read and n <= _forms(ix, i)
                                 for i in set.intersection(*(set(_may_carry(ix, x)) for x in n)))
                   for n in nf):
            return f"the names {sorted(on_read)} also pick out an unread file"
    return ""
