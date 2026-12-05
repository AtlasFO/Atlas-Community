"""The parts of an investigation request, and whether each is answered.

A request asks for several things at once ("image integrity, operating
system, install date, timezone, ..."). Each thing is a part with a kind of
value it asks for (core.answer_values), and a part is answered by a linked
belief that carries a value of that kind in the clause that names the part,
limited when the analyst states a basis (absent, examined without result,
unreadable, out of scope), or open. A task's status is derived from its
parts by a total rule: with no open part, answered when at least one part
is answered, else blocked on missing evidence whatever the bases; with an
open part, partial when another part is answered or limited, else open.

The split here is deterministic: one part per child bullet, else one per
top-level item of the request's body (split outside parentheses at
semicolons, arrows and commas; a conjunction splits a comma-list item of
single words, or a phrase followed by a determiner), guidance sentences
dropped, a parenthesised list opened into parts. A model split with code
anchoring may replace it on the run's writer path; parts keep their status
by text across re-splits.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable

from core.answer_values import LEAD_VERB_RE as _LEAD_VERB_RE
from core.answer_values import VALUE_TYPES, asks_many, bind, type_for

PART_KINDS = ("value", "relation", "umbrella", "standard")
PART_STATUSES = ("open", "answered", "limited")
LIMITATION_BASES = ("source_absent", "examined", "unreadable", "out_of_scope")
# The typing the deterministic split writes; a stored split of an older
# version is re-typed in place (retype_parts).
SPLIT_VERSION = "det-2"

_GUIDANCE_RE = re.compile(
    r"(?i)^\s*(?:beware|note|nb|keep\b|do not|don't|never|see\b|per\b|e\.g\.|i\.e\.|cf\.|hint|"
    r"remember|beachte|hinweis)")
# A part that opens with a question word asks for that kind of thing,
# whatever nouns follow ("who owns the machine" asks for a name). A place is
# stated by a path, a host, a share or a site alike, so "where" asks for a
# thing no one kind names. A modal opens a decision question only before its
# subject (a determiner or a pronoun): "should the operators ..." is one,
# "May logons on the DC" and "Will Roe's account" are not. The word lists
# are closed classes of English and German grammar.
_QUESTION_TYPES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(rx, re.I), kind) for rx, kind in (
        (r"^(?:who|whom|whose|wer|wessen)\b", "name"),
        (r"^(?:when|wann)\b", "datetime"),
        (r"^(?:where|wo)\b", "name"),
        (r"^(?:how\s+many|how\s+much|wie\s*viele)\b", "count"),
        (r"^(?:whether|is|are|was|were|did|does|has|have|had|can|could|any|ob|ist|sind|war|"
         r"waren|wurde|wurden|gab|gibt|hat|haben)\b", "yes_no"),
        (r"^(?:do|must|should|shall|will|would|may|might|need|muss|müssen|soll|sollen|sollte|wird|"
         r"werden|kann|können|darf)\s+(?:the|a|an|this|these|those|all|any|every|each|we|they|it|he|"
         r"she|there|der|die|das|ein|eine|es|man|wir|sie|er)\b", "yes_no"),
    ))
_LIST_QUESTION_RE = re.compile(r"(?i)^(?:which|what|welche[rs]?|was)\b")
_LIST_PAREN_RE = re.compile(r"\(([^()]*,[^()]*)\)")
_INCLUDING_PAREN_RE = re.compile(r"\((?:including|incl\.|such as|especially|z\.\s?B\.)\s+([^()]+)\)", re.I)
_OTHER_PAREN_RE = re.compile(r"\([^()]*\)")
_ARROW_RE = re.compile(r"\s*(?:→|->|=>|›)\s*")
_DETERMINER_AND_RE = re.compile(
    r"(?i)\s+(?:and|und)\s+(?=(?:the|a|an|its|their|which|where|whether|whose|die|der|das|den|dem|welche[rs]?)\b)")
_SINGLE_AND_RE = re.compile(r"(?i)^\s*(\S+)\s+(?:and|und|\+|/|&)\s+(\S+)\s*$")


def _split_re_outside_parens(text: str, rx: re.Pattern[str]) -> list[str]:
    """Split at the regex's matches that lie outside parentheses."""
    out, pos, depth = [], 0, 0
    opens = [(m.start(), 1 if m.group(0) == "(" else -1) for m in re.finditer(r"[()]", text)]
    def _depth_at(i: int) -> int:
        d = 0
        for at, delta in opens:
            if at < i:
                d = max(0, d + delta)
        return d
    for m in rx.finditer(text):
        if _depth_at(m.start()) == 0:
            out.append(text[pos:m.start()])
            pos = m.end()
    out.append(text[pos:])
    return [p for p in (x.strip() for x in out) if p]


def _split_outside_parens(text: str, seps: Iterable[str]) -> list[str]:
    out, depth, cur = [], 0, []
    i = 0
    seps = list(seps)
    while i < len(text):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0:
            hit = next((s for s in seps if text.startswith(s, i)), None)
            if hit:
                out.append("".join(cur))
                cur = []
                i += len(hit)
                continue
        cur.append(ch)
        i += 1
    out.append("".join(cur))
    return [p for p in (x.strip() for x in out) if p]


def _open_parens(item: str) -> tuple[str, list[str]]:
    """The item without its parentheticals, and the parts a parenthesised
    list or an "including ..." aside adds. Other asides (guidance, a
    descriptor) are dropped."""
    extra: list[str] = []
    def _list(m):
        extra.extend(p.strip(" .") for p in m.group(1).split(",") if p.strip(" ."))
        return " "
    def _incl(m):
        extra.extend(p.strip(" .") for p in re.split(r",|\band\b", m.group(1)) if p.strip(" ."))
        return " "
    item = _INCLUDING_PAREN_RE.sub(_incl, item)
    item = _LIST_PAREN_RE.sub(lambda m: _list(m) if not _GUIDANCE_RE.match(m.group(1)) else " ", item)
    item = _OTHER_PAREN_RE.sub(" ", item)
    return " ".join(item.split()).strip(" ,;."), [e for e in extra if not _GUIDANCE_RE.match(e)]


_SENTENCE_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z])")
_TOP_SEPS = re.compile(r"\s*;\s*|\s+—\s+|\s+–\s+|\s+\+\s+|\s*(?:→|->|=>|›)\s*")
# A subordinate clause that gives context asks for nothing of its own.
_CONTEXT_TAIL_RE = re.compile(
    r"(?i),?\s+(?:given that|given|assuming(?: that)?|knowing that|since|because|as long as|"
    r"provided that|unter der annahme|da|weil|sofern)\b.*$")
_QWORD_AND_RE = re.compile(r"(?i)^(when|where|how|wann|wo|wie)\s+(?:and|und)\s+(.+)$")


def top_level_items(body: str) -> list[str]:
    """The things a request body lists, in order."""
    body = " ".join(str(body or "").split())
    items: list[str] = []
    for sentence in _SENTENCE_RE.split(body):
        if _GUIDANCE_RE.match(sentence):
            continue
        sentence = _CONTEXT_TAIL_RE.sub("", sentence)
        for chunk in _split_re_outside_parens(sentence, _TOP_SEPS):
            comma_items = _split_re_outside_parens(chunk, re.compile(r",\s*"))
            listed = len(comma_items) > 1
            for sub in comma_items:
                sub = sub.strip(" .?")
                if not sub:
                    continue
                # "A, IP and MAC, and which card": a conjunction inside a
                # comma-list item of single words is two items, and so is
                # "when and with which credentials"; a conjunction before a
                # determiner is two items anywhere.
                m = _SINGLE_AND_RE.match(sub)
                if listed and m:
                    items += [m.group(1), m.group(2)]
                    continue
                q = _QWORD_AND_RE.match(sub)
                if q:
                    items += [q.group(1), q.group(2)]
                    continue
                items += _split_re_outside_parens(sub, _DETERMINER_AND_RE)
    out: list[str] = []
    for item in items:
        item = re.sub(r"(?i)^(?:and|und|or|oder|plus)\s+", "", item.strip(" .?—–"))
        head, extra = _open_parens(item)
        while True:
            stripped = _LEAD_VERB_RE.sub("", head).strip(" .?—–")
            if stripped == head or not stripped:
                break
            head = stripped
        if head and not _GUIDANCE_RE.match(head):
            out.append(head)
        out += extra
    return [x for x in dict.fromkeys(out) if x]


def _default_type(request_text: str) -> str:
    from core.answer_synthesis import question_kind
    return {"yes_no": "yes_no", "count": "count", "who": "name", "when": "datetime",
            "enumeration": "list"}.get(question_kind(request_text), "name")


def split_request(text: str, children: list[str] | None = None,
                  whole: bool = False) -> list[dict[str, Any]]:
    """The deterministic split of a request into parts. ``whole``: one
    narrative part, the request's own text, answered by a belief that speaks
    to it (a brief's main question beside the requests that spell it out)."""
    if whole:
        return [_part("p1", str(text or "").strip(), "narrative", "value", "default")]
    from core.answer_synthesis import is_general_question, request_body
    body = request_body(text)
    items = [c for c in (children or []) if c] or top_level_items(body) or [body]
    if len(items) == 1 and is_general_question(text):
        return [_part("p1", items[0], "narrative", "umbrella")]
    default = _default_type(text)
    parts: list[dict[str, Any]] = []
    for i, item in enumerate(items, 1):
        by_question = next((k for rx, k in _QUESTION_TYPES if rx.match(item)), None)
        by_table = None if by_question else type_for(item)
        kind_type = by_question or by_table or ("list" if _LIST_QUESTION_RE.match(item) else default)
        typed_by = "question" if by_question else "table" if by_table else "default"
        if kind_type == "relation":
            parts.append(_part(f"p{i}", item, "relation", "relation", typed_by))
        elif kind_type in ("yes_no",):
            parts.append(_part(f"p{i}", item, "yes_no", "value", typed_by))
        else:
            parts.append(_part(f"p{i}", item, kind_type, "value", typed_by))
    return parts


# What a part keeps when its task is split again under the same text: its
# state, the belief its printed value was read from (value_from), the
# answers withdrawn from it (refuted) and the belief whose replacement
# reopened it (reopened_from).
_CARRIED_KEYS = ("status", "claim_ids", "value", "limitation", "closed_by", "value_from", "refuted", "reopened_from")


def _part(pid: str, text: str, type_: str, kind: str, typed_by: str = "table") -> dict[str, Any]:
    # A part whose words name no kind ("Task one", "personal artefacts")
    # is typed by default and answered by a belief that speaks to it; a
    # part that names its kind is answered only by a value of that kind.
    return {"id": pid, "text": text, "type": type_, "kind": kind, "typed_by": typed_by,
            "status": "open", "claim_ids": [], "value": "", "limitation": {}}


def ensure_parts(task: dict[str, Any], children: list[str] | None = None,
                 *, source: str = "deterministic", whole: bool = False) -> bool:
    """Give ``task`` its parts when it has none, or re-split it when its
    text changed, or when a deterministic split is to become ``whole`` or
    stop being so (a brief gained or lost its requests); parts whose text is
    unchanged keep their status. Returns True when the task changed."""
    text = str(task.get("text") or "")
    have = task.get("parts") or []
    stamp = task.get("parts_for") or ""
    if have and stamp == _norm(text) and (
            task.get("parts_source", "deterministic") != "deterministic"
            or bool(task.get("parts_whole")) == whole):
        return False
    fresh = split_request(text, children, whole)
    old_by_text = {_norm(p.get("text")): p for p in have if isinstance(p, dict)}
    for p in fresh:
        old = old_by_text.get(_norm(p["text"]))
        if old:
            for k in _CARRIED_KEYS:
                if k in old:
                    p[k] = old[k]
    task["parts"] = fresh
    task["parts_for"] = _norm(text)
    task["parts_source"] = source
    task["parts_version"] = SPLIT_VERSION
    if whole:
        task["parts_whole"] = True
    else:
        task.pop("parts_whole", None)
    return True


def retype_parts(task: dict[str, Any], children: list[str] | None = None, *, whole: bool = False) -> bool:
    """Re-type in place the parts of a deterministic split stored under an
    older typing (``parts_version``). Each value or relation part the split
    still gives under the same id and text takes the split's type, typed_by
    and kind, and loses its printed value when the type changed (a value of
    the old kind is no answer of the new one). Status, claim ids, limitation
    and the analyst's marks stay: a re-type answers and reopens nothing, so
    the caller saves the task and runs no assignment over it. Returns True
    when the task changed; a second call changes nothing."""
    have = task.get("parts") or []
    if not have or task.get("parts_source", "deterministic") != "deterministic" \
            or task.get("parts_version") == SPLIT_VERSION:
        return False
    fresh = {p["id"]: p for p in split_request(str(task.get("text") or ""), children, whole)}
    for part in have:
        new = fresh.get(part.get("id")) if isinstance(part, dict) else None
        if not new or part.get("kind") not in ("value", "relation") or _norm(part.get("text")) != _norm(new["text"]):
            continue
        if part.get("type") != new["type"]:
            part["value"] = ""
            part.pop("value_from", None)
            part.pop("reopened_from", None)     # its values are of the old kind
        part["type"], part["typed_by"], part["kind"] = new["type"], new["typed_by"], new["kind"]
    task["parts_version"] = SPLIT_VERSION
    return True


def _norm(text: Any) -> str:
    return re.sub(r"\s+", " ", str(text or "").strip()).casefold()


# ── status ────────────────────────────────────────────────────────────────

def derive_status(task: dict[str, Any], *, keep_markers: bool = True) -> str:
    """The task's status from its parts (total): see the module docstring.
    A task without parts keeps its stored status, and so do the operator
    markers ``dropped`` and ``reopened`` until the next update of the task
    (``keep_markers=False``)."""
    stored = str(task.get("status") or "open")
    parts = [p for p in (task.get("parts") or []) if isinstance(p, dict)]
    if not parts or stored == "dropped" or (keep_markers and stored == "reopened"):
        return stored
    open_ = [p for p in parts if p.get("status") == "open"]
    answered = [p for p in parts if p.get("status") == "answered"]
    limited = [p for p in parts if p.get("status") == "limited"]
    if not open_:
        return "answered" if answered else "blocked_missing_evidence"
    if answered or limited:
        return "partial"
    return "in_progress" if task.get("related_claim_ids") else "open"


def open_parts(task: dict[str, Any]) -> list[dict[str, Any]]:
    return [p for p in (task.get("parts") or []) if isinstance(p, dict) and p.get("status") == "open"]


# ── assignment ────────────────────────────────────────────────────────────

def _current(nodes: dict[str, dict], ids: Iterable[str]) -> list[dict[str, Any]]:
    out = []
    for cid in ids:
        n = nodes.get(str(cid))
        if not isinstance(n, dict):
            continue
        if n.get("kind") not in ("claim", "conclusion", "observation"):
            continue
        if str(n.get("status") or "") in ("superseded", "withdrawn", "dropped"):
            continue
        out.append(n)
    return out


# Verbs that ask whether something is there without naming it ("whether the
# machine carries viruses"): a part is answered by what it asks about, never
# by its verb alone.
_PRESENCE_VERB_RE = re.compile(
    r"^(?:carr(?:y|ies|ied|ying)|contain(?:s|ed|ing)?|hold(?:s|ing)?|held|show(?:s|ed|n|ing)?|"
    r"includ(?:e|es|ed|ing)|exist(?:s|ed|ing)?|appear(?:s|ed|ing)?|occur(?:s|red|ring)?|"
    r"us(?:e|es|ed|ing))$")


def part_words(part_text: str) -> set[str]:
    """What a part asks about: its qualifier (core.answer_values), presence
    and linking verbs set aside. When the qualifier's core held nothing but
    such a verb ("Which accounts were used for lateral movement"), the
    tail is what tells the part from its siblings: the part's words less
    kind words and presence verbs."""
    from core.answer_values import _KIND_WORDS, _tokens, qualifier
    words = {w for w in qualifier(part_text) if not _PRESENCE_VERB_RE.match(w)}
    if words:
        return words
    return {w for w in _tokens(part_text) if w not in _KIND_WORDS and not _PRESENCE_VERB_RE.match(w)}


# A presence question can name a class of thing where a belief names a
# member of it ("whether the machine carries viruses" is answered by a trojan
# detection). Security tooling is no member: "no anti-virus is installed"
# says nothing about what the machine carries.
_CLASS_MEMBERS: tuple[tuple[frozenset[str], re.Pattern[str]], ...] = (
    (frozenset({"virus", "viruses", "viren", "malware", "schadsoftware"}),
     re.compile(r"(?i)(?<![a-z-])(?:virus(?:es)?|viren|malware|schadsoftware|trojan\w*|worms?|"
                r"ransomware|backdoors?|rootkits?|spyware|keyloggers?|infect\w*)(?![a-z])")),
)


# A numbered name ("USB#2", "RM-3") is told from its siblings ("USB#3") by
# its number alone, which the word tests drop. The hyphen form counts in
# capitals only: "Windows-10" is a product a belief writes without one.
_ANCHOR_RE = re.compile(r"(?<![\w#])([A-Za-z]+)#(\d+)(?!\d)|(?<![\w-])([A-Z]{1,4})-(\d+)(?!\d)")


def anchors_carried(part_text: str, text: str) -> bool:
    """Whether ``text`` writes every numbered name of the part with its
    number: "#", "-", a space or nothing between name and number. A kind's
    own name ("SHA-256") says what is asked, not which one, and is none."""
    from core.answer_values import type_for
    for m in _ANCHOR_RE.finditer(part_text or ""):
        if type_for(m.group(0)):
            continue
        word, num = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        if not re.search(rf"(?i)(?<![A-Za-z]){re.escape(word)}(?:\s?[#-]\s?|\s)?0*{int(num)}(?!\d)",
                         text or ""):
            return False
    return True


def carries_part(part_text: str, text: str) -> bool:
    """Whether ``text`` carries the part's words the way the value binder
    requires a qualifier: all of them up to two, at least half when more.
    A word naming a class is carried by a member of it; a numbered name
    only with its number."""
    from core.answer_values import _same_word, _tokens
    words = part_words(part_text)
    if not words or not anchors_carried(part_text, text):
        return False
    need = len(words) if len(words) <= 2 else (len(words) + 1) // 2
    toks, core = _tokens(text), _tokens(part_text)

    def carried(word: str) -> bool:
        if any(_same_word(word, t, core) for t in toks):
            return True
        return any(word in keys and rx.search(text) for keys, rx in _CLASS_MEMBERS)
    return sum(1 for w in words if carried(w)) >= need



def _answers_yes_no(part_text: str, request_text: str, node: dict[str, Any], *, named: bool,
                    sole: bool = False) -> bool:
    """A yes/no part is answered by a belief that carries what the part asks
    about: in its headline (the first clause of its lead sentence) when it
    is only linked to the task, in any clause when the analyst named it for
    the part. A word the belief mentions in passing (a list of search terms)
    is no answer on its own. Only a part with no words of its own ("if so")
    is read against the request's text; a gap never answers. The request's
    only part is also answered by a belief that opens with a verdict, linked
    or named: tied to that request, it can answer nothing else."""
    from core.answer_synthesis import GAP, classify_statement, first_sentence, own_verdict
    from core.answer_values import clauses
    if not part_words(part_text):
        return _yes_no_answers(part_text, request_text, node)
    stmt = str(node.get("statement") or "")
    if classify_statement(stmt) == GAP:
        return False
    if sole and own_verdict(first_sentence(stmt)):
        return True
    if named:
        return any(carries_part(part_text, c) for c, _off in clauses(stmt))
    head = clauses(first_sentence(stmt))
    return bool(head) and carries_part(part_text, head[0][0])


# The kinds whose recogniser reads every way prose states the value: a
# dotted quad, a colon-hex run, user@domain, a hex digest, a dotted site
# name. A belief it reads no such value in states none, so the analyst's
# link alone does not answer such a part. The other kinds keep the link:
# a name, an account, a path, a date or a count has phrasings no pattern
# reads ("the morning of the fifth", "a dozen"), beside the part's words. A
# bare question word typed by itself ("when", "who", "where") has no words to
# stand beside its value: like these kinds, it needs the value read.
STRICT_VALUE_TYPES = frozenset({"ip", "mac", "email", "hash", "domain"})


def _needs_read_value(part: dict[str, Any]) -> bool:
    """A strict kind, or a part with no words of its own that its question
    word typed: the analyst's link answers it only through a value read."""
    return (str(part.get("type") or "") in STRICT_VALUE_TYPES
            or (part.get("typed_by") == "question" and not part_words(str(part.get("text") or ""))))


def _clause_answers(part_text: str, node: dict[str, Any], refuse: tuple[str, ...],
                    request_text: str = "") -> bool:
    """A clause of the belief carries the part's words, in a statement whose
    kind is not in ``refuse``. The statement is the clause up to the next
    semicolon or sentence end, a "label: facts" pair read as one: a belief
    that walks through several parts is judged part by part, not by its
    lead. A part with no words of its own ("why", "for each") is judged
    against the request's whole text instead, its label included: for a
    request that is a bare list, the label is its only subject."""
    from core.answer_synthesis import classify_statement, speaks_to
    from core.answer_values import clauses
    if part_words(part_text):
        def says(clause: str) -> bool:
            return carries_part(part_text, clause)
    elif request_text:
        host = str(node.get("host") or "")

        def says(clause: str) -> bool:
            return speaks_to(request_text, clause, host, strict=True)
    else:
        return False
    stmt = " ".join(str(node.get("statement") or "").split())
    pieces = clauses(stmt)
    for i, (clause, off) in enumerate(pieces):
        if not says(clause):
            continue
        j = i
        while j + 1 < len(pieces) and ":" in stmt[pieces[j][1] + len(pieces[j][0]):pieces[j + 1][1]]:
            j += 1
        if classify_statement(stmt[off:pieces[j][1] + len(pieces[j][0])]) not in refuse:
            return True
    return False


def _speaks_to_value_part(part_text: str, node: dict[str, Any], request_text: str = "") -> bool:
    """An analyst-named belief answers a value part whose value the binder
    cannot read when a clause carries the part's words (the request's, for a
    part with none of its own) in a statement that is neither a gap nor an
    absence: an absence cannot supply a value; it is a limitation, not an
    answer."""
    from core.answer_synthesis import ABSENCE, GAP
    return _clause_answers(part_text, node, (GAP, ABSENCE), request_text)


def _lists_several(part: dict[str, Any], request_text: str, node: dict[str, Any],
                   known_hosts: Iterable[str]) -> bool:
    """A part that asks for several values of its kind, and a belief that
    states several with no clause naming the part beside one: the binder
    picks none of them for a part that asks for one, but for this part they
    are the answer together. Not a gap, an absence or a reading."""
    from core.answer_synthesis import ABSENCE, GAP, classify_statement
    from core.answer_values import STRONG_TYPES, explicit_candidates
    text, typ, stmt = str(part.get("text") or ""), str(part.get("type") or ""), str(node.get("statement") or "")
    if typ not in STRONG_TYPES or not asks_many(text) or str(node.get("kind") or "") == "observation" \
            or classify_statement(stmt) in (GAP, ABSENCE):
        return False
    return len(explicit_candidates(text, typ, stmt, question=request_text, known_hosts=known_hosts,
                                   prefer=_typed_values(node, typ))) > 1


def _yes_no_answers(part_text: str, request_text: str, node: dict[str, Any]) -> bool:
    """The belief speaks to the part (or, for a part that is the request
    itself, to the request); a gap statement never answers."""
    from core.answer_synthesis import GAP, classify_statement, first_sentence, speaks_to
    stmt = str(node.get("statement") or "")
    if classify_statement(stmt) == GAP:
        return False
    lead = first_sentence(stmt)
    host = str(node.get("host") or "")
    if speaks_to(part_text, lead, host, strict=True):
        return True
    return bool(request_text) and speaks_to(request_text, lead, host, strict=True)


def _relation_answers(request_text: str, node: dict[str, Any]) -> bool:
    from core.answer_synthesis import _relates, _relation_sides, first_sentence
    sides = _relation_sides(request_text)
    if sides is None:
        return False
    return _relates(first_sentence(str(node.get("statement") or "")), sides)


_NEGATED_CLAUSE_RE = re.compile(
    r"(?i)\b(?:no|not|never|none|neither|without|absent|missing|unknown|could not|cannot|"
    r"nicht|kein|keine|keinen|nie|ohne|fehlt|unbekannt)\b")


# A part's kind and the indicator types that state a value of it. Both
# vocabularies are Atlas's own (core.answer_values.TYPES and
# core.indicators.TYPES); the table wires one to the other.
_INDICATOR_TYPES_FOR = {
    "ip": ("ip",), "mac": ("mac",), "domain": ("domain",), "email": ("email",),
    "hash": ("hash",), "account": ("account",), "host": ("host",),
    "path": ("path", "file"), "identifier": ("serial", "credential_id", "cloud_resource"),
}


def _typed_values(node: dict[str, Any], part_type: str) -> list[str]:
    """The values the belief types as indicators of the part's kind."""
    from core.indicators import rows_of
    wanted = _INDICATOR_TYPES_FOR.get(part_type, ())
    return [str(r.get("value") or "") for r in rows_of(node) if r.get("type") in wanted]


# "X, not Y" in an aside: it says whose the clause's act is and denies
# another's ("(ExampleUpdate.exe, not the implant)", "(by the updater, not
# by the malware)"). An agent preposition or a determiner follows the
# negator, so a corrected detail with neither ("TCP 443, not 80") is no
# contrast; one written with a determiner ("TCP 443, not the default port
# 80") reads as a contrast and refuses a confirming clause. Closed grammar
# of English and German, as _NEGATED_CLAUSE_RE.
_CONTRAST_RE = re.compile(
    r"(?i)(?:^|[,;]\s*|\b(?:and|but|und|aber|sondern)\s+)(?:not|nicht)\s+"
    r"(?:(?:by|from|via|through|von|vom|durch|über|ueber|per)\s+"
    r"(?:(?:the|a|an|its|der|die|das|dem|den|des|ein|eine|einem|einen|einer)\s+)?"
    r"|(?:the|a|an|its|der|die|das|dem|den|ein|eine|einen)\s+)[\w.\\-]+")


def _value_scope(clause: str, value: str, part_text: str) -> str:
    """The text whose polarity governs ``value`` in ``clause``: the clause
    with the bracketed asides that speak of something else taken out. An
    aside ("(...)", the outermost pair, kept or dropped whole) stays when

    - it holds the value itself, at any of its occurrences ("(it did not
      connect to V)", "lists V (the host never reached V)");
    - it holds a word of the part's qualifier, auxiliaries apart ("(made
      by X, not by beacon.exe)", "(no connection was ever made)"): it
      speaks of what the part asks about, so its negation is about the
      value's tie to the part;
    - it holds a contrastive negation ("(X, not the implant)"): it says
      whose the clause's act is, by whatever word the belief has for the
      part's subject (_CONTRAST_RE).

    Any other aside is a remark on something else ("(the proxy did not
    log it)", "(time zone not shown)", "(port 443; no DNS lookup)") and
    its negation says nothing of the value. That includes a bare hedge
    with no word of the part ("(not confirmed in the firewall log)"): the
    binder reads which value a clause gives; how sure the belief is, is its
    tier, which the weak listing and the answer floor read. A value not
    found literally (a list the binder joined): the whole clause.

    Ceilings. On the refusing side: an aside that holds a part word and
    negates something else refuses a confirming clause ("... connected to
    V (no other connection was seen)", "(connection time not recorded)",
    "CORP\\jane.doe created the scheduled task (the task was never run)"):
    the belief states the value in a plain clause to answer. On the binding
    side: an aside that denies the value's tie to the part with none of
    the three marks (a pronoun or a synonym for the subject, "(the implant
    never ran)", "(never reached)", "(she was not logged on then)") is
    dropped and the clause gives the value. Which words deny a tie is open
    vocabulary and no list is kept for it; the reads that could put a
    withdrawn value back take no scope at all (``whole`` in _states_value)."""
    from core.answer_values import _AUX, _overlap, _tokens, paren_spans, qualifier
    if not value or "(" not in clause or value.casefold() not in clause.casefold():
        return clause
    spans = paren_spans(clause)
    words, core = qualifier(part_text) - _AUX, _tokens(part_text)
    out, pos = "", 0
    for a, b in sorted(s for s in spans if not any(o[0] < s[0] and s[1] < o[1] for o in spans)):
        aside = clause[a + 1:b]
        kept = (value.casefold() in aside.casefold() or _overlap(words, _tokens(aside), core) > 0
                or _CONTRAST_RE.search(aside))
        out += clause[pos:a] + (f" {aside} " if kept else " ")
        pos = b + 1
    return out + clause[pos:]


def _states_value(clause: str, value: str, part_text: str, *, whole: bool = False) -> bool:
    """The clause states the value: its scope (_value_scope) is neither a
    gap, an absence nor a negation. One predicate for the value read
    (_value_answers) and the carrier read (_states). ``whole`` reads the
    clause with every aside as the scope: any negation in it refuses."""
    from core.answer_synthesis import ABSENCE, GAP, classify_statement
    scope = clause if whole else _value_scope(clause, value, part_text)
    return classify_statement(scope) not in (GAP, ABSENCE) and not _NEGATED_CLAUSE_RE.search(scope)


def _value_answers(part: dict[str, Any], request_text: str, node: dict[str, Any],
                   known_hosts: Iterable[str], *, explicit: bool = False,
                   prefer: Iterable[str] | None = None, whole: bool = False) -> str | None:
    """The value a belief carries for the part, or None: a gap statement
    never answers, and a clause that states an absence answers no value
    part even when another clause of the same belief states a value. The
    analyst naming the belief (``explicit``) waives the part's qualifier.
    ``prefer`` replaces the belief's typed indicators as the values ranked
    first within the clause the binder settles on. ``whole``: no aside is
    taken out of the clause before its polarity is read (_states_value)."""
    stmt = str(node.get("statement") or "")
    part_type = str(part.get("type") or "")
    value, clause = bind(str(part.get("text") or ""), part_type, stmt,
                         question=request_text, known_hosts=known_hosts, explicit=explicit,
                         prefer=_typed_values(node, part_type) if prefer is None else prefer)
    if not value:
        return None
    # The clause that carries the value must state it: one that says the
    # thing was not examined, or is absent, states no value. Read in the
    # value's scope: an aside about something else decides nothing.
    if not _states_value(clause, value, str(part.get("text") or ""), whole=whole):
        return None
    return value


def _restates(part: dict[str, Any], request_text: str, node: dict[str, Any], stored: str,
              known_hosts: Iterable[str]) -> bool:
    """A belief restates the value an answered part prints. The binder
    reads it as it reads a belief named for the part (the qualifier
    waived: a row of evidence carries none of the part's words), with the
    stored value ranked first where the clause it settles on states several
    of the kind (a connection row holds two addresses, a copy two paths).
    Which clause answers is the binder's: one that carries the part's words
    and states another value, a gap, an absence or a negation restates
    nothing, and the ordinary read then decides (a correction, a reopen).
    Ceiling: a correction that keeps the stored value in the clause of the
    new one ("reached W through V") reads as a restatement."""
    got = _value_answers(part, request_text, node, known_hosts, explicit=True, prefer=stored.split(", "))
    return bool(got) and got.casefold() == stored.casefold()


def host_scope(task: dict[str, Any], known_hosts: Iterable[str] = ()) -> tuple[tuple[str, ...], bool]:
    """The hosts a per-host part is judged against (the case's known hosts
    and the hosts the task's parts are on) and ``sole``: the task's
    per-host parts are all on one host, so a belief on no stated host is
    that host's."""
    own = list(dict.fromkeys(str(p.get("host")).strip() for p in task.get("parts") or []
                             if isinstance(p, dict) and str(p.get("host") or "").strip()))
    known = [str(h).strip() for h in known_hosts if str(h or "").strip()]
    return tuple(dict.fromkeys([*known, *own])), len(own) == 1


def host_facts(node: dict[str, Any], hosts: tuple[str, ...]) -> tuple[frozenset[str], bool, bool]:
    """What a belief says about which host it is on, read once per belief:
    (the hosts it is on, lower case; free; absence). A stating belief is on
    the host it was recorded on (by any name that host owns among the
    case's hosts, forensic_citation.names_host: WS01 for CORP-WS01, never a
    short name two hosts share) and on every host its statement names (a
    stated multi-host belief). An absence is on the hosts the absence scope
    rule gives it (conclusion_door.absence_cover: the hosts its absence
    sentences name, else the host it was recorded on). A stating belief
    recorded on no host and naming none is on the host whose evidence every
    call it cites read (read_host): its ground is that host's, as a record
    naming the host would say, so no analyst is asked to restate what the
    read stamps hold. ``free``: on no host by anything it says or read."""
    from core.answer_synthesis import ABSENCE, classify_statement
    from core.forensic_citation import hosts_named, names_host
    statement = str(node.get("statement") or "")
    if classify_statement(statement) == ABSENCE:
        from core.conclusion_door import absence_cover
        cover = absence_cover(node, hosts)
        return frozenset(h.lower() for h in cover or ()), cover is None, True
    own = str(node.get("host") or "").strip()
    on = set(hosts_named(statement, hosts))
    where = own or ("" if on else read_host(node)[0])
    if where:
        on |= {h for h in hosts if names_host(h, where, hosts)}
    return frozenset(h.lower() for h in on), not own and not on, False


def read_host(node: dict[str, Any]) -> tuple[str, list[str]]:
    """(the one case host whose evidence a belief's cited calls read, those
    calls): every call the analyst cited (``analyst_call_ids``; a node that
    names none, its ``input_call_ids``) has a read stamp (``call_hosts``,
    written only for a call that read a case host), and together they read
    exactly one host. ("", []) otherwise: a cited call with no stamp, or
    reads of two hosts, leave the belief on none by its reads; a call Atlas
    located never counts. Limit: the node does not say which cited call is
    an evidence read, so a cited call of no evidence class (an external
    lookup, the analyst's own words) beside one host's reads leaves the
    belief on none here, where the record path settles a host= label that
    is no case host over the cited evidence calls alone
    (tools.misc._settle_unknown_host)."""
    stamps = node.get("call_hosts") if isinstance(node.get("call_hosts"), dict) else {}
    stamps = {str(k): v for k, v in stamps.items()}
    cited = [str(c) for c in dict.fromkeys(node.get("analyst_call_ids") or node.get("input_call_ids") or []) if c]
    if not cited or any(c not in stamps for c in cited):
        return "", []
    read: dict[str, str] = {}
    for x in (x for c in cited for x in (stamps[c] if isinstance(stamps[c], list) else [])):
        if str(x or "").strip():
            read.setdefault(str(x).strip().casefold(), str(x).strip())
    return (next(iter(read.values())), sorted(cited, key=lambda c: (len(c), c))) if len(read) == 1 else ("", [])


def host_objection(part: dict[str, Any], node: dict[str, Any], hosts: tuple[str, ...], sole: bool,
                   facts: tuple[frozenset[str], bool, bool] | None = None) -> str:
    """Why a belief cannot answer a part by its host; "" when it can. The
    one host rule of every way a belief comes to answer a part (assign,
    the analyst's structural close, carry): a part with no host takes any
    belief; a part on one host takes a belief that is on that host
    (host_facts). A belief on no host by anything it says is the host's
    only when the task has per-host parts of that one host (``sole``,
    host_scope). The reasons: "none" (on no host), "scope" (an absence
    over other hosts), "other" (recorded on or naming other hosts only).
    Limit: a statement that names the host only by an address bound to it
    does not name it."""
    h = str(part.get("host") or "").strip().lower()
    if not h:
        return ""
    on, free, absence = facts or host_facts(node, hosts)
    if h in on or (free and sole):
        return ""
    return "none" if free else "scope" if absence else "other"


def on_part_host(part: dict[str, Any], node: dict[str, Any], hosts: tuple[str, ...], sole: bool) -> bool:
    return not host_objection(part, node, hosts, sole)


def sibling_part(task: dict[str, Any], part: dict[str, Any], node: dict[str, Any],
                 hosts: tuple[str, ...]) -> dict[str, Any] | None:
    """The open part that asks ``part``'s question of the host the belief
    is on: the same standard text on that host. That host is the one the
    belief was recorded on, else the one host_facts gives it (the one its
    statement names, or the one its cited calls read). None when the
    belief is on no one host, the part is on no host, every call it cites
    read ``part``'s own host (its record, not the link, is what is off:
    the refusal asks for the record again naming that host, and another
    host's part would hold a belief with no read of that host), or that
    part is not open (an answered one is never offered for a rebind)."""
    from core.forensic_citation import names_host
    own, h = str(node.get("host") or "").strip(), str(part.get("host") or "").strip()
    text = str(part.get("text") or "")
    if not h or not text.endswith(f" on {h}") or read_host(node)[0].casefold() == h.casefold():
        return None
    on = frozenset() if own else host_facts(node, hosts)[0]
    if not own and len(on) != 1:
        return None
    base = text[: -len(f" on {h}")]
    return next((p for p in task.get("parts") or [] if isinstance(p, dict) and p is not part
                 and p.get("status") == "open" and p.get("kind") == part.get("kind") and p.get("host")
                 and str(p.get("text") or "") == f"{base} on {p['host']}"
                 and (names_host(str(p["host"]), own, hosts) if own else str(p["host"]).lower() in on)), None)


def assign(task: dict[str, Any], nodes: dict[str, dict], claim_ids: Iterable[str] | None = None,
           *, known_hosts: Iterable[str] = (), explicit: dict[str, list[str]] | None = None,
           lenient: bool = False, only: Iterable[str] | None = None,
           stored: dict[str, str] | None = None) -> list[str]:
    """Answer the task's open parts from its linked beliefs (or ``claim_ids``)
    with the typed test; ``explicit`` maps part ids to the claim ids the
    analyst named, which is the only way a relation part is answered. A
    part answered by a lexical test (yes/no, an umbrella, or a part typed by
    default because its words name no kind) closes only when ``lenient``
    (the analyst's own update), never by record-time linking alone; a part
    that names its kind closes as soon as a linked belief carries the
    value. ``only`` names the parts the call may answer: a caller that
    means one part (a belief named for it, a successor re-judged for it)
    leaves every other part as it stands; the umbrella still follows its
    standard parts. ``stored`` maps a part id to the value the part printed
    before the caller reopened it for a re-bind (a successor, a belief named
    for an answered part): a candidate that restates it (``_restates``)
    keeps that value, so a confirming belief never changes or loses the
    answer; any other candidate is read as for an open part. A belief the
    part is still bound to on entry is no confirmation of its own value:
    it is read in the order named, as the value it gave.

    A value withdrawn from the part (its ``refuted`` entries,
    note_withdrawn) answers it again only through the strict read of the
    whole clause (states_for_part: the part's qualifier in the clause, no
    aside taken out), whoever names the belief: a restatement or a row that
    holds the value
    without the part's words is what the withdrawn answer was. A part with
    such an entry closes on a read value only, never on the link alone
    (no several-values close, no speaks-to close).

    A part on one host takes only a belief on that host (host_objection),
    whoever names it and by whichever test.

    Returns the ids of the parts answered now."""
    request_text = str(task.get("text") or "")
    ids = list(claim_ids) if claim_ids is not None else list(task.get("related_claim_ids") or [])
    linked = _current(nodes, ids)
    done: list[str] = []
    meant = None if only is None else {str(p) for p in only}
    known_hosts = tuple(known_hosts)
    scope_hosts, one_host = host_scope(task, known_hosts)
    facts: dict[str, tuple[frozenset[str], bool, bool]] = {}

    def _facts(n: dict[str, Any]) -> tuple[frozenset[str], bool, bool]:
        key = str(n.get("id"))
        if key not in facts:
            facts[key] = host_facts(n, scope_hosts)
        return facts[key]

    for part in task.get("parts") or []:
        if not isinstance(part, dict) or part.get("status") != "open":
            continue
        pid = str(part.get("id"))
        if meant is not None and pid not in meant:
            continue
        named = _current(nodes, (explicit or {}).get(pid) or [])
        kind = str(part.get("kind") or "value")
        typ = str(part.get("type") or "")
        if kind == "relation":
            hit = next((n for n in named if _relation_answers(request_text, n)), None)
            if hit:
                _answer(part, hit, ""); done.append(pid)
            continue
        candidates = named or linked
        if part.get("host"):
            # A per-host standard part is answered by that host's beliefs
            # (host_objection, each belief's host facts read once a call).
            candidates = [n for n in candidates if not host_objection(part, n, scope_hosts, one_host, _facts(n))]
        if kind != "umbrella":
            # A belief about "USB#3" shares every word with the part "on
            # USB#2" and may state a value of its kind: it answers the part
            # only when it writes the part's numbered names (carries_part
            # checks the clause it reads).
            candidates = [n for n in candidates
                          if anchors_carried(str(part.get("text") or ""), str(n.get("statement") or ""))]
        # A reading (an observation) answers a part only by a value of its
        # kind, never by a lexical test.
        lexical = [n for n in candidates if str(n.get("kind") or "") != "observation"]
        if kind == "umbrella" and any(p.get("kind") == "standard" for p in task.get("parts") or []):
            continue   # an umbrella with sub-questions follows them (settle_umbrella)
        if kind == "umbrella" or typ in ("narrative", "yes_no"):
            # A lexical test (the belief speaks to the part) closes a part
            # only on the analyst's own update, never by linking alone. A
            # standard sub-question is judged on its own words, never on
            # the umbrella request's.
            req = "" if kind == "standard" else request_text
            if lenient or named:
                if typ == "yes_no" and kind == "value":
                    sole = sum(isinstance(p, dict) for p in task.get("parts") or []) == 1
                    test = lambda n: _answers_yes_no(str(part.get("text")), req, n, named=bool(named),  # noqa: E731
                                                     sole=sole)
                else:
                    test = lambda n: _yes_no_answers(str(part.get("text")), req, n)  # noqa: E731
                hit = next((n for n in lexical if test(n)), None)
                if hit:
                    _answer(part, hit, ""); done.append(pid)
            continue
        if typ in VALUE_TYPES:
            if part.get("typed_by") == "default":
                if lenient or named:
                    # A part whose words name no kind is judged on those
                    # words: a belief about the request's topic ("file
                    # transfers", the request's label) does not answer the
                    # part "FTP" unless it speaks to FTP. Only a part with no
                    # words of its own falls back to the request, as a yes/no
                    # part does (_answers_yes_no).
                    own = part_words(str(part.get("text") or ""))
                    req = "" if kind == "standard" or own else request_text
                    hit = next((n for n in lexical if _yes_no_answers(str(part.get("text")), req, n)), None)
                    if hit:
                        _answer(part, hit, ""); done.append(pid)
                        if not own:
                            part["bound_by"] = "analyst"     # read against the request
                    elif named and (own or req):
                        # A belief the analyst named for the part answers it
                        # through any clause that carries the part's words (a
                        # belief that walks through several parts names each
                        # in turn); a belief only linked to the task needs
                        # them in its lead. As in the lead test, only a gap is
                        # no answer: the part asks about a topic, and "none
                        # was found" is what the analyst determined. Marked,
                        # so the report and a successor keep the link.
                        from core.answer_synthesis import GAP
                        hit = next((n for n in lexical
                                    if _clause_answers(str(part.get("text")), n, (GAP,), req)), None)
                        if hit:
                            _answer(part, hit, "")
                            part["bound_by"] = "analyst"
                            done.append(pid)
                continue
            kept = str((stored or {}).get(pid) or "")
            # A belief the part is still bound to gave it the stored value:
            # it confirms nothing, so it is never taken ahead of a belief
            # named before it (a correction named with it would be lost). In
            # its own turn it reads as that value, so naming it again
            # changes nothing.
            held = {str(c) for c in part.get("claim_ids") or []} if kept else set()
            # The belief the kept value was read from stays its source when
            # another belief restates it (value_from; the holder on entry
            # for a part stored without one).
            origin = str(part.get("value_from") or next(iter(part.get("claim_ids") or []), "")) if kept else ""
            refuted = refuted_values(part)
            hit = next((n for n in candidates if kept and str(n.get("id")) not in held
                        and _restates(part, request_text, n, kept, known_hosts)
                        and _may_answer(part, request_text, n, kept, known_hosts)), None)
            if hit:
                _answer(part, hit, kept, origin); done.append(pid)
                continue
            for n in candidates:
                same = str(n.get("id")) in held and _restates(part, request_text, n, kept, known_hosts)
                value = kept if same else _value_answers(part, request_text, n, known_hosts, explicit=bool(named))
                if value and _may_answer(part, request_text, n, value, known_hosts):
                    _answer(part, n, value, origin if same else ""); done.append(pid)
                    break
            else:
                if refuted:
                    continue    # a withdrawn answer is replaced by a read value only
                # The analyst named the belief and the binder reads no value
                # of the part's kind in it: the link answers the part when the
                # belief carries what the part asks about. It is marked, so
                # the report and the reviewer see an answer taken on the
                # analyst's link rather than on a read value. For a part that
                # asks for several values the belief may state them with no
                # clause naming the part: the values were read, which one is
                # meant is no question, and the link answers without printing
                # one (also for a kind a link alone never answers).
                req = "" if kind == "standard" else request_text
                hit = next((n for n in named if _lists_several(part, request_text, n, known_hosts)), None) \
                    or (None if _needs_read_value(part) else next(
                        (n for n in named if str(n.get("kind") or "") != "observation"
                         and _speaks_to_value_part(str(part.get("text")), n, req)), None))
                if hit:
                    _answer(part, hit, "")
                    part["bound_by"] = "analyst"
                    done.append(pid)
    settle_umbrella(task)
    return done


def settle_umbrella(task: dict[str, Any]) -> bool:
    """The narrative part of an umbrella request follows its standard
    parts: answered once every standard part is answered or limited and
    at least one is answered, limited when all are limited. Returns True
    when it changed."""
    parts = [p for p in (task.get("parts") or []) if isinstance(p, dict)]
    umbrella = next((p for p in parts if p.get("kind") == "umbrella"), None)
    standard = [p for p in parts if p.get("kind") == "standard"]
    if umbrella is None or not standard:
        return False
    if any(p.get("status") == "open" for p in standard):
        # A sub-question reopened: the umbrella is open again.
        if umbrella.get("status") != "open":
            umbrella["status"] = "open"; umbrella["claim_ids"] = []; umbrella["value"] = ""; umbrella["limitation"] = {}
            umbrella.pop("closed_by", None)
            return True
        return False
    if any(p.get("status") == "answered" for p in standard):
        umbrella["status"] = "answered"
        umbrella["claim_ids"] = sorted({c for p in standard for c in (p.get("claim_ids") or [])})
        umbrella["value"] = ""
        umbrella["limitation"] = {}
    else:
        limit(umbrella, "examined", "every standard sub-question was examined without an answer", [])
    return True


def _answer(part: dict[str, Any], node: dict[str, Any], value: str, origin: str = "") -> None:
    from core.answer_values import STRONG_TYPES
    part["status"] = "answered"
    part["claim_ids"] = [str(node.get("id"))]
    # Only an exact kind of value is printed as the answer; a name or a
    # list item reads better through its belief's own headline.
    part["value"] = value if str(part.get("type")) in STRONG_TYPES else ""
    # The belief the printed value was read from: ``origin`` when ``node``
    # only restates a value the part already printed, else ``node``. A
    # withdrawal of it takes the value back (note_withdrawn).
    if part["value"]:
        part["value_from"] = str(origin or node.get("id"))
    else:
        part.pop("value_from", None)
    part["limitation"] = {}
    part.pop("bound_by", None)
    part.pop("closed_by", None)
    part.pop("reopened_from", None)


def clear_gone(task: dict[str, Any], nodes: dict[str, dict]) -> list[str]:
    """Reopen parts whose answering beliefs are gone. Returns their ids."""
    reopened = []
    for part in task.get("parts") or []:
        if not isinstance(part, dict) or part.get("status") != "answered" or part.get("kind") == "umbrella":
            continue
        if not _current(nodes, part.get("claim_ids") or []):
            part["status"] = "open"
            part["claim_ids"] = []
            part["value"] = ""
            part.pop("value_from", None)
            reopened.append(str(part.get("id")))
    settle_umbrella(task)
    return reopened


def refuted_values(part: dict[str, Any]) -> set[str]:
    """The values withdrawn from the part (note_withdrawn), casefolded.
    Compared as written: another form of a value (an account with and
    without its domain) is another value here."""
    return {str(e.get("value") or "").casefold() for e in part.get("refuted") or []
            if isinstance(e, dict) and e.get("value")}


def states_for_part(part: dict[str, Any], request_text: str, node: dict[str, Any], value: str,
                    known_hosts: Iterable[str]) -> bool:
    """The belief states ``value`` for the part by the read a withdrawn
    answer has to pass: the strict read (the part's qualifier in the
    clause) with the whole clause as the value's scope, so a negation
    anywhere in it, asides included, refuses. The aside scope
    (_value_scope) is not used here: its binding-side ceiling would hand a
    refuted value back to the belief that refutes it in an aside, while a
    refusal here costs one record that states the value in a plain clause,
    which the refusal asks for (task_part_refuted). Ceiling, on the
    refusing side: a confirming clause with a negated aside about
    something else ("... connected to V (time zone not shown)") does not
    pass."""
    return (_value_answers(part, request_text, node, known_hosts, whole=True) or "").casefold() == value.casefold()


def _may_answer(part: dict[str, Any], request_text: str, node: dict[str, Any], value: str,
                known_hosts: Iterable[str]) -> bool:
    """Whether ``value``, read in ``node`` by any read, may answer the
    part: a value withdrawn from it only when the node states it for the
    part (states_for_part)."""
    return value.casefold() not in refuted_values(part) or states_for_part(part, request_text, node, value,
                                                                            known_hosts)


def refuted_reason(part: dict[str, Any]) -> str:
    """The head of the last withdrawal's reason, as every text prints it."""
    entries = [e for e in part.get("refuted") or [] if isinstance(e, dict) and e.get("value")]
    return " ".join(str(entries[-1].get("reason") or "").split())[:100] if entries else ""


def awaited(part: dict[str, Any]) -> list[dict[str, Any]]:
    """The beliefs an open part waits for a record again of (``awaits``,
    investigation_tasks._store_awaits): {"id", "step"} each; [] for a
    settled part."""
    aw = part.get("awaits") if part.get("status") == "open" else None
    return [a for a in aw if isinstance(a, dict) and a.get("id")] if isinstance(aw, list) else []


def refuted_note(part: dict[str, Any], said: dict[str, str] | None = None, how: bool = True) -> str:
    """What a part's line says of the answers withdrawn from it, "" for
    none: every value, and the last withdrawal's reason. A later turn that
    sees the part open reads why, and which value not to derive again.
    An open part whose link was refused with a record again as the way on
    (awaited) names that step too, so the way on stands in every later
    view of the part, not only in the one reply that refused it: each step
    once in one task's lines (``said``: step -> the part that stated it;
    a later part with the same step points to that part, one whose step
    names another host states its own), and not at all where ``how`` is
    false (a session the analyst leads takes no how-to)."""
    waits = ""
    for a in awaited(part) if how else []:
        cid, step = str(a["id"]), str(a.get("step") or "")
        if said is not None and step in said:
            waits += f" (refused {cid}, as on {said[step]})"
            continue
        waits += f" (refused {cid}: {step})"
        if said is not None:
            said[step] = str(part.get("id"))
    values = list(dict.fromkeys(str(e.get("value")) for e in part.get("refuted") or []
                                if isinstance(e, dict) and e.get("value")))
    if not values:
        return waits
    head = refuted_reason(part)
    return f" (earlier answer {', '.join(values)} withdrawn" + (f": {head}" if head else "") + ")" + waits


def note_withdrawn(task: dict[str, Any], old_id: str, nodes: dict[str, dict],
                   known_hosts: Iterable[str] = ()) -> list[str]:
    """``old_id`` was withdrawn: each answered part that prints a value
    and holds ``old_id`` or read the value from it (``value_from``; the
    holder for a part stored without one) loses the value. The part
    reopens with an entry {value, from, reason} in ``refuted``, which
    assign reads: the value answers again only by the strict read of the
    whole clause, and the part closes on no link alone. A current belief
    other than ``old_id`` among the part's holders and the value's source
    that states the value for the part (states_for_part) keeps the part,
    as its holder and the value's source, with no entry: the answer rests
    on a belief that states it for the part, so a withdrawn belief that
    only restated a standing answer takes nothing back. Scoped by
    provenance, never by which beliefs hold the value: a host or an account
    the withdrawn belief also named stays the answer of the parts that read
    it elsewhere. Runs before clear_gone at a withdrawal
    (repair_unsupported_answers). Returns the ids reopened.

    Ceilings. Any withdrawal counts, whatever its reason: a value withdrawn
    for another attribute's sake is strict-only afterwards, and the refusal
    it meets names the withdrawal. A standing source the part was bound to
    without the part's words (a row the analyst named) is no keeper: its
    restater's withdrawal reopens the part with an entry. Before any
    withdrawal the restating reads keep the aside scope, so a refuter of
    _value_scope's binding-side ceiling named for the part holds its value
    until the answer's source is withdrawn. A supersession is no
    withdrawal (carry): a successor that refutes its predecessor stores no
    entry, and one that keeps the value in its words keeps the answer."""
    old = nodes.get(str(old_id)) or {}
    reason = " ".join(str(old.get("withdraw_reason") or "").split())[:200]
    request_text = str(task.get("text") or "")
    reopened: list[str] = []
    for part in task.get("parts") or []:
        if not isinstance(part, dict) or part.get("status") != "answered" or part.get("kind") == "umbrella":
            continue
        value = str(part.get("value") or "")
        holders = [str(c) for c in part.get("claim_ids") or []]
        source = str(part.get("value_from") or next(iter(holders), ""))
        if not value or old_id not in (source, *holders):
            continue
        keeper = next((n for n in _current(nodes, [c for c in dict.fromkeys((*holders, source)) if c != old_id])
                       if states_for_part(part, request_text, n, value, known_hosts)), None)
        if keeper is not None:
            part["value_from"] = str(keeper.get("id"))
            if str(keeper.get("id")) not in holders:
                part["claim_ids"] = [str(keeper.get("id"))]     # back on the belief the value was read from
            continue
        entry = {"value": value, "from": str(old_id), "reason": reason}
        if entry not in (part.get("refuted") or []):
            part["refuted"] = [*(part.get("refuted") or []), entry]
        part["status"] = "open"
        part["claim_ids"] = []
        part["value"] = ""
        for k in ("value_from", "bound_by", "closed_by"):
            part.pop(k, None)
        reopened.append(str(part.get("id")))
    settle_umbrella(task)
    return reopened


def carry(task: dict[str, Any], old_id: str, new_id: str, nodes: dict[str, dict],
          *, known_hosts: Iterable[str] = ()) -> list[str]:
    """A part answered by ``old_id`` is re-judged against ``new_id``, alone
    (no other part is answered by the successor) and by the judgement that
    closed it: a part the analyst closed or linked is tested as the
    analyst's naming of the successor (the clause tests, the binder with
    the qualifier waived), any other part by the typed test. It stays
    answered, the analyst's stamp kept, when the test holds; else it
    reopens. A supersession is no naming, so the structural close of an
    update is not repeated here: a successor that states a gap for the
    part reopens it. Before either test, a successor that restates the
    value the part printed keeps that value (``assign``'s ``stored``),
    whoever closed the part: the supersession says the successor is the
    same finding, so it needs none of the part's words.

    The printed value's source (``value_from``) follows the supersession:
    a superseded belief is never withdrawn later, so a part whose value
    was read from ``old_id`` names the successor as its source when the
    successor keeps the value (a part another belief holds: when the
    successor restates it, else that holder). A supersession is no
    withdrawal: a successor that refutes ``old_id`` stores no ``refuted``
    entry, and one that keeps the value in its words keeps the answer.

    A part of an exact kind reopened by a successor that states no value
    of its kind keeps ``reopened_from`` {from: ``old_id``, value: what it
    printed} when ``old_id`` states a value of the kind for it; any answer
    or limitation drops it (part_offers reads it)."""
    changed = []
    for part in task.get("parts") or []:
        if not isinstance(part, dict):
            continue
        if old_id not in (part.get("claim_ids") or []):
            if part.get("status") == "answered" and str(part.get("value_from") or "") == old_id:
                new = next(iter(_current(nodes, [new_id])), None)
                part["value_from"] = new_id if new is not None and _restates(
                    part, str(task.get("text") or ""), new, str(part.get("value") or ""), known_hosts) \
                    else str(next(iter(part.get("claim_ids") or []), ""))
                changed.append(str(part.get("id")))
            continue
        pid = str(part.get("id"))
        bound = part.get("bound_by") == "analyst"
        closed_by_analyst = part.get("closed_by") == "analyst"
        analysts = bound or closed_by_analyst or part.get("kind") == "relation"
        printed = str(part.get("value") or "")
        if printed and str(part.get("value_from") or old_id) == old_id:
            part["value_from"] = new_id
        part["status"] = "open"; part["claim_ids"] = []; part["value"] = ""
        part.pop("bound_by", None)
        part.pop("closed_by", None)
        assign(task, nodes, [new_id], known_hosts=known_hosts, lenient=True, only={pid},
               explicit={pid: [new_id]} if analysts else None, stored={pid: printed})
        if part.get("status") != "answered":
            part.pop("value_from", None)
        if part.get("status") != "answered" and bound and _needs_read_value(part) and not part.get("refuted"):
            # A kind a link answers only through a read value, linked by
            # the analyst to a belief that states none: the link holds for
            # a successor that is the same finding (the same statement, or
            # the record-time guard's rule at its threshold, negation
            # respected), never for other words.
            new = next(iter(_current(nodes, [new_id])), None)
            old = nodes.get(str(old_id))
            if new is not None and isinstance(old, dict) and on_part_host(
                    part, new, *host_scope(task, known_hosts)):    # the host rule holds for a successor too
                from core.entities import near_duplicate_min, relation
                new_s, old_s = str(new.get("statement") or ""), str(old.get("statement") or "")
                if _norm(new_s) == _norm(old_s) or relation(
                        new_s, old_s, threshold=near_duplicate_min(), elaborates=True) is not None:
                    _answer(part, new, "")
                    part["bound_by"] = "analyst"
        if closed_by_analyst and part.get("status") == "answered":
            # The analyst closed the part by the belief this one replaces.
            part["closed_by"] = "analyst"
        if part.get("status") == "open" and _offerable(part):
            # Reopened by a successor silent on the part's kind (a reword
            # that dropped the values; one that states any value of the kind
            # is a correction, one that says the part's value is unknown or
            # absent a retraction, and either leaves no anchor): the replaced
            # belief's values, which it states for the part, stay the anchor
            # a standing restater is offered by (part_offers). A replaced
            # belief that states none anchors nothing. Ceiling: a retraction
            # with no word of the part ("that finding was wrong") reads as
            # silent and anchors.
            new = next(iter(_current(nodes, [new_id])), None)
            old = nodes.get(str(old_id))
            from core.answer_values import values
            if new is not None and isinstance(old, dict) and stated_values(old, part, known_hosts) and not values(
                    str(new.get("statement") or ""), str(part.get("type") or ""), known_hosts=known_hosts) \
                    and not _denies_part(part, str(task.get("text") or ""), new):
                part["reopened_from"] = {"from": str(old_id), "value": printed}
        changed.append(pid)
    return changed


# The line between an indication and an established finding, where the tier
# definitions, the free-question gate (tools.reasoning) and the conclusion
# door's review cap draw it.
ANSWER_FLOOR = "LIKELY"


def _tier(node: dict[str, Any]) -> int:
    from core.conclusion_door import TIER_RANK
    return TIER_RANK.get(str(node.get("confidence") or "").upper(), 0)


def _states(node: dict[str, Any], part: dict[str, Any], value: str, known_hosts: Iterable[str]) -> bool:
    """A belief states the value: the binder's extractor reads it, as a
    value of the part's kind, in a clause whose scope for that value
    (_value_scope, read against the part's words) is neither a gap, an
    absence nor a negation. The clause need not carry the part's
    qualifier (a raw row carries none of the part's words)."""
    from core.answer_values import clauses, values
    want, part_type, part_text = value.casefold(), str(part.get("type") or ""), str(part.get("text") or "")
    for clause, _off in clauses(str(node.get("statement") or "")):
        if any(v.casefold() == want for v, _p in values(clause, part_type, known_hosts=known_hosts)) \
                and _states_value(clause, value, part_text):
            return True
    return False


def _denies_part(part: dict[str, Any], request_text: str, node: dict[str, Any]) -> bool:
    """A clause of the belief that carries the part's words (the request's,
    for a part with none of its own, as _clause_answers reads them) is a
    gap, an absence or negated, any aside included (_states_value whole):
    the belief says the part's value is unknown, absent or not so."""
    from core.answer_synthesis import speaks_to
    from core.answer_values import clauses
    text, host = str(part.get("text") or ""), str(node.get("host") or "")
    own = bool(part_words(text))
    return any((carries_part(text, c) if own else bool(request_text) and speaks_to(request_text, c, host, strict=True))
               and not _states_value(c, "", text, whole=True)
               for c, _off in clauses(str(node.get("statement") or "")))


def _offerable(part: dict[str, Any]) -> bool:
    """A value or standard part of an exact kind its words or the table
    typed: the parts a standing belief is offered for (part_offers)."""
    from core.answer_values import STRONG_TYPES
    return (part.get("kind") in ("value", "standard") and str(part.get("type") or "") in STRONG_TYPES
            and part.get("typed_by") != "default")


def stated_values(node: dict[str, Any], part: dict[str, Any], known_hosts: Iterable[str] = ()) -> list[str]:
    """The values of the part's kind the belief states (as _states reads
    one), in text order, each once."""
    from core.answer_values import clauses, values
    typ, text = str(part.get("type") or ""), str(part.get("text") or "")
    out: dict[str, str] = {}
    for clause, _off in clauses(str(node.get("statement") or "")):
        for v, _p in values(clause, typ, known_hosts=known_hosts):
            if v.casefold() not in out and _states_value(clause, v, text):
                out[v.casefold()] = v
    return list(out.values())


def anchor_stored(part: dict[str, Any]) -> dict[str, str] | None:
    """``stored`` (assign) for an open part named for a bind: the value it
    printed before the replacement of its belief reopened it
    (``reopened_from``), so a belief that restates it binds that value and
    not another of the kind beside it. None without one."""
    a = part.get("reopened_from")
    v = str(a.get("value") or "") if isinstance(a, dict) else ""
    return {str(part.get("id")): v} if v else None


def part_offers(task: dict[str, Any], part: dict[str, Any], nodes: dict[str, dict],
                known_hosts: Iterable[str] = (), memo: dict | None = None) -> list[tuple[str, str, list[str]]]:
    """(belief id, tier, values) for each current belief at or above
    ANSWER_FLOOR that the analyst can bind to the open ``part`` as it
    stands, strongest first: what the open-work list's part line offers. A
    reader; it binds nothing. Parts of an exact kind only (_offerable). A
    belief is tied to the part

    - by the strict read (_value_answers: the part's words in the clause
      that gives the value), among the beliefs linked to the task; or
    - by stating the values the part printed before the replacement of its
      belief reopened it, as that belief stated them (``reopened_from``: the
      analyst's own earlier binding stands in for the part's words; every
      value of the kind the replaced belief states for the part when
      nothing was printed, as for an analyst's link), among every current
      belief, since an update's related_claim_ids replaces the links.

    Each then passes the update's own test: assign as
    update_investigation_task runs it for a part named with that belief
    (the host rule, the numbered names, a withdrawn value's strict read,
    the anchor's value kept), on a copy of the task, so an offered bind is
    one the update takes. A strict tie needs that test's value to equal the
    strict read; a restating tie shows only values the replaced belief
    stated, and a test value outside them gives no offer. A part that asks
    for several values needs more than one. A value that another current
    belief names (the kind's extractor) without stating it (a negation, an
    absence, a gap) is offered by no belief.

    Ceilings: a strict answerer the task's update unlinked is offered only
    through the restating tie; a belief that negates something else about
    the value in the clause naming it withholds the offer, and the part
    keeps its read. ``memo``: the kind's values per (belief id, kind),
    shared by the calls of one list over one graph."""
    if part.get("status") != "open" or not _offerable(part):
        return []
    from core.answer_values import asks_many, values
    from core.conclusion_door import TIER_RANK
    floor = TIER_RANK[ANSWER_FLOOR]
    known_hosts = tuple(known_hosts)
    pid, typ, req = str(part.get("id")), str(part.get("type") or ""), str(task.get("text") or "")
    anchor = part.get("reopened_from") if isinstance(part.get("reopened_from"), dict) else {}
    old = nodes.get(str(anchor.get("from") or ""))
    held = stated_values(old, part, known_hosts) if isinstance(old, dict) else []
    if anchor.get("value"):
        # The printed value was the answer; the replaced belief's other values of the kind were not.
        shown = {x.casefold() for x, _p in values(str(anchor["value"]), typ, known_hosts=known_hosts)}
        held = [v for v in held if v.casefold() in shown | {str(anchor["value"]).casefold()}]
    linked = _current(nodes, task.get("related_claim_ids") or [])
    standing = [n for n in _current(nodes, list(nodes)) if _tier(n) >= floor]
    cands: dict[str, tuple[dict[str, Any], str]] = {}
    for n in linked:
        strict = _value_answers(part, req, n, known_hosts) if _tier(n) >= floor else None
        if strict:
            cands[str(n.get("id"))] = (n, strict)
    for n in standing if held else []:
        low = str(n.get("statement") or "").casefold()
        if str(n.get("id")) not in cands and all(v.casefold() in low for v in held) \
                and all(_states(n, part, v, known_hosts) for v in held):
            cands[str(n.get("id"))] = (n, "")
    pool = {str(n.get("id")): n for n in (*linked, *standing)}
    memo = {} if memo is None else memo
    barred: dict[str, set[str]] = {}

    def bars(v: str) -> set[str]:
        """The beliefs that name ``v`` (the kind's extractor, read once per
        belief and kind in ``memo``) without stating it for the part."""
        low = v.casefold()
        if low not in barred:
            barred[low] = set()
            for mid, m in pool.items():
                stmt = str(m.get("statement") or "")
                if low not in stmt.casefold():
                    continue
                if (mid, typ) not in memo:
                    memo[(mid, typ)] = {x.casefold() for x, _p in values(stmt, typ, known_hosts=known_hosts)}
                if low in memo[(mid, typ)] and not _states(m, part, v, known_hosts):
                    barred[low].add(mid)
        return barred[low]
    out: list[tuple[str, str, list[str]]] = []
    for cid, (n, strict) in cands.items():
        # assign's settle_umbrella writes the umbrella part: every part is copied.
        probe = {**task, "parts": [dict(p) if isinstance(p, dict) else p for p in task.get("parts") or []]}
        assign(probe, nodes, [cid], known_hosts=known_hosts, explicit={pid: [cid]}, lenient=True, only={pid},
               stored=anchor_stored(part))
        got = next((p for p in probe["parts"] if isinstance(p, dict) and str(p.get("id")) == pid), {})
        if got.get("status") != "answered":
            continue
        value = str(got.get("value") or "")
        if strict:
            if value.casefold() != strict.casefold():
                continue
            vals = [v for v, _p in values(value, typ, known_hosts=known_hosts)] or [value]
        else:
            rest = value.casefold()
            for v in sorted(held, key=len, reverse=True):
                rest = rest.replace(v.casefold(), "")
            if rest.replace(",", "").strip():
                continue
            vals = [v for v in held if v.casefold() in value.casefold()] if value else held
        if asks_many(str(part.get("text") or "")) and len(vals) < 2:
            continue
        if any(bars(v) - {cid} for v in vals):
            continue
        out.append((cid, str(n.get("confidence") or "").upper(), vals))
    return sorted(out, key=lambda o: -TIER_RANK.get(o[1], 0))


def weak_answers(task: dict[str, Any], nodes: dict[str, dict], *,
                 known_hosts: Iterable[str] = ()) -> list[tuple[str, dict[str, Any]]]:
    """(part id, the belief the part is bound to) for each answered part
    whose answer no current belief at or above ANSWER_FLOOR carries. The
    bound belief carries it; for a part with a printed value so does any
    current belief linked to the task that restates that value for the
    part (_restates: the read a successor and a belief named again are
    judged by, so the three agree). A linked belief that only holds the
    value somewhere (a refutation that names it in another clause) carries
    nothing, and the part stays listed beside it. Ceiling: a belief that
    ties the value to something else with no negation and no word of the
    part reads as a raw row does and clears the listing. A part with
    no printed value (yes/no, relation, a name, a list, an analyst link) is
    read through its bound belief alone: a second belief may say the
    opposite. An umbrella follows its standard parts and is not listed; a
    part whose belief is gone is clear_gone's. A task without parts:
    ("", its strongest link) when every current link is below the floor.
    A reader: nothing is stored and no part changes."""
    from core.conclusion_door import TIER_RANK
    floor = TIER_RANK[ANSWER_FLOOR]
    linked = _current(nodes, task.get("related_claim_ids") or [])
    parts = [p for p in (task.get("parts") or []) if isinstance(p, dict)]
    if not parts:
        return [("", max(linked, key=_tier))] if linked and all(_tier(n) < floor for n in linked) else []
    out = []
    for p in parts:
        if p.get("status") != "answered" or p.get("kind") == "umbrella":
            continue
        bound = _current(nodes, p.get("claim_ids") or [])
        if not bound or any(_tier(n) >= floor for n in bound):
            continue
        value = str(p.get("value") or "")
        if value and any(_tier(n) >= floor and _restates(p, str(task.get("text") or ""), n, value, known_hosts)
                         for n in linked):
            continue
        out.append((str(p.get("id")), bound[0]))
    return out


def limit(part: dict[str, Any], basis: str, reason: str, call_ids: Iterable[int] = ()) -> None:
    part["status"] = "limited"
    part["claim_ids"] = []
    part["value"] = ""
    part["limitation"] = {"basis": basis, "reason": str(reason or "").strip(),
                          "call_ids": [int(c) for c in call_ids if str(c).strip().isdigit()]}
    part.pop("value_from", None)
    part.pop("bound_by", None)
    part.pop("closed_by", None)
    part.pop("reopened_from", None)


def summary_lines(task: dict[str, Any]) -> list[str]:
    """One line per part for digests and refusals; a part an answer was
    withdrawn from says so in any state (refuted_note)."""
    out: list[str] = []
    said: dict[str, str] = {}
    for p in task.get("parts") or []:
        if not isinstance(p, dict):
            continue
        st = p.get("status")
        if st == "answered":
            val = f": {p.get('value')}" if p.get("value") else ""
            how = " (analyst link, no typed value)" if p.get("bound_by") == "analyst" else ""
            line = f"{p['id']} {p['text']} ({p['type']}) answered{val}{how} [{', '.join(p.get('claim_ids') or [])}]"
        elif st == "limited":
            lim = p.get("limitation") or {}
            line = f"{p['id']} {p['text']} ({p['type']}) not determined: {lim.get('basis')} — {lim.get('reason')}"
        else:
            line = f"{p['id']} {p['text']} ({p['type']}) open"
        out.append(line + refuted_note(p, said))
    return out


# ── standard sub-questions of an umbrella request ─────────────────────────
#
# The executive questions every incident report answers, as incident-response
# knowledge (like core.ir_playbook), never case knowledge. An umbrella
# request ("what happened on the hosts?") gets them as standard parts, per
# computer for the host-level ones, with a gate first: a host answered "not
# affected" by an absence finding closes its other standard parts as limited.
_STANDARD: dict[str, list[tuple[str, str, bool]]] = {
    # intent: (part text, type, per_host)
    "happened": [
        ("affected", "yes_no", True),
        ("initial activity", "datetime", True),
        ("attacker actions", "list", True),
        ("persistence", "path", True),
        ("lateral movement to another host", "host", True),
        ("last activity", "datetime", True),
    ],
    "data_taken": [
        ("data taken", "yes_no", False),
        ("the files or data sets taken", "list", False),
        ("the channel", "name", False),
        ("the destination", "domain", False),
        ("when the data left", "datetime", False),
    ],
    "access": [
        ("the access vector", "name", False),
        ("the account used", "account", False),
        ("the source address", "ip", False),
        ("when access was gained", "datetime", False),
    ],
    "attack_type": [
        ("the incident type", "name", False),
        ("the family or tooling", "name", False),
        ("the actor attribution", "name", False),
    ],
}
_INTENT_RES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(rx, re.I), key) for rx, key in (
        (r"\b(?:what (?:happened|occurred|went on)|passiert|geschehen|vorgefallen|geschah|ablauf|verlauf)\b", "happened"),
        (r"\b(?:data|daten|files?|dateien|information)\b.*\b(?:stolen|taken|exfil|leak|left|gestohlen|entwendet|abgeflossen|abgezogen)|\b(?:exfiltrat)", "data_taken"),
        (r"\b(?:gain(?:ed)?|obtain(?:ed)?|got|get)\b.*\b(?:access|zugang|zugriff)|\b(?:initial|first)\s+access|\bhow did the attacker\b|\bzugang\b|\bzugriff\b|\beingedrungen\b", "access"),
        (r"\b(?:what (?:type|kind) of attack|which attack|art (?:des|von) angriff|angriffsart|type of incident)\b", "attack_type"),
    ))
GATE_TEXTS = frozenset({"affected", "data taken"})


def umbrella_intent(text: str) -> str | None:
    body = " ".join(str(text or "").split())
    for rx, key in _INTENT_RES:
        if rx.search(body):
            return key
    return None


def standard_parts(request_text: str, hosts: Iterable[str]) -> list[dict[str, Any]]:
    """The standard parts an umbrella request gets: per computer host for
    the host-level questions (estate-level when no host is known), estate
    level for the rest. Empty for a request whose intent is not in the
    table."""
    intent = umbrella_intent(request_text)
    if not intent:
        return []
    hosts = [h for h in dict.fromkeys(str(h).strip() for h in hosts) if h]
    out: list[dict[str, Any]] = []
    n = 0
    for text, typ, per_host in _STANDARD[intent]:
        scopes = hosts if (per_host and hosts) else [""]
        for host in scopes:
            n += 1
            label = f"{text} on {host}" if host else text
            part = _part(f"s{n}", label, typ, "standard", "table")
            part["host"] = host
            part["gate"] = text in GATE_TEXTS
            out.append(part)
    return out


def ensure_standard_parts(task: dict[str, Any], hosts: Iterable[str], *, rescope: bool = True) -> bool:
    """Give a task whose request has a table intent its standard parts and
    keep the open ones on the current hosts. The target is
    ``standard_parts(text, hosts)``: an open standard part the target lacks
    gives way (an estate placeholder once the hosts are known, a host no
    longer linked), a closed one stays with its answer or limit, and a
    target part the task lacks joins with an id past every id the task ever
    gave (``standard_seq``, a per-task high-water mark: a returning host's
    part never takes a retired id, so a view keyed by the old id stays
    retired). An empty host read while per-host parts exist changes
    nothing: an unreadable links file cannot tell "no hosts" from "not
    read" (the cost: a table rewritten to name captures only keeps the
    stale per-host parts). With ``rescope`` False a task that has standard
    parts keeps them as stored; a task without any still gets them. An
    umbrella keeps its narrative part beside them and follows them
    (settle_umbrella); a request whose own split has at most two parts
    ("Did data get stolen, and if yes which one?") takes the intent's parts
    in place of its own, which carry the gate and the items. Returns True
    when the task changed."""
    parts = [p for p in (task.get("parts") or []) if isinstance(p, dict)]
    if not parts:
        return False
    text = str(task.get("text") or "")
    umbrella = any(p.get("kind") == "umbrella" for p in parts)
    own = [p for p in parts if p.get("kind") not in ("standard", "umbrella")]
    if not umbrella and (umbrella_intent(text) is None or len(own) > 2):
        return False
    standard = [p for p in parts if p.get("kind") == "standard"]
    if standard and not rescope:
        return False
    hosts = [h for h in dict.fromkeys(str(h).strip() for h in hosts) if h]
    if not hosts and any(p.get("host") for p in standard):
        return False
    target = standard_parts(text, hosts)
    want = {_norm(p["text"]) for p in target}
    keep = [p for p in parts if p.get("kind") != "standard" or p.get("status") != "open"
            or _norm(p.get("text")) in want]
    have = {_norm(p.get("text")) for p in keep if p.get("kind") == "standard"}
    fresh = [p for p in target if _norm(p["text"]) not in have]
    if not fresh and len(keep) == len(parts):
        return False
    n = max([int(task.get("standard_seq") or 0)]
            + [int(m.group(1)) for p in parts if (m := re.fullmatch(r"s(\d+)", str(p.get("id") or "")))])
    for p in fresh:
        n += 1
        p["id"] = f"s{n}"
    task["standard_seq"] = n
    parts = keep
    if umbrella:
        task["parts"] = parts + fresh
        settle_umbrella(task)
        return True
    # The own parts give way to the table's, statuses carried by text.
    old_by_text = {_norm(p.get("text")): p for p in own}
    for p in fresh:
        o = old_by_text.get(_norm(p["text"]))
        if o:
            for k in _CARRIED_KEYS:
                if k in o:
                    p[k] = o[k]
    task["parts"] = [p for p in parts if p.get("kind") == "standard"] + fresh
    return True


# How the reason of a limitation close_unaffected_hosts wrote begins: code
# wrote it from the host's gate, so the gate that judges an analyst's
# limitation never judges it (core.investigation_tasks.recheck_limitations).
NOT_AFFECTED_PREFIX = "host not affected: "


def close_unaffected_hosts(task: dict[str, Any], nodes: dict[str, dict]) -> list[str]:
    """A per-host gate answered "not affected" by an absence finding on that
    host closes the host's other standard parts as limited (basis
    examined, citing the finding's calls). Returns the ids closed."""
    from core.answer_synthesis import ABSENCE, classify_statement
    closed: list[str] = []
    parts = [p for p in (task.get("parts") or []) if isinstance(p, dict)]
    for gate in parts:
        if not gate.get("gate") or gate.get("status") != "answered" or not gate.get("host"):
            continue
        node = next((nodes.get(c) for c in gate.get("claim_ids") or [] if nodes.get(c)), None)
        if not node or classify_statement(str(node.get("statement") or "")) != ABSENCE:
            continue
        calls: list[int] = []
        for ev in node.get("evidence") or []:
            if isinstance(ev, dict) and str(ev.get("call_id") or "").strip().isdigit():
                calls.append(int(ev["call_id"]))
        for key in ("source_finding_call_id", "finding_call_id"):
            if str(node.get(key) or "").strip().isdigit():
                calls.append(int(node[key]))
        calls = list(dict.fromkeys(calls))[:6]
        for p in parts:
            if p is gate or p.get("host") != gate.get("host") or p.get("status") != "open":
                continue
            limit(p, "examined", f"{NOT_AFFECTED_PREFIX}{str(node.get('statement') or '')[:120]}", calls)
            closed.append(str(p.get("id")))
    return closed
