"""Gate: a statement about *all* rows, or about something being *absent*,
cannot rest on a result the analyst saw only part of.

``negative_from_truncated`` guards UNCONFIRMED findings that name a
truncated ``linked_call_id``. A finding such as "all successful logons were
interactive; no network logons detected", recorded from a ``table_query``
whose matching rows were shown in part, is wrong when the one network
logon lies beyond the visible window.
The tier does not matter: a universal or negative statement is wrong the
moment one unseen row contradicts it. A positive observation of a row that
*was* seen is unaffected.
"""
from __future__ import annotations

import json
import os
import re
from typing import Optional

# Words that make a statement universal or negative — grammar (English and
# German), not knowledge about any case.
_UNIVERSAL_RE = re.compile(
    r"(?i)(?:\b(?:all|every|each|only|none|no|never|always|exclusively|"
    r"alle|jede[rs]?|sämtliche|nur|kein[es]?|nie|niemals|immer|ausschließlich)\b"
    r"|\b(?:not|nicht|weder)\b.{0,40}\b(?:observed|detected|found|present|seen|"
    r"recorded|beobachtet|gefunden|festgestellt|vorhanden)\b"
    r"|\b(?:were|was|is|are|sind|ist|wurden|wurde)\s+(?:not|nicht)\b)")

_COUNT_RE = re.compile(
    r'"(matched_rows|returned_rows|hit_count|max_hits)"\s*:\s*(\d+)')
# A table scan stopped at an operator's row bound, as a result that carries
# only the row count it stopped at says it.
_SCAN_CAP_RE = re.compile(r'"scan_capped_at"\s*:\s*(\d+)')

# Text a finding quotes from the evidence - a message body, a command line,
# a log line - is the source's words, not the analyst's: "all data" inside
# a quoted email quantifies nothing the analyst claims about rows.
_QUOTED_RE = re.compile(
    r"(?:^|[\s(\[])[\"'\u201c\u2018`]([^\"'\u201c\u201d\u2018\u2019`\n]{2,300})"
    r"[\"'\u201d\u2019`](?=$|[\s.,;:)\]!?])")


# "cannot be confirmed or excluded", "could not be determined", "none can be
# ruled out": the analyst's inability to conclude. No unseen row can make a
# hedge false, so it is not a statement about all rows or about absence -
# it is how a question is parked. The verbs are epistemic (about concluding),
# not about the evidence ("could not be recovered" stays a claim).
_HEDGE_RE = re.compile(
    r"(?i)\b(?:can\s*not|cannot|could\s+not|can't|couldn't|unable\s+to|"
    r"(?:none|neither)\s+can|(?:is|are|was|were|remains?)\s+not)\s+(?:be\s+)?"
    r"(?:\w+\s+){0,2}?(?:confirmed|excluded|refuted|determined|established|"
    r"verified|resolved|ruled\s+out|proven|concluded|attributed|assessed|"
    r"decided|settled|known)\b(?:\s+(?:or|nor)\s+(?:be\s+)?\w+)?")


# A conditional clause states no fact: "is purged if no owner replies"
# reports a rule, and its "no" is the condition's, not an absence the
# analyst claims. Stripped only where the main clause stands apart from it:
# a condition that trails its main clause, or a leading one a comma closes.
# A leading condition with no comma ("If data had left, the log would show
# it and it shows none" written without one) strips nothing: the main
# clause and its absence would go with it. English and German
# subordinators: grammar.
_COND_WORDS = r"(?:if|unless|wenn|falls|sofern)"
_TRAILING_COND_RE = re.compile(
    rf"(?i)(?<=\w)\s+{_COND_WORDS}\b[^,;]*?(?=[,;]|[.!?](?:\s|$)|$)")
_LEADING_COND_RE = re.compile(rf"(?i)(?:^|(?<=[.;!?]\s))\s*{_COND_WORDS}\b[^,;.!?]*,")


def _drop_conditions(text: str) -> str:
    return _TRAILING_COND_RE.sub(" ", _LEADING_COND_RE.sub(" ", text))


# The analyst's own progress ("no copy record has been examined so far", "we
# have not parsed the mail store"): a negation, an auxiliary and a reading
# verb as the clause's predicate, and no evidence predicate in the clause;
# a passive predicate ("has not been read", "was not examined") with a
# perspective marker, any predicate with the analyst as subject. An active
# clause with a marker names its own subject ("the user has not opened the
# attachment yet"): a claim about the evidence. It says how far the
# run got, which the finish's open-work list accounts, not what the evidence
# holds. "No transfer appears in the logs reviewed so far" (an evidence
# predicate), "no exfiltration was found in the examined logs" (the reading
# verb an adjective), "the mail was not read by the user" (an agent) and
# "no file was opened" (no marker) are claims about the evidence and stay.
# English and German grammar, not knowledge about any case.
_PROGRESS_NEG_RE = re.compile(r"(?i)\b(?:not|no|never|nor|nothing|none|nicht|kein\w*|nie)\b")
_PROGRESS_PREDICATE_RE = re.compile(
    r"(?i)\b(?:has|have|had|was|were|is|are|been|be|wurde|wurden|worden|ist|sind|hat|haben|war|waren)\b"
    r"(?:\s+[\w-]+){0,3}?\s+(?:read|examined|reviewed|checked|opened|parsed|searched|queried|collected|"
    r"recovered|analy[sz]ed|inspected|looked\s+at|gelesen|geprüft|untersucht|ausgewertet|geöffnet|"
    r"durchsucht|analysiert)\b")
_PASSIVE_PREDICATE_RE = re.compile(
    r"(?i)\b(?:been|was|were|is|are|be|wurde|wurden|worden)\b(?:\s+[\w-]+){0,2}?\s+(?:read|examined|reviewed|"
    r"checked|opened|parsed|searched|queried|collected|recovered|analy[sz]ed|inspected|looked\s+at|gelesen|"
    r"geprüft|untersucht|ausgewertet|geöffnet|durchsucht|analysiert)\b")
_EVIDENCE_PREDICATE_RE = re.compile(
    r"(?i)\b(?:appears?|appeared|shows?|showed|shown|found|seen|observed|detected|exists?|existed|present|"
    r"occurred|recorded|logged|beobachtet|gefunden|festgestellt|vorhanden|zeigt|erscheint)\b")
_PROGRESS_MARKER_RE = re.compile(
    r"(?i)\b(?:yet|so\s+far|to\s+date|at\s+this\s+(?:point|stage)|in\s+this\s+(?:analysis|run|investigation)|"
    r"noch|bisher|bislang|"
    # the run's own means: "with the passphrases tried", "using the extractors installed"
    r"(?:with|using)\s+the\s+(?:[\w-]+\s+){0,3}(?:tried|attempted|used|run|available|installed))\b")
_ANALYST_SUBJECT_RE = re.compile(
    r"(?i)^\s*(?:we|i|the\s+analyst|the\s+analysis|this\s+analysis|the\s+investigation|this\s+run|atlas|"
    r"wir|ich|die\s+analyse)\b")
_BY_AGENT_RE = re.compile(r"(?i)\b(?:by|von|durch)\s+(?!the\s+analys|this\s+run|atlas\b)\w")
_CLAUSE_SPLIT_RE = re.compile(r"(?i)([;,.!?]\s+|\s+(?:and|but|while|whereas|und|aber|während)\s+)")


def _progress(clause: str) -> bool:
    return bool(_PROGRESS_NEG_RE.search(clause) and _PROGRESS_PREDICATE_RE.search(clause)
                and not _EVIDENCE_PREDICATE_RE.search(clause) and not _BY_AGENT_RE.search(clause)
                and (_ANALYST_SUBJECT_RE.search(clause)
                     or (_PROGRESS_MARKER_RE.search(clause) and _PASSIVE_PREDICATE_RE.search(clause))))


def _drop_progress(text: str) -> str:
    """The text without the clauses that state the analyst's own progress."""
    pieces = _CLAUSE_SPLIT_RE.split(text)
    return "".join(" " if i % 2 == 0 and _progress(piece) else piece for i, piece in enumerate(pieces))


def analysts_words(text: str) -> str:
    """The statement with its quotations of source text, its epistemic
    hedges, its conditional clauses and its statements of the analyst's own
    progress removed: what the analyst claims about the evidence."""
    return _drop_progress(_drop_conditions(_HEDGE_RE.sub(" ", _QUOTED_RE.sub(" ", text or ""))))


def _outside_window(meta: dict) -> str:
    """A windowed search is complete only for its window: when the file
    holds matching rows outside it, a statement about the file was not
    seen whole (a zero-row window included). A matching row with no time
    the tool reads was not placed by the window: it is named apart and
    never said to lie outside the period (when it happened is not known)."""
    every, inside = meta.get("matched_rows_all"), meta.get("matched_rows")
    if not isinstance(every, int) or not isinstance(inside, int) or every <= inside:
        return ""
    period = f"{meta.get('time_start') or 'the first row'} to {meta.get('time_end') or 'the last row'}"
    untimed = meta.get("untimed_rows")
    untimed = min(untimed, every - inside) if isinstance(untimed, int) and untimed > 0 else 0
    if not untimed:
        return f"it searched only {period}; {every - inside} of the file's {every} matching rows lie outside it"
    outside = every - inside - untimed
    return (f"it searched only {period}; of the file's {every} matching rows, {untimed} carry no time the tool "
            "reads and were not placed in or out of that period"
            + (f", and {outside} lie outside it" if outside else ""))


def fixed_window_end(entry: dict) -> str:
    """The upper date of a slack search whose validity window is fixed in
    the past (tsk.indxparse under the pinned release lists a slack entry
    only when its timestamps fall before that date), or '' for any other
    call. No output of any call holds the entries past it: the rest is not
    on disk to be searched."""
    meta = entry.get("result_meta") or {}
    if not meta.get("slack_window_fixed"):
        return ""
    return str(meta.get("slack_window_end") or "the release's fixed date")


def incomplete_reason(entry: dict) -> str:
    """Why the analyst did not see everything a tool result held, or ''
    when nothing was withheld. A slack search with a fixed window names the
    window first and, when the view of its output was cut as well, that cut
    too: the two have different remedies (rest_of_result_hint)."""
    cut = view_cut_reason(entry)
    end = fixed_window_end(entry)
    if not end:
        return cut
    window = f"it listed only slack entries whose timestamps fall up to {end}"
    if cut:
        return f"{window} (an entry timestamped later is not listed), and {cut}"
    return f"{window}; an entry timestamped later is not listed"


def window_only_cut(entry: dict) -> bool:
    """Whether a windowed read's one cut is its window: the file holds
    matching rows outside its period (_outside_window), and with those set
    aside nothing was withheld (every row of the period returned, so no
    page; the view whole; no fixed slack window)."""
    meta = entry.get("result_meta") or {}
    if fixed_window_end(entry) or not _outside_window(meta):
        return False
    return not view_cut_reason({**entry, "result_meta": {k: v for k, v in meta.items() if k != "matched_rows_all"}})


def _us(t: str, end: bool = False) -> str:
    """A moment as 26 characters for a string comparison (a date alone its
    whole day; a second to its last microsecond when ``end``); "" and
    tools.tabular._window's open end "9999" as they are."""
    t = str(t or "").replace("T", " ")
    if t in ("", "9999"):
        return t
    if len(t) == 10:
        t += " 23:59:59" if end else " 00:00:00"
    return t + (".999999" if end else ".000000") if len(t) == 19 else t[:26].ljust(26, "0")


def _table_path(path: str) -> str:
    """A call's path argument as a file: a relative one under the case."""
    if not path or os.path.isabs(path):
        return path
    try:
        from core.execution_log import log
        case = log.case_dir() or ""
    except Exception:  # noqa: BLE001
        case = ""
    return os.path.join(case, path) if case else path


def _parse_memo(path: str) -> dict | None:
    """The EvtxECmd parse memo's last entry whose CSV is ``path``
    (tools.eztools: its event_ids and window filters), or None."""
    from core.state_files import EVTX_PARSE_MEMO
    try:
        with open(os.path.join(os.path.dirname(path), EVTX_PARSE_MEMO), encoding="utf-8") as f:
            reg = json.load(f)
    except (OSError, ValueError):
        return None
    real = os.path.realpath(path)
    hits = [e for es in (reg.values() if isinstance(reg, dict) else ()) if isinstance(es, list)
            for e in es if isinstance(e, dict) and e.get("csv") and os.path.realpath(str(e["csv"])) == real]
    return hits[-1] if hits else None


def _read_window(entry: dict) -> dict:
    """What a window read covers: {"lo", "hi"} as _us bounds (the call's
    own window, tools.tabular._window of its arguments, clipped to the
    parse window its CSV was made with), "parse" (that window or None),
    "day" (the date a bare clock takes: the window's when it lies within
    one UTC day) and "why" (a test that fails before any sentence is read,
    else "")."""
    from core.evidence_identity import call_args
    from tools.tabular import _window, other_time_columns
    out = {"lo": "", "hi": "9999", "parse": None, "day": "", "why": ""}
    if not window_only_cut(entry):
        return {**out, "why": "the read was cut by more than its window"}
    untimed = (entry.get("result_meta") or {}).get("untimed_rows")
    if isinstance(untimed, int) and untimed > 0:
        return {**out, "why": f"{untimed} rows carry no time"}
    args = call_args(entry)
    win = _window(args.get("time_start"), args.get("time_end"))
    path = _table_path(str(args.get("path") or ""))
    if win is None or not path:
        return {**out, "why": "the call's window could not be read"}
    out.update(lo=_us(win[0]), hi=_us(win[1], end=True),
               day=win[0][:10] if win[0][:10] and win[0][:10] == win[1][:10] else "")
    other = other_time_columns(path, args.get("sheet") or None)
    if other is None:
        return {**out, "why": "its table could not be read"}
    if other:
        return {**out, "why": f"other time columns ({', '.join(other[:4])})"}
    memo = _parse_memo(path)
    if memo and memo.get("event_ids"):
        return {**out, "why": "the CSV was parsed with an event-id filter (the window of a parse of the log "
                              "without event_ids can back it)"}
    if memo and isinstance(memo.get("window"), list) and len(memo["window"]) == 2:
        plo, phi = _us(memo["window"][0] or ""), _us(memo["window"][1] or "9999", end=True)
        out.update(lo=max(out["lo"], plo), hi=min(out["hi"], phi), parse=(plo, phi))
    return out


# A period's place in its clause: the clause opens with it (after "in the
# window", "on <date>" and the like) or ends with it; and the words that
# reach past a period: in time (open-ended or whole-scope) anywhere in the
# clause, in place or scope after it (_PAST_SCOPE_RE; before it the period
# bounds what they name, and an identity word, "else", is no test of the
# window). A clause that ends with its period backs only a plain no or
# never statement: a complement word anywhere before the period ("except
# those between", "other than the two between", "with the exception of",
# "excluding", "save for", "barring", "beyond", "mit Ausnahme", "bis auf";
# a closed list, so a complement it lacks passes) or a word about every row
# ("every logon that was not ... fell between") makes the period where
# every row lies. Limit: a regex does not tell an identity complement
# ("no address other than 10.0.0.5 between") from a time one, so both are
# refused there and the same sentence with the period at its start rests
# on the read. "but" splits clauses (_VIEW_CLAUSE_RE) before this test.
# A period inside its clause ("the export, <period>, holds three events, all
# 4624"; "no logon between <period> came from ...") scopes the clause the
# same way when no complement word and no word about every row stands
# before it and no complement word follows it at once ("between <period>
# only"). A clause that names no period but "that period" / "this window"
# takes the period the record stated last before it, in the same place.
# The ", and" that ends a series after a colon ("logons: a, b, and c, all
# 4624") joins a list item, not a clause (window_backs), unless the item
# holds an absence word of its own (", and no 4625 occurs in the file" is a
# clause). Limits: any other clause joined by ", and" takes no period from
# the clause before it ("..., and in no other row of the log" may speak of
# the whole file), also a list with no colon before it and an item whose
# own modifier holds a no ("c from a host with no agent").
# Closed grammar, English and German.
_LEAD = (r"[\s\W]*(?:(?:in|within|during|over|innerhalb|während|im)\s+"
         r"(?:(?:the|that|this|its|dem|diesem|der|dieser|des)\s+)?"
         r"(?:window|period|interval|time\s+frame|zeitraum|fenster|intervall)[\s\W]*)?"
         r"(?:(?:on|am)\s+\d{4}-\d{2}-\d{2}[\s\W]*)?")
_PERIOD_LEAD_RE = re.compile(rf"(?i)^{_LEAD}$")
_COMPLEMENT_RE = re.compile(
    r"(?i)\b(only|solely|exclusively|except(?:ing|\s+for)?|exception\s+of|excluding|not\s+counting|save\s+for|"
    r"barring|beyond|apart\s+from|aside\s+from|other\s+than|besides|nur|lediglich|ausschlie(?:ß|ss)lich|"
    r"au(?:ß|ss)er|abgesehen\s+von|mit\s+ausnahme|ausgenommen|bis\s+auf)\b")
_AT_ALL_RE = re.compile(r"(?i)\bat\s+all\b")      # stresses a negation, says nothing of every row
# A scope word whose object, right after it, is the read's own window
# ("anywhere in the window", "elsewhere in that window", "the whole window",
# "irgendwo im Fenster") stays inside it. A window named otherwise ("in the
# selected window") or an object after other words ("the rest of the rows
# in the window") is no such object, and the word counts. The window noun
# must end the object: followed by anything but the clause end or a
# conjunction ("the period covered by the log", "the window's log", "der
# Aufzeichnung") it names more than the window, and the word counts. Limit:
# a source joined by a conjunction ("in the window or the log") passes.
_WINDOW_OBJECT = (r"(?!\s+(?:(?:of|in|within|during|over|across|throughout|im|innerhalb|während)\s+)?"
                  r"(?:(?:the\s+same|the|that|this|its|dem|diesem|demselben|der|dieser|des|dieses)\s+)?"
                  r"(?:window|period|interval|time\s+frame|zeitfenster\w*|fenster\w*|zeitraum\w*|intervall\w*)"
                  r"\b(?=\s*(?:[.,;:!?)]|$)|\s+(?:and|or|nor|und|oder|sowie|noch)\b))")
_PAST_PERIOD_RE = re.compile(
    r"(?i)\b(?:after(?:wards)?|since|before|until|till|later|earlier|again|ever|"
    rf"(?:entire|whole|other\s+times?|gesamte\w*)\b{_WINDOW_OBJECT}|outside|beyond|danach|seitdem|vorher|davor|später|"
    r"früher|wieder|außerhalb|jemals)\b")
# Words after the period that widen its clause past it in place or scope
# ("..., or at any other point in the log", "nor on other days", "or at any
# time in the log", "auch an keinem anderen Tag", "as does the rest of the
# log", "and none in the full log"). "other" (alone or after any, every,
# all; German "andere-" after any determiner or none) and a bare "any"
# count before a noun of time, place or the source only: before an identity
# ("or from any other host") they name rows the period holds. A word with
# the read's window as its object does not count (_WINDOW_OBJECT). Closed
# lists: a widening they lack passes ("like every row of the file", "zu
# keiner Zeit", "auch sonst nie"); an emphasis with no object ("Between
# <period> no logon came from X at any point.") is refused, its remedy
# naming the word, as the identity complement above.
_SCOPE_NOUN = (r"(?:point|time|date|day|hour|minute|moment|period|interval|window|part|portion|section|place|"
               r"row|record|line|log|file|export)s?|entr(?:y|ies)")
_ANY_NOUN = r"(?:point|time|date|day|hour|minute|moment|part|portion|section|place)s?"
_GER_NOUN = (r"(?:zeit|stelle|tag|datum|stunde|minute|moment|period|intervall|abschnitt|zeile|eintr|datei|datens|"
             r"export)\w*|teil(?:e|en|s)?|ort(?:e|en|s)?|log(?:s|datei\w*)?")
_PAST_SCOPE_RE = re.compile(
    rf"(?i)\b(?:(?:(?:any|every|all)\s+)?other\s+(?:{_SCOPE_NOUN})|any\s+{_ANY_NOUN}|anytime|elsewhere|anywhere|"
    r"rest\s+of|remainder|(?:the|its|this|that)\s+full|throughout|across|"
    rf"(?:(?:irgendein|jede|kein|all)\w*\s+)?andere[nmrs]?\s+(?:{_GER_NOUN})|überall|anderswo|woanders|anderorts|"
    rf"irgendwo|sonst\s*wo|restliche[nmrs]?|übrige[nmrs]?|ganze[nmrs]?)\b{_WINDOW_OBJECT}")
# A series after a colon (a colon that is no clock's: "logons: a, b"), and
# the ", and" that ends it.
_SERIES_RE = re.compile(r"(?<!\d):(?!\d).*,\s")
_SERIES_AND_RE = re.compile(r"(?i),\s+(?:and|und)\s+")
_REFERRED_RE = re.compile(
    r"(?i)\b(?:in|within|during|over|for|innerhalb|während|im)\s+(?:that|this|the\s+same|jenem|diesem|demselben)\s+"
    r"(?:window|period|interval|time\s+frame|zeitraum|fenster|intervall)\b")


def _clause_backed(clause: str, lo: str, hi: str, day: str, said: str = "") -> str:
    """'' when the clause's period backs it (the grammar above), else the
    test that failed; ``said``: the record's words before the clause."""
    from core.incident_window import moment_spans, stated_periods
    periods = stated_periods(clause, day)
    ref = None if periods else _REFERRED_RE.search(clause)
    earlier = stated_periods(said, day) if ref else []
    if earlier:
        periods = [(earlier[-1][0], earlier[-1][1], ref.start(), ref.end())]
    if not periods:
        return ("two moments not joined as a range" if len(moment_spans(clause, day)) > 1
                else "no period in the clause")
    if len(periods) > 1:
        return "several periods in one clause"
    plo, phi, start, end = periods[0]
    head, tail = clause[:start], clause[end:]
    if not _PERIOD_LEAD_RE.match(head):
        word = _COMPLEMENT_RE.search(head) or _COMPLEMENT_RE.match(tail.lstrip())
        if word:
            where = "before" if word.string is head else "after"
            return f"the word '{word.group(1)}' {where} the period can make it where every row lies"
        # A trailing period scopes a no/never statement; after a statement
        # about every row it says where those rows lie, past the window. A
        # negation in a modifier ("every logon that was not ...") does not
        # make the clause one (_EVERY_ROW_RE, defined below). Inside the
        # clause, a word about every row before the period does the same.
        every = _EVERY_ROW_RE.search(_AT_ALL_RE.sub(" ", head))
        if re.fullmatch(r"[\s\W]*", tail):
            if not _P_ABSENCE_RE.search(head):
                return "a period at the end of its clause bounds only a no or never statement"
            if every:
                return (f"the word '{every.group(0)}' makes it a statement about every row, and a period at the "
                        "end of its clause bounds only a no or never statement")
        elif every:
            return f"the word '{every.group(0)}' before the period can make it where every row lies"
    word = _PAST_PERIOD_RE.search(f"{head} {tail}") or _PAST_SCOPE_RE.search(tail)
    if word:
        return f"the word '{word.group(0)}' reaches past the period"
    if _us(plo) < lo or phi > hi:
        return f"the period {plo[:19]} to {phi[:19]} lies past the window"
    return ""


def window_backs(entry: dict, sentence: str, said: str = "") -> str:
    """'' when a read whose one cut is its window (window_only_cut) shows
    every row a sentence speaks of, else the test that failed. It does when
    no row of the period escaped the window (no untimed row, no other time
    column a row could be placed by: tools.tabular.other_time_columns, no
    event-id filter the CSV was parsed with) and every clause of the
    sentence that is universal past the view holds exactly one period
    (core.incident_window.stated_periods; "that period" the one the record
    stated last before it, ``said`` being the record's earlier words), at
    the clause's start, inside it, or at its end in a no or never
    statement, with no complement word (only, except, other than) and no
    all/every before it, with no word reaching past it, inside the window
    to the second (a minute stands for the whole minute). Bare clocks take
    the window's date when it lies within one UTC day. Ceiling: a paged
    read of a window backs nothing (its view is cut)."""
    w = _read_window(entry)
    if w["why"]:
        return w["why"]
    parts = _VIEW_CLAUSE_RE.split(analysts_words(sentence))
    clauses = parts[:1]
    for sep, piece in zip(parts[1::2], parts[2::2]):
        # ", and" that ends a series after a colon joins a list item, not a
        # clause; an item with an absence word of its own is a clause.
        if _SERIES_AND_RE.fullmatch(sep) and _SERIES_RE.search(clauses[-1]) and not _P_ABSENCE_RE.search(piece):
            clauses[-1] += sep + piece
        else:
            clauses.append(piece)
    for clause in clauses:
        if _UNIVERSAL_RE.search(beyond_view(clause)):
            why = _clause_backed(clause, w["lo"], w["hi"], w["day"], said)
            if why:
                return why
        said = f"{said} {clause}"
    return ""


def said_before(statement: str, sentence: str) -> str:
    """A statement's sentences before ``sentence`` (split_sentences), as
    window_backs reads "that period" in it."""
    sentences = split_sentences(statement)
    return " ".join(sentences[:sentences.index(sentence)]) if sentence in sentences else ""


def backs_all(entry: dict, statement: str) -> bool:
    """Whether a window read backs every universal sentence of a statement
    (window_backs): it then grounds the statement as a complete view does."""
    sentences = _universal_sentences(statement)
    return (bool(sentences) and entry.get("success") is not False
            and all(not window_backs(entry, s, said_before(statement, s)) for s in sentences))


def owed_by_rewrite(head: dict, other: dict) -> bool:
    """Whether a citation objection stacked under this gate's refusal
    (``other``: values no citation or no row shows) is about values that
    stand only in the sentences the refusal objected to, while its remedy
    offers a form the read backs (``head["scoped_form"]``). What such a
    value is owed follows from the re-record: an absence scoped to the
    window names a value no row of it prints; a dropped sentence takes the
    value with it. The objection's "remove the claim" would drop the
    statement the remedy backs, so record_finding does not stack it; a
    re-record that still owes the value meets the citation check again.
    Only a value under absence grammar in every clause that holds it: a
    positive claim ("all logons came from 203.0.113.7") still names a value
    no row prints when scoped, so its objection stands in the first refusal."""
    vals = [str(v) for v in other.get("uncited_claims") or []]
    objected = [str(s) for s in head.get("objected_sentences") or []]
    if not (head.get("gate") == "universal_from_truncated" and head.get("scoped_form") and objected and vals
            and "confidence_and_citation" in (other.get("gate"), other.get("detail_gate"))):
        return False
    from ._citation import held_form

    def denied(v: str, s: str) -> bool:
        held = [c for c in _VIEW_CLAUSE_RE.split(s)[::2] if held_form(v, c.lower())]
        return bool(held) and all(_P_ABSENCE_RE.search(c) or re.search(r"(?i)\b(?:not|nicht)\b", c) for c in held)
    rest = [s for s in split_sentences(str(head.get("description") or "")) if s not in objected]
    return all(any(held_form(v, s.lower()) for s in objected) and not any(held_form(v, s.lower()) for s in rest)
               and all(denied(v, s) for s in objected if held_form(v, s.lower())) for v in vals)


def _second(t: str, up: bool) -> str:
    """The second a _us bound shows as: the first whole second at or after
    it (``up``), else the last second whose every instant lies at or
    before it."""
    from datetime import datetime, timedelta
    base, frac = t[:19], t[19:]
    if frac in ("", ".000000" if up else ".999999"):
        return base
    return (datetime.fromisoformat(base) + timedelta(seconds=1 if up else -1)).isoformat(" ")


def _window_remedy(entry: dict, cid, sentences: list[str], leave: str, statement: str = "") -> str:
    """The remedy of a read whose one cut is its window: the period it
    returned whole, the form a sentence it backs takes, and per sentence
    the test that failed (window_backs)."""
    w = _read_window(entry)
    lo = _second(w["lo"], True) if w["lo"] else "the first row"
    hi = _second(w["hi"], False) if w["hi"] != "9999" else "the last row"
    parse = (f"; its CSV holds only {w['parse'][0][:19] or 'the first row'} to "
             f"{w['parse'][1][:19] if w['parse'][1] != '9999' else 'the last row'}" if w["parse"] else "")
    ref = f"call {cid}" if cid is not None else "the call"
    head = f"{ref[0].upper()}{ref[1:]} returned every matching row of {lo} to {hi}{parse}"
    end = f". {leave}" if leave else f", or leave {ref} out."
    # The way out without the backed form drops the universal and keeps the
    # record's other words: asked to state what the rows show, a model
    # holding a few rows of the window restates every one of them.
    if w["why"]:
        # A test of the read itself: no wording of the sentence is backed.
        return (f"{head}, but no universal over a period rests on it: {w['why']}. Drop the universal and keep "
                f"the rest of the record as written{end}")
    failed = "; ".join(f"{' '.join(s.split())[:80]!r}: {window_backs(entry, s, said_before(statement, s))}"
                       for s in sentences)
    return (f"{head}. A sentence about that period rests on it when the period is a range at the start of the "
            "universal's own clause (or at its end in a no or never statement with no all, every, only, except "
            "or other than in it), inside that window, to the second "
            f"('Between {lo} and {hi}, no ...')." + (f" Not backed: {failed}." if failed else "")
            + f" Else drop the universal and keep the rest of the record as written{end}")


def read_whole_saved_output(entry: dict) -> bool:
    """Whether the result was built from the call's whole saved output
    (``stdout_file``): a record view read from the spill file, or a wrapper
    that counted every saved line into its result (result_meta
    ``whole_output``). Its "truncated" is then the in-memory stdout's, and
    the result's own completeness decides (view_cut_reason)."""
    if not entry.get("stdout_file"):
        return False
    return (entry.get("rows_split") == "flat"
            or (entry.get("result_meta") or {}).get("whole_output") is True)


def view_cut_reason(entry: dict) -> str:
    """Why the analyst saw less than the tool's output held (a truncation,
    a capped or windowed search, a shortened view), or '' when the view
    showed all of it. The rest of such a result is on disk or behind a
    narrower call; a fixed slack window is no such cut (fixed_window_end)."""
    if entry.get("truncated") and not read_whole_saved_output(entry):
        return "its output was truncated"
    window = _outside_window(entry.get("result_meta") or {})
    if window:
        return window
    if entry.get("view_complete") is True:
        # The view showed every matching row of the file (or of the stated
        # window): the one definition of a complete view.
        return ""
    if entry.get("view_omitted_rows"):
        return (f"the analyst was shown {int(entry.get('view_rows_shown') or 0)} of the "
                f"{int(entry.get('view_rows_returned') or 0)} rows the tool returned")
    if entry.get("view_truncated"):
        # The tool returned everything; the copy shown in the conversation
        # kept the head and the tail and left out the middle. Rows in that
        # middle were never seen, so the tool's own complete flag does not
        # settle a statement about all rows.
        omitted = int(entry.get("view_omitted_chars") or 0)
        span = f"{omitted} characters" if omitted else "part of it"
        return (f"the analyst was shown only its first and last parts; {span} "
                "in the middle were never shown (the tool itself returned "
                "everything)")
    body = " ".join(str(entry.get(k) or "")
                    for k in ("output", "result", "stdout"))
    meta = entry.get("result_meta") or {}
    scanned = meta.get("scanned_rows")
    capped = bool(meta.get("scan_capped"))
    if not capped:
        m = _SCAN_CAP_RE.search(f"{body} {entry.get('stdout_excerpt') or ''}")
        if m:
            capped, scanned = True, int(m.group(1))
    if capped:
        return (f"it scanned only the first {scanned} rows of the file"
                if isinstance(scanned, int) and scanned else
                "it stopped scanning before the end of the file")
    nums: dict[str, int] = {}
    for key in ("matched_rows", "returned_rows", "hit_count", "max_hits"):
        if isinstance(meta.get(key), int):
            nums[key] = meta[key]
    for key, val in _COUNT_RE.findall(body):
        nums.setdefault(key, int(val))
    m, r = nums.get("matched_rows"), nums.get("returned_rows")
    if m is not None and r is not None and r < m:
        return f"it returned {r} of {m} matching rows"
    if m is not None and r is not None and r == m:
        from core.envfile import env_flag
        if env_flag("ATLAS_TABLE_SURVEY"):
            # Both counts are exact under every count path: a search that
            # matched exactly max_hits rows returned all of them.
            return ""
    h, x = nums.get("hit_count"), nums.get("max_hits")
    if h is not None and x is not None and 0 < x <= h:
        return f"it stopped at the {x}-hit cap"
    return ""


def rest_of_result_hint(entry: dict, spill: str, cid=None, leave: str = "", sentences: tuple | list = (),
                        statement: str = "") -> str:
    """Where the rows the analyst did not see are: for a table tool's result
    (whose spill is JSON that a text grep reads as the wrong input kind), the
    narrower calls that return every matching row, naming only parameters
    and result fields that tool has; for a compact view of another tool, the
    view's own narrowing parameters; for an executor tool, its spilled
    output; else a count. ``leave``: the sentence that takes the place of
    "or leave the call out" where the caller's record has no such parameter
    (a conclusion cites bases, not calls). A table read whose one cut is its
    window (window_only_cut) gets the window and, per sentence of
    ``sentences`` (of ``statement``), the test window_backs failed
    (_window_remedy)."""
    from core.tool_result_view import _NEXT_HINTS, next_hints
    end = fixed_window_end(entry)
    if end:
        # Nothing to narrow and no spill to grep: the window closed before
        # the entries that are missing, in every call's output (the spill
        # of a truncated listing included). The remedy names the one form a
        # missing name can take, the form check() lets through (beyond_view:
        # said of the shown entries), because a model asked whether a name
        # was there keeps a sentence about it. An absence worded as bounded
        # by the window is still an absence over the directory, so the
        # remedy says that it is refused too: without that clause the
        # bounded wording is the obvious next record, and it meets the same
        # refusal. The instruction names the entries a sentence may speak
        # of: the ones the call lists, or on a cut view the shown ones
        # (there "the listed entries" is refused, so an instruction to
        # state them would be answered with this same refusal).
        where = f"call {cid}" if cid is not None else "the call"
        seen = f"shown entries of {where}" if view_cut_reason(entry) else f"entries {where} lists"
        return (f"No call's output holds slack entries timestamped after {end}: state the "
                f"{seen}. A name that is not among them is written of the shown "
                "entries only ('none of the shown entries is named ...'), never as missing from "
                f"the directory or the index, also not when limited to the entries up to {end} "
                "(refused as well)"
                + (f". {leave}" if leave else f", or leave {where} out."))
    cmd = str(entry.get("cmd") or "")
    tool = cmd[len("<py>:"):] if cmd.startswith("<py>:") else ""
    tail = (" The complete result is in the trace; a text search over its spilled JSON is the "
            "wrong input kind.")
    from core.envfile import env_flag
    # ATLAS_TABLE_TIME_ARGS: a period shows the rest too.
    paged = env_flag("ATLAS_TABLE_TIME_ARGS", True)
    if tool in ("table_table_query", "table_table_grep") and window_only_cut(entry):
        return _window_remedy(entry, cid, list(sentences), leave, statement)
    if tool == "table_table_query":
        return ("Narrow the call so every matching row is returned (returned_rows == "
                "matched_rows): a narrower where= filter, or count with table.table_pivot(group_by=…)."
                + (" One period: time_start=/time_end=." if paged else "") + tail)
    if tool == "table_table_grep":
        return ("Narrow the call so every matching row is returned: one term alone "
                "(pattern=<term>), or count with table.table_pivot(group_by=…)."
                + (" One period: time_start=/time_end=." if paged else "") + tail)
    if tool.startswith("table_"):
        return "Narrow the call until its whole result fits, or count with table.table_pivot(group_by=…)." + tail
    if "view_rows_shown" in entry and tool in _NEXT_HINTS:
        return "Narrow the call so every row is shown: " + "; ".join(next_hints(tool).values()) + "."
    if spill:
        where = f"of call {cid} " if cid is not None else ""
        return (f"The complete output {where}is on disk at {spill}; a strings.strings_grep or "
                "search.search_evidence over that output finds every line.")
    return ("Count with table.table_pivot(group_by=…) or narrow where= until every matching row "
            "is returned (returned_rows == matched_rows).")


def is_universal_or_negative(text: str) -> bool:
    """Whether the analyst's own statement is about all rows or about an
    absence; words quoted from the evidence do not count."""
    return bool(_UNIVERSAL_RE.search(analysts_words(text)))


def split_sentences(text: str) -> list[str]:
    """A statement's sentences: split after . ; ! ? followed by space, so the
    dots inside an address, a path or a file name never split."""
    return [s for s in re.split(r"(?<=[.;!?])\s+", " ".join((text or "").split())) if s]


def _universal_sentences(text: str) -> list[str]:
    """The sentences that make the statement universal or negative. A
    finding often states several things; only these rest on complete views."""
    return [s for s in split_sentences(text) if is_universal_or_negative(s)]


def _same_words(a: str, b: str) -> bool:
    """Equal once spacing and punctuation are set aside."""
    def norm(x: str) -> str:
        return " ".join(re.sub(r"[\W_]+", " ", x or "").split()).casefold()
    return norm(a) == norm(b)


# A number of a sentence as a term ("4624", "25,292", "10:53"; "4724/4723"
# reads as two): numbers name events, counts and times a row can show.
_NUMBER_TERM_RE = re.compile(r"\d[\d,.:-]*\d|\d{3,}")
_PLAIN_WORD_RE = re.compile(r"[A-Za-z][\w.$\\-]{3,}")


def _request_text(entry: dict) -> str:
    """What the call was asked to read: its command, arguments and evidence path."""
    args = entry.get("args")
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = {"raw": args}
    vals = " ".join(str(v) for v in args.values()) if isinstance(args, dict) else str(args or "")
    return f"{entry.get('cmd') or ''} {entry.get('evidence_ref') or ''} {vals}".lower()


def _specific_terms(sentence: str, terms: dict | None = None) -> set[str]:
    """The sentence's own specific terms: entities, identifier and artifact
    names, numbers (lower case, three characters or more)."""
    from core.entities import artifact_tokens
    from .citation_support import claim_terms
    terms = terms if terms is not None else claim_terms(sentence)
    specific = {e.split(":", 1)[1].lower() for e in terms["strong"]} | set(terms["names"])
    specific |= {a.lower() for a in artifact_tokens(sentence)}
    specific |= {n.replace(",", "") for n in _NUMBER_TERM_RE.findall(sentence)}
    return {t for t in specific if len(t) >= 3}


def _about(sentence: str, entry: dict, ctx) -> bool:
    """Whether a truncated call is about a universal sentence the artifact
    rule binds to it. A sentence that states an absence stays bound: what it
    says is missing is by its nature not in the rows the call printed, so
    no test on its terms can tell that the call did not search for it. A
    universal that is no absence ("only X", "all N Y") is about the call when
    a specific term of it (an entity, an identifier or artifact name, a
    number, a case host) stands in the call's request or printed rows, or a
    plain word of it stands in the request (the searched pattern, the read
    path); one that names no such term is about no one call ("all three
    captures carry transfers"). Only a selective search can show that it is
    not about the sentence (_selective_search): an unfiltered read, query or
    parse of an artifact holds the sentence's terms in its unseen rows if
    anywhere, so it stays bound by the artifact rule."""
    if "absence" in _what_it_states(sentence):
        return True
    from core.evidence_resolver import _ANCHOR_STOP
    from .citation_support import _read_paths, claim_terms
    terms = claim_terms(sentence)
    specific = _specific_terms(sentence, terms)
    request = _request_text(entry)
    try:
        from .citation_support import call_rows
        rows = " ".join(call_rows(entry)).lower().replace(",", "")
    except Exception:  # noqa: BLE001 - rows that cannot be read show nothing
        rows = ""
    if any(t in request or t in rows for t in specific):
        return True
    hosts = {h.lower() for h in terms["hosts"]}
    if hosts:
        try:
            _excluded, call_hosts = _read_paths(entry, getattr(ctx, "case_dir", None))
        except Exception:  # noqa: BLE001
            call_hosts = frozenset()
        if hosts & {h.lower() for h in call_hosts}:
            return True
    stop = {w.lower() for w in _ANCHOR_STOP}
    words = {w.lower().rstrip(".,;:") for w in _PLAIN_WORD_RE.findall(sentence)} - stop
    if words & {w for w in re.split(r"[^a-z0-9._$-]+", request) if len(w) >= 4}:
        return True
    if not specific and not hosts:
        return False
    return not _selective_search(entry)


def _selective_search(entry: dict) -> bool:
    """A search tool (core.work_order.tool_kind) given a pattern or filter:
    what it returned is what matched the request, so a term the request does
    not name is outside it. A call without one reads the whole artifact."""
    from core.work_order import _PATTERN_KEYS, tool_kind
    tool = str(entry.get("mcp_tool") or entry.get("cmd") or "").strip()
    tool = tool[len("<py>:"):] if tool.startswith("<py>:") else tool
    if tool_kind(tool.split()[0] if tool else "") != "search":
        return False
    args = entry.get("args")
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            return False
    return isinstance(args, dict) and any(args.get(k) for k in _PATTERN_KEYS)


def _judged_basis(node: dict) -> bool:
    """A basis whose statement a gate judged on its own calls: a claim
    misc.record_finding recorded, or a conclusion the door wrote (it marks
    its nodes with ``kept_words``). An observation is recorded ungated, and
    so is a conclusion promoted with the door off."""
    kind = node.get("kind")
    return bool(node.get("source_finding_call_id")) if kind == "claim" else (
        kind == "conclusion" and "kept_words" in node)


def _conclusion_exit(ctx, cid: int, bound=()) -> str:
    """The way out for a conclusion sentence that does not rest on the cut
    call: a conclusion cites bases, so no call can be left out of it."""
    # A basis is named only when the gate bound the call through it (check):
    # the analyst's own citations once any basis holds some, else the ids
    # Atlas filled in. A call record_finding added beside the analyst's
    # citation is not the finding's basis, and naming it would tell the
    # model to drop a finding the gate passes.
    def cites(node: dict) -> bool:
        ids = (node.get("analyst_call_ids") or [] if ctx.analyst_call_ids else
               [*(node.get("input_call_ids") or []), *(node.get("located_call_ids") or [])])
        return any(str(c) == str(cid) for c in ids)
    by = [str(n.get("id")) for n in ctx.basis_nodes if n.get("id") and cites(n)]
    who = f" ({', '.join(by)} cite{'s' if len(by) == 1 else ''} it)" if by else ""
    # The door passes such a sentence only when a judged basis states it in the
    # same words, so the route copies the sentence into the finding and leaves
    # the statement as it is: nothing to reword on either side.
    route = (f"If the sentence does not rest on call {cid}{who} but another complete read shows it (one no "
             "claim cites yet counts), keep it: your next call is misc.record_finding with the sentence as its "
             "description, citing that read (SUSPECTED or LIKELY; CONFIRMED needs reason.evaluate_finding "
             "first), then promote again with the new claim id added to basis_ids and the statement unchanged. "
             "gaps= (one per entry, ';' between, out of the statement) takes only what no complete read shows: "
             "what the reads did not cover.")
    # A finding recorded for the sentence in other words leaves the unchanged
    # statement refused again by the same text. A judged basis passes in its
    # own words (the skip in check, or no universal to judge), whatever calls
    # record_finding filled in beside the analyst's, so its sentences the
    # statement does not hold yet are quoted when they share at least half the
    # words of a refused sentence, most shared first. Whether one says what the
    # sentence says is the model's call, not matched here.
    # Limits: a finding reworded with fewer than half of those words is not
    # quoted. A sentence the universal/negative lexicon does not read as one
    # (a zero count, "holds 0 rows matching X") was never judged on its calls,
    # so it is quoted whatever calls it rests on, the cut call included; that
    # closes only when the lexicon reads a zero count.
    def words(text: str) -> set:
        return set(re.sub(r"[\W_]+", " ", text or "").casefold().split())
    held = [words(s) for s in split_sentences(ctx.description or "")]
    refused = [w for w in (words(s) for s in bound) if w]
    said = []
    for n in ctx.basis_nodes:
        if not n.get("id") or not _judged_basis(n):
            continue
        for s in split_sentences(str(n.get("statement") or "")):
            w = words(s)
            shared = max((len(w & r) for r in refused if 2 * len(w & r) >= len(r)), default=0)
            if shared and w not in held:
                said.append((shared, str(n.get("id")), s))
    said.sort(key=lambda t: -t[0])
    if not said:
        return route
    more = f" (and {len(said) - 3} more)" if len(said) > 3 else ""
    return (route + " Bases state these in words the door passes as written: "
            + "; ".join(f"{i} '{s}'" for _n, i, s in said[:3]) + more + ". If one of them says what the "
            "sentence says, write it in the statement in exactly those words in place of the sentence.")


# ── what a sentence says of the view itself ─────────────────────────────
#
# "None of the shown rows is named X", "X is not among the entries call 7
# lists": the sentence limits itself to rows that were shown, so no unseen
# row can make it false. Two reaches. The shown part of an output was seen
# whatever was cut. The output a call returned was seen only when the view
# of it was not cut (a fixed slack window withholds entries the tool never
# printed; what it printed was shown whole). A clause that says "ever",
# "never" or "always" speaks of the artifact's whole history and is never
# of the view. A record's disclaimer about itself ("this record makes no
# claim about the rest") states nothing about the evidence. English and
# German grammar, not knowledge about any case.
_ROWS = (r"(?:part|rows?|entr(?:y|ies)|lines?|results?|output|listing|excerpt|"
         r"teil|zeilen?|eintr[aä]g\w*|ausgabe)")
_SHOWN_RE = re.compile(
    rf"(?i)\b(?:shown|visible|displayed|gezeigt\w*|angezeigt\w*|sichtbar\w*)\s+(?:\w+\s+)?{_ROWS}\b"
    rf"|\b{_ROWS}\s+(?:shown|displayed|visible)\b"
    # the cut itself, said of the output: "the complete listing was not seen", "the entries that were
    # not shown". Rows as the plain subject are an absence ("the X entries were not seen") and stay judged.
    r"|\b(?:part|rest|remainder|output|listing)\s+(?:that\s+)?(?:was|were|is|are)\s+not\s+(?:seen|shown|displayed)\b"
    r"|\b(?:rows|entries|lines)\s+that\s+(?:were|are)\s+not\s+(?:seen|shown|displayed)\b")
_SAYS = r"(?:shows?|showed|lists?|listed|returns?|returned|prints?|printed|holds?|has|contains?|gives?|names?)"
# "the directory listing", "the index listing": a reader takes it for the
# directory or the index, not for the call's output.
_OF_OUTPUT = r"(?:(?!(?:directory|index|folder|verzeichnis\w*)\b)[\w.$-]+\s+){0,2}(?:output|listing)"
_OUTPUT_RE = re.compile(
    rf"(?i)\b(?:listed|returned|printed|aufgelistet\w*|gelistet\w*|ausgegeben\w*)\s+(?:\w+\s+)?{_ROWS}\b"
    rf"|\b{_ROWS}\s+(?:listed|returned|printed)\b(?!\s+in\b)"
    # the call or its output as the subject; "shows that ..." is a claim it is said to carry
    rf"|\b(?:call\s+\d+|(?:the|its|this)\s+{_OF_OUTPUT})\s+{_SAYS}\b(?!\s+that\b)"
    rf"|\b(?:in|among|from)\s+(?:the|its|this)\s+{_OF_OUTPUT}\b(?!\s+limit)")
_WHOLE_HISTORY_RE = re.compile(r"(?i)\b(?:ever|never|always|at\s+no\s+time|jemals|nie|niemals|immer)\b")
# What a sentence says is not established, or says it does not claim, it
# does not assert: the complement of "this does not establish that X was
# never there", "this record makes no claim about the rest". Only a
# complement: "does not show X" with no "that" is the sentence's own
# statement and stays. The words go up to the next comma, colon or dash,
# where a consequence can follow ("..., which means no such file existed").
_UNASSERTED_RE = re.compile(
    r"(?i)(?:\b(?:does|do|did)\s+not\s+(?:\w+\s+)?(?:show|establish|prove|demonstrate|mean|settle|imply|"
    r"answer|decide|tell|say|confirm|support|cover|address)\s+(?:that|whether|if)\b"
    r"|\b(?:does|do|did)\s+not\s+rule\s+(?:\w+\s+)?out\b"
    r"|\bsays?\s+nothing\s+(?:about|of|on)\b|\bmakes?\s+no\s+(?:claim|statement)\b"
    r"|\b(?:is|are)\s+(?:not|no)\s+(?:a\s+)?(?:statement|claim|finding|conclusion)s?\b"
    r"|\b(?:zeigt|belegt|beweist|bedeutet|klärt)\s+nicht,?\s+(?:dass|ob)\b|\bsagt\s+nichts\s+(?:über|zu)\b"
    r"|\bist\s+kein\w*\s+(?:aussage|befund)\b)"
    r".*?(?=,\s|:\s|\s[-–—]\s|$)")
# A read said to be no evidence: "this result is no evidence about it, for
# or against" (the words of a table call's own void note), "the pivot is no
# evidence for or against a connection", "the zero is not evidence of
# absence". It says what the read cannot carry, so no unseen row makes it
# false. "There is no evidence of X" is the absence itself and stays: only
# the two-sided form (for or against, either way) is read with any subject,
# the one-sided forms only with a read's result as the subject (the result,
# the zero, the count, the pivot, "this", "it"): "the Security log is not
# evidence of a logon" says the log holds none and stays an absence. The
# words end at a comma, colon or semicolon and before and/but/so/while, so
# an absence joined to them is still read. English only.
_EVIDENCE_TAIL = r"(?:(?!\s(?:and|but|so|while)\s)[^,;:])*"
_RESULT_SUBJECT = (r"(?:\b(?:results?|zeros?|counts?|pivots?|quer(?:y|ies)|search(?:es)?|filters?|match(?:es)?|"
                   r"reads?|calls?|absence)(?:\s+(?:over|of|for|on|from|in|across)\s+(?:[\w.\"'-]+\s+){0,3}?"
                   r"[\w.\"'-]+)?|\b(?:this|that|it))\s+")
_NO_EVIDENCE_RE = re.compile(
    r"(?i)\b(?:is|are|was|were)\s+(?:therefore\s+|thus\s+|hence\s+)?(?:no|not)\s+evidence\b"
    r"(?:(?!\s(?:and|but|so|while)\s)[^,;:]){0,80}?\b(?:for\s+or\s+against|either\s+way)\b" + _EVIDENCE_TAIL
    + r"|" + _RESULT_SUBJECT + r"(?:is|are|was|were)\s+(?:therefore\s+|thus\s+|hence\s+)?(?:no\s+evidence\s+about"
    r"|not\s+evidence\s+(?:of|that|for|against|about))\b" + _EVIDENCE_TAIL)
_TOTALITY_RE = re.compile(r"(?i)\b(?:all|every|each|alle|jede[rs]?|sämtliche)\b")
_RESTRICTION_RE = re.compile(r"(?i)\b(?:only|exclusively|nur|ausschließlich)\b")
# A totality over the rows of a listing ("all slack entries", "every deleted
# file", "each of the rows") is made false by one row that was withheld; one
# over the fields of a printed row ("all four timestamps") is read off that
# row. The nouns are the general words for what a listing lists, in the
# plural after any of the words and in the singular after every/each ("all
# file timestamps" names fields): grammar, not knowledge about any case.
# A noun list. A totality over rows called by another noun ("all
# documents"), or reached through a preposition ("all timestamps of the
# entries"), reads as one over fields; a noun-phrase parser lifts that.
_NOT_PREP = r"(?:(?!(?:of|in|on|for|from|at|with|von|aus|für|mit)\b)[\w.$-]+\s+){0,3}?"
_OVER_ROWS = (
    rf"(?:(?:all|each|every|alle|sämtliche|jede[rs]?)\s+(?:of\s+|von\s+)?{_NOT_PREP}"
    r"(?:rows|entries|lines|results|records|files|items|zeilen|eintr[aä]ge\w*|dateien|datens[aä]tze\w*)"
    rf"|(?:each|every|jede[rs]?)\s+{_NOT_PREP}(?:row|entry|line|result|record|file|item|zeile|eintrag|datei|"
    r"datensatz))\b")
_FIELD_TOTALITY_RE = re.compile(rf"(?i)\b(?!{_OVER_ROWS})(?:all|every|each|alle|jede[rs]?|sämtliche)\b")
# Clauses of their own: a semicolon, a consequence, or a comma with a
# coordinator. A comma alone does not part a fronted scope from its clause
# ("Among the shown entries, none ..."), nor does an "and" inside a list.
_VIEW_CLAUSE_RE = re.compile(
    r"(?i)(;\s+|,\s+(?:and|but|und|aber)\s+|\s+(?:but|aber)\s+"
    r"|,?\s+(?:so(?!\s+far)|therefore|hence|thus|daher|deshalb|somit)\s+)")
_PARENS_RE = re.compile(r"\([^()]*\)")


def beyond_view(sentence: str, whole_output: bool = False) -> str:
    """The analyst's words of a sentence without what it says of the view
    itself: an absence counts unless its own clause is about the shown rows
    (or, with ``whole_output``, about the rows the call returned). A word
    of totality over a row's fields ("all four timestamps") counts unless
    the sentence is about the view or every returned row was shown
    (``whole_output``: it is read off rows that were all seen); one over
    the rows of the listing outside a view clause always counts. What is
    left is what an unseen row could make false."""
    # A parenthesis stays with its clause: the list it holds has commas and an "and".
    held = _PARENS_RE.sub(lambda m: m.group(0).replace(" ", "\x00"), analysts_words(sentence))
    pieces = [_UNASSERTED_RE.sub(" ", _NO_EVIDENCE_RE.sub(" ", p.replace("\x00", " "))) if i % 2 == 0 else p
              for i, p in enumerate(_VIEW_CLAUSE_RE.split(held))]

    def of_view(clause: str) -> bool:
        # A clause of the view states one thing of it. A second absence in
        # it is a consequence drawn past the view, whatever joins the two
        # ("none of the shown rows names X, which means X was not there",
        # a colon, a dash, a bare "and").
        # A restriction is counted apart: "only X is among the shown
        # entries, none of which is named Y" states the view and the
        # missing name, one of each; a second restriction is drawn past it.
        # A count, so two absences both said of the view in one
        # clause are judged too (written as two clauses they pass), and a
        # totality is not counted ("all shown entries ... and none ..."),
        # so one over the artifact that a bare "and" joins to the view
        # phrase goes with the clause; likewise one restriction past the
        # view in the clause of one absence of it ("none of the shown
        # entries is named Y: only X was in the directory"); a clause
        # parser lifts all three.
        said = _TOTALITY_RE.sub(" ", clause)
        return bool(len(_UNIVERSAL_RE.findall(_RESTRICTION_RE.sub(" ", said))) <= 1
                    and len(_RESTRICTION_RE.findall(said)) <= 1
                    and not _WHOLE_HISTORY_RE.search(clause)
                    and (_SHOWN_RE.search(clause) or (whole_output and _OUTPUT_RE.search(clause))))

    viewed = [i % 2 == 0 and of_view(p) for i, p in enumerate(pieces)]
    rest = "".join(" " if seen else p for seen, p in zip(viewed, pieces))
    return _FIELD_TOTALITY_RE.sub(" ", rest) if whole_output or any(viewed) else rest


def states_beyond_view(sentence: str, whole_output: bool = False) -> bool:
    """Whether the sentence is universal or negative past the view."""
    return bool(_UNIVERSAL_RE.search(beyond_view(sentence, whole_output)))


def check(ctx) -> Optional[dict]:
    desc = ctx.description or ""
    sentences = _universal_sentences(desc)
    basis_nodes = getattr(ctx, "basis_nodes", None)
    if basis_nodes is not None and sentences:
        # A conclusion: one context holds the calls of every basis, so a
        # sentence would be bound to cut calls of bases it does not rest
        # on. A sentence a judged basis states in the same words was judged
        # on that basis's own calls and is not judged again here.
        stated = [s for n in basis_nodes if _judged_basis(n)
                  for s in split_sentences(str(n.get("statement") or ""))]
        sentences = [s for s in sentences if not any(_same_words(s, b) for b in stated)]
    if not sentences:
        return None
    from core.entities import artifact_tokens
    from core.forensic_citation import own_words_entry
    from .lineage_relevance import entry_text
    # A statement about all rows of one artifact does not rest on a cited
    # call that read a different artifact, however incomplete that call's
    # view was. Each universal or negative sentence is judged on the
    # artifacts it names itself; one that names none is judged on the whole
    # finding and its evidence, as lineage_relevance does. When either side
    # names nothing, the call is taken as a basis.
    described = artifact_tokens(
        f"{desc} {getattr(ctx, 'supporting_evidence', '') or ''}")
    scopes = [artifact_tokens(s) or described for s in sentences]
    # The statement rests on the calls the analyst cited. The ids Atlas
    # added (a value's source found by the citation auto-fill, calls about
    # the named artifacts put in place of irrelevant ones) are readings of
    # rows that were seen, not the basis of a universal, and the analyst
    # cannot take them out again. Only when the analyst cited nothing are
    # the inferred ids the basis.
    analyst = [int(c) for c in (getattr(ctx, "analyst_call_ids", None) or []) if c]
    if analyst:
        cids = analyst
    else:
        cids = [int(c) for c in (ctx.input_call_ids or []) if c]
        if ctx.linked_call_id:
            cids.append(int(ctx.linked_call_id))
    cited_named = None
    for cid in dict.fromkeys(cids):
        entry = ctx.idx.by_call_id.get(cid)
        if not isinstance(entry, dict) or entry.get("type") != "tool_call":
            continue
        # The unseen middle this gate guards against is unseen evidence. A
        # call that returned the run's own state - a claim snapshot, the
        # investigation state, a coverage report - holds no evidence rows,
        # however much of it the conversation left out.
        if own_words_entry(entry):
            continue
        why = incomplete_reason(entry)
        if not why:
            continue
        named = artifact_tokens(entry_text(entry, include_file=True))
        cut, end = view_cut_reason(entry), fixed_window_end(entry)
        if end and cited_named is None:
            cited_named = set()
            for other in dict.fromkeys(cids):
                e = ctx.idx.by_call_id.get(other)
                if isinstance(e, dict) and e.get("type") == "tool_call":
                    cited_named |= artifact_tokens(entry_text(e, include_file=True))
        # A sentence rests on this call only when the call is about it: the
        # artifact scopes meet (or one side names none), and the call's
        # request or seen rows hold a term of the sentence's own (_about).
        # Never wider than the artifact rule alone: no new binding. What a
        # sentence says of the view itself (beyond_view) rests on no unseen
        # row and binds nothing.
        # A fixed slack window binds apart from a cut view. It withheld
        # entries the tool never printed, so a sentence speaks of them
        # when it says something is missing, that nothing else is there, or
        # something of all the entries (the window filters on their
        # timestamps: "all entries date from ..." repeats the filter); a
        # totality over a printed row's fields is the cut's matter.
        # And the file such a sentence calls missing is in no call: its
        # name scopes nothing, only a name some cited call read does, in
        # the sentence or else in the finding. A finding that names only
        # the missing file is scoped by nothing and rests on the call.
        bound, windowed = [], False
        for s, scope in zip(sentences, scopes):
            past = beyond_view(s, whole_output=not cut)
            if not _UNIVERSAL_RE.search(past):
                continue
            if end and _UNIVERSAL_RE.search(_FIELD_TOTALITY_RE.sub(" ", past)):
                read = (artifact_tokens(s) & cited_named) or (described & cited_named)
                if (not named or not read or read & named) and _about(s, entry, ctx):
                    bound.append(s)
                    windowed = True
                    continue
            # A sentence a window read shows whole (window_backs) rests on
            # no unseen row.
            if cut and (not named or not scope or scope & named) and _about(s, entry, ctx) \
                    and window_backs(entry, s, said_before(desc, s)):
                bound.append(s)
        if not bound:
            continue
        if end and not windowed:
            # Only the cut binds: its own reason and the way to the rest.
            why = cut
            entry = {**entry, "result_meta": {k: v for k, v in (entry.get("result_meta") or {}).items()
                                              if k != "slack_window_fixed"}}
        tool = str(entry.get("cmd") or entry.get("tool") or "?")[:80]
        spill = str(entry.get("stdout_file") or "")
        from core.envfile import env_flag
        v2 = env_flag("ATLAS_UNIVERSAL_GATE_V2")
        leave = _conclusion_exit(ctx, cid, bound) if v2 and basis_nodes is not None else ""
        complete_hint = rest_of_result_hint(entry, spill, cid, leave=leave, sentences=bound, statement=desc)
        if v2:
            # A window read's remedy (_window_remedy) is the whole remedy:
            # there is no count to make first.
            remedy = str(entry.get("cmd") or "") in ("<py>:table_table_query", "<py>:table_table_grep") \
                and window_only_cut(entry)
            refusal = _refusal_v2(ctx, desc, bound, cid, tool, why, complete_hint,
                                  no_rest=windowed or remedy, leave=leave)
            if remedy and not _read_window(entry)["why"]:
                # The remedy offers a form the read backs: what a value of
                # the objected sentences is owed follows from the re-record
                # (owed_by_rewrite).
                refusal["scoped_form"] = True
            # A conclusion's exit already says where such a sentence goes.
            if not leave and any(not _specific_terms(s) for s in bound):
                # A sentence that names nothing may rest on another search:
                # paging this call is then no answer. In the step it comes
                # before the remedy, whose last sentence is the cheaper way out.
                clause = (f"A sentence that names nothing call {cid} read may rest on another "
                          "search: cite that complete search (input_call_ids) in place of "
                          f"call {cid}.")
                refusal["error"] += " " + clause
                refusal["step"] = f"{clause} {refusal['step']}".strip()
            return refusal
        rewrite = narrow_statement(desc)
        if not _same_words(rewrite, desc):
            return {
                "success": False,
                "gate": "universal_from_truncated",
                "error": (
                    "This finding states what is true of all rows, or that "
                    f"something is absent, but call {cid} ({tool}) is not a "
                    f"complete view: {why}. One unseen row can make such a "
                    f"statement false. {complete_hint} Or re-record now what was "
                    "actually seen, for example: "
                    f"{rewrite!r}"
                ),
                "description": desc,
                "confidence": ctx.confidence,
                "incomplete_call_id": cid,
                "suggested_rewrite": rewrite,
                "objected_sentences": sentences,
            }
        # No narrower wording can be derived: name the words that make the
        # statement universal or negative instead of offering it back.
        trigger = _UNIVERSAL_RE.search(analysts_words(sentences[0]))
        words = " ".join(trigger.group(0).split()) if trigger else ""
        return {
            "success": False,
            "gate": "universal_from_truncated",
            "error": (
                f"The words {words!r} in {sentences[0][:160]!r} make this finding "
                "a statement about all rows or about an absence, but call "
                f"{cid} ({tool}) is not a complete view: {why}. One unseen row "
                f"can make such a statement false. {complete_hint} Or state what "
                "the cited calls show without that universal or absence, or "
                "leave this call out if the statement does not rest on it."
            ),
            "description": desc,
            "confidence": ctx.confidence,
            "incomplete_call_id": cid,
            "objected_sentences": sentences,
        }
    return None


_EVERY_ROW_RE = re.compile(
    r"(?i)\b(?:all|every|each|only|always|exclusively|alle|jede[rs]?|sämtliche|nur|immer|"
    r"ausschließlich)\b")


def _what_it_states(sentence: str) -> str:
    """"something about every row", "an absence", or both: which of the
    two kinds of words the analyst's own sentence carries."""
    own = analysts_words(sentence)
    every = bool(_EVERY_ROW_RE.search(own))
    absent = bool(_UNIVERSAL_RE.search(_EVERY_ROW_RE.sub(" ", own)))
    if every and absent:
        return "something about every row and an absence"
    return "an absence" if absent else "something about every row"


def _refusal_v2(ctx, desc: str, sentences: list[str], cid: int, tool: str, why: str,
                complete_hint: str, *, no_rest: bool = False, leave: str = "") -> dict:
    """The refusal without a rewrite: each universal sentence named, the
    count first; a prescription sentence routed to the recommendations.
    A suggested wording would be copied back as the finding, true or not.
    With ``no_rest`` (the hint says the rest exists in no call's output)
    the count step is left out: the hint is the whole remedy.
    ``step`` is the remedy alone, quoting no sentence: what the finding's
    open-work line keeps beside the objected sentences it already lists
    (record_finding's gate_steps takes it and hands no ``step`` key back).
    It ends on the remedy's last sentence, the way out that needs no call:
    leaving the call out, or ``leave`` in its place (_conclusion_exit)."""
    hint = complete_hint[:1].lower() + complete_hint[1:] if complete_hint else ""
    parts, factual, step = [], [], []
    for sentence in sentences:
        quoted = sentence if len(sentence) <= 200 else sentence[:197] + "..."
        if is_prescription(sentence):
            parts.append(
                f"The sentence '{quoted}' is a recommendation, not a statement about the evidence: "
                "record it with claim.add_recommendation(action=..., basis_ids=<the claim ids it rests "
                "on>) and keep the finding to what the cited rows show.")
            step = ["An objected sentence that recommends an action is no statement about the evidence: record "
                    "it with claim.add_recommendation(action=..., basis_ids=<the claim ids it rests on>) and "
                    "keep the finding to what the cited rows show."]
        else:
            factual.append(f"'{quoted}' states {_what_it_states(sentence)}")
    if factual:
        lead = ("The sentence " + factual[0]) if len(factual) == 1 else (
            "The sentences " + "; ".join(factual))
        head = f"{lead}, but call {cid} ({tool}) is not a complete view: {why}. One unseen row can make such a statement false. "
        remedy = complete_hint if no_rest else (
            f"Count first: {hint} Then record what the count shows, or state "
            "what the shown rows show without the universal or the absence"
            + (f". {leave}" if leave else f", or leave call {cid} out if the statement does not rest on it."))
        parts.insert(0, head + remedy)
        step.append(remedy)
    return {
        "success": False,
        "gate": "universal_from_truncated",
        "error": " ".join(parts),
        "step": " ".join(step),
        "description": desc,
        "confidence": ctx.confidence,
        "incomplete_call_id": cid,
        # The sentences the objection is about: the rest of the finding
        # stands (core.work_order.refused_findings keeps it on the table).
        "objected_sentences": list(sentences),
    }


_UNIVERSAL_WORD_RE = re.compile(
    r"(?i)\b(all|every|each|sämtliche|alle|jede[rs]?)\b(?=\s+\w)")
_ONLY_RE = re.compile(r"(?i)\b(only|exclusively|nur|ausschließlich)\s+")
_ABSENCE_SENTENCE_RE = re.compile(
    r"(?i)[^.;]*\b(?:no|none|never|not|nicht|kein[es]?|nie)\b[^.;]*(?:observed|"
    r"detected|found|present|seen|recorded|beobachtet|gefunden|festgestellt|"
    r"vorhanden)[^.;]*[.;]?")


def narrow_statement(text: str) -> str:
    """The same finding restricted to what a partial view supports:
    universal quantifiers become "the listed/observed", "only" is dropped,
    and sentences asserting absence are removed."""
    out = _ABSENCE_SENTENCE_RE.sub("", text or "")
    out = _UNIVERSAL_WORD_RE.sub("the observed", out)
    out = _ONLY_RE.sub("", out)
    return " ".join(out.split()).strip(" ,;") or (text or "").strip()


# ── prescriptions (ATLAS_UNIVERSAL_GATE_V2) ─────────────────────────────
#
# A recommendation ("Reset every account", "every domain password should be
# rotated") quantifies over what a responder does, not over rows of the
# evidence. The rule is narrow on purpose, so that a modal frame does not
# launder a fact ("It should be noted that every workstation beaconed",
# "Responders must assume all hosts were accessed"): the main clause is
# headed by an imperative or a normative modal before the universal word,
# or the universal word opens the subject and only the subject stands
# between it and the modal; no complementiser stands between them; no
# finite verb follows the universal word in its clause (the modal group's
# own passive participle aside); no absence; every universal word of the
# sentence is judged, a comma followed by a complementiser ends the clause,
# and a modal followed by a state or epistemic verb is not normative.
# English and German grammar, not knowledge about any case. Used by the
# conclusion door too; record_finding exempts nothing.
# Suffix test for verbs; a reduced relative ("every account listed in")
# reads as finite, so that prescription gets the count remedy instead of the
# routing one (still refused, never exempted); a tagger would lift the ceiling.

_P_MODAL_RE = re.compile(r"(?i)\b(?:must|should|needs? to|ought to|(?:is|are) required to|recommend(?:ed|s)?|"
                         r"muss|müssen|sollte|sollten|soll|sollen)\b")
_P_UNIVERSAL_RE = re.compile(r"(?i)\b(?:all|every|each|only|exclusively|alle|jede[rs]?|sämtliche|nur|"
                             r"ausschließlich)\b")
_P_ABSENCE_RE = re.compile(
    r"(?i)\b(?:none|no|never|kein[es]?|nie|niemals)\b"
    r"|\b(?:not|nicht|weder)\b.{0,40}\b(?:observed|detected|found|present|seen|"
    r"recorded|beobachtet|gefunden|festgestellt|vorhanden)\b"
    r"|\b(?:were|was|is|are|sind|ist|wurden|wurde)\s+(?:not|nicht)\b")
_P_COMPLEMENTISER_RE = re.compile(r"(?i)\b(?:that|as|whether|if|because|since|which|dass|ob|weil|da)\b")
_P_CLAUSE_END_RE = re.compile(r"(?i);|,\s*(?:that|as|whether|if|because|since|which|dass|ob|weil|da)\b")
_P_AUX_RE = re.compile(r"(?i)^(?:was|were|is|are|has|have|had|did|does|do|been|being|wurde|wurden|ist|sind|hat|"
                       r"haben|war|waren)$")
# A word read as a finite verb after the universal word: past tense or a
# third-person form; the plurals of the nouns a prescription quantifies over
# are not verbs (a suffix test, the stated ceiling of the rule).
_P_FINITE_RE = re.compile(r"(?i)^(?:[a-z]{3,}ed|[a-z]{4,}s)$")
_P_NOT_VERBS = frozenset({
    "this", "was", "is", "as", "plus", "across", "its", "has", "does", "always", "less", "unless", "us",
    "accounts", "hosts", "passwords", "systems", "files", "logs", "events", "sessions", "users", "workstations",
    "servers", "domains", "credentials", "indicators", "addresses", "processes", "services", "tasks", "keys",
    "beacons", "connections", "attempts", "logons", "shares", "artifacts", "artefacts", "backups", "copies",
    "devices", "machines", "endpoints", "mailboxes", "tokens", "certificates", "rules", "policies", "groups",
    "need", "needed", "red", "bed", "shed", "seed", "feed", "speed"})
_P_STATE_VERBS = frozenset({"show", "shows", "indicate", "indicates", "appear", "appears", "seem", "seems",
                            "mean", "means"})
_P_NOT_PARTICIPLE = frozenset({"the", "a", "an", "this", "that", "these", "those", "considered", "likely",
                               "unlikely", "true", "false", "able", "responsible", "due", "present", "absent",
                               "possible", "clear"})
_P_FIRST_NOT_VERB = frozenset({"the", "this", "that", "these", "those", "it", "we", "they", "all", "every",
                               "each", "only", "a", "an", "our", "their", "its", "he", "she", "i", "you"})


def _p_has_verb(text: str) -> bool:
    for t in re.findall(r"[A-Za-zÄÖÜäöüß]+", text):
        tl = t.lower()
        if _P_AUX_RE.match(t):
            return True
        if _P_FINITE_RE.match(t) and tl not in _P_NOT_VERBS and not tl.endswith(("ness", "less", "ous", "ss")):
            return True
    return False


def _p_normative(clause: str, modal: re.Match) -> bool:
    """A modal followed by a state or epistemic verb ("should show", "should
    be considered", "must be the origin") states, it does not prescribe."""
    after = re.findall(r"[A-Za-zÄÖÜäöüß]+", clause[modal.end():])
    if not after:
        return True
    if after[0].lower() in _P_STATE_VERBS:
        return False
    if after[0].lower() == "be":
        return len(after) > 1 and after[1].lower() not in _P_NOT_PARTICIPLE
    return True


def _p_clause(text: str, pos: int) -> tuple[str, int]:
    """The clause around offset ``pos`` and ``pos`` inside it: ";" and a
    comma followed by a complementiser are clause boundaries."""
    start, end = 0, len(text)
    for m in _P_CLAUSE_END_RE.finditer(text):
        if m.end() <= pos:
            start = m.end()
        elif m.start() >= pos:
            end = m.start()
            break
    return text[start:end], pos - start


def _p_universal_prescribed(clause: str, uni: re.Match) -> bool:
    words = clause.split()
    head_imperative = (len(words) >= 2 and re.match(r"^[A-ZÄÖÜ][a-zäöüß]+$", words[0]) is not None
                       and words[0].lower() not in _P_FIRST_NOT_VERB
                       and any(_P_UNIVERSAL_RE.fullmatch(w.strip(",")) or w.lower() in ("the", "a", "an")
                               for w in words[1:3])
                       and uni.start() <= len(" ".join(words[:3])))
    modal = _P_MODAL_RE.search(clause)

    def tail(start: int) -> str:
        rest = clause[start:]
        m = re.search(r"[,:]| and | or | but ", rest)
        return rest[: m.start()] if m else rest
    if head_imperative:
        between, after = clause[len(words[0]):uni.start()], tail(uni.end())
    elif modal and modal.start() < uni.start():
        if not _p_normative(clause, modal):
            return False
        between, after = clause[modal.end():uni.start()], tail(uni.end())
    elif modal and modal.start() > uni.end():
        between = clause[uni.end():modal.start()]
        if _p_has_verb(between) or not _p_normative(clause, modal):
            return False
        after = re.sub(r"(?i)^\s*(?:be|been|get)\s+[a-zäöüß]+\b", " ", tail(modal.end()))
    else:
        return False
    if _P_COMPLEMENTISER_RE.search(between):
        return False
    return not _p_has_verb(after)


def is_prescription(sentence: str) -> bool:
    """A sentence that prescribes what a responder does over every item
    (a recommendation), not one that states something about every row of
    the evidence. See the rule above; narrow so a modal frame launders no
    fact."""
    s = analysts_words(sentence or "").strip().rstrip(".!")
    if not s or _P_ABSENCE_RE.search(s):
        return False
    unis = list(_P_UNIVERSAL_RE.finditer(s))
    if not unis:
        return False
    judged = 0
    for uni in unis:
        # "not only", "not all", "nicht alle" negate the universal: no claim over every item to judge
        if re.search(r"(?i)\b(?:not|nicht)\s+$", s[:uni.start()]):
            continue
        judged += 1
        clause, at = _p_clause(s, uni.start())
        m = _P_UNIVERSAL_RE.match(clause, at)
        if m is None or not _p_universal_prescribed(clause, m):
            return False
    return judged > 0
