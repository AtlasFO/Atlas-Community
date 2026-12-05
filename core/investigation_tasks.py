"""Investigation task queue — case-driven work items (lightweight).

CASE.md is the investigator inbox (append-only requests). This module is
Atlas's durable task SoT under ``.atlas/investigation_tasks.json``.

Matching is deterministic: exact normalized-text equality only. When unsure,
create a new task — never fuzzy-merge.
"""
from __future__ import annotations

from core.claim_graph import withdraw_exit
from core.request_parts import ANSWER_FLOOR
from core.store_lock import STORE_LOCK as _STORE_LOCK, locked as _locked, write_atomic as _write_atomic

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Optional

SCHEMA_VERSION = "1.0"

TASK_STATUSES = frozenset({
    "open",
    "in_progress",
    "partial",
    "answered",
    "blocked_missing_evidence",
    "reopened",
    "dropped",
})

# Legacy alias — claim_graph / analyst_context keep "withdrawn"; tasks use "dropped".
_STATUS_ALIASES = {
    "withdrawn": "dropped",
}


def normalize_task_status(status: str) -> str:
    """Map legacy task status aliases to the current enum value."""
    return _STATUS_ALIASES.get(status, status)

# Unanswered / still-actionable statuses dropped when the CASE.md line disappears.
_DROPPABLE = frozenset({
    "open", "in_progress", "partial", "reopened", "blocked_missing_evidence",
})
# Alias for callers that import the old name.
_WITHDRAWABLE = _DROPPABLE

# Derived revisit tasks are not CASE.md lines, so reconciliation must not treat
# their absence from the brief as a removal. They are marked by this text prefix
# rather than a field, so the marker has to be applied by add_derived_task
# itself — a caller that forgets it gets a task that vanishes on the next run.
DERIVED_PREFIX = "[derived]"

_ACTIONABLE = frozenset({
    "open", "in_progress", "partial", "reopened", "blocked_missing_evidence",
})
ACTIONABLE_STATUSES = _ACTIONABLE

# Heading aliases for the investigation-request inbox section.
_SECTION_HEADINGS = frozenset({
    "investigation requests",
    "scope",
    "requests",
})

# A thematic break: three or more of one of -, * or _, spaces or tabs between
# (the CommonMark rule, which also gives a break precedence over a list
# item), at any indentation: an indented run of one break character is a code
# line or a nested break, never a request. A separator, never a bullet. The
# pattern has no group, so group(1) of _BULLET_RE stays the bullet's text.
_THEMATIC_BREAK = r"\s*(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})"
_THEMATIC_BREAK_RE = re.compile(rf"^{_THEMATIC_BREAK}$")

_BULLET_RE = re.compile(
    rf"^(?!{_THEMATIC_BREAK}$)\s*(?:[-*+]|\d+[.)])\s+(.+?)\s*$"
)
_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*$")
_CASE_ID_LINE_RE = re.compile(
    r"(?i)^\s*(?:\*\*)?case\s*id(?:\*\*)?\s*[:\|]\s*(.+?)\s*$"
)


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tasks_path(case_dir: str | os.PathLike) -> Path:
    return Path(case_dir).resolve() / ".atlas" / "investigation_tasks.json"


def empty_tasks(case_id: str = "") -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id or "",
        "updated_at": _utcnow(),
        "next_id": 1,
        "tasks": [],
    }


def _migrate_task_statuses(store: dict[str, Any]) -> bool:
    """Rewrite legacy task statuses in-place. Returns True if anything changed."""
    changed = False
    for t in store.get("tasks") or []:
        if not isinstance(t, dict):
            continue
        status = t.get("status")
        mapped = _STATUS_ALIASES.get(status)
        if mapped and mapped != status:
            t["status"] = mapped
            changed = True
    return changed


def _normalize_store(store: Any, case_dir: Any = None) -> dict[str, Any]:
    """Keep the tasks that are tasks. A junk entry (a string, a null, a dict
    with no text) or an unknown status must not stop the real questions
    from being listed or answered."""
    if not isinstance(store, dict):
        return empty_tasks()
    tasks = store.get("tasks")
    if not isinstance(tasks, list):
        store["tasks"] = []
        return store
    clean: list[dict[str, Any]] = []
    for i, t in enumerate(tasks, start=1):
        if not isinstance(t, dict):
            continue
        text = str(t.get("text") or "").strip()
        if not text:
            continue
        t["text"] = text
        t.setdefault("id", f"task-{i:04d}")
        status = normalize_task_status(str(t.get("status") or "open"))
        t["status"] = status if status in TASK_STATUSES else "open"
        if not isinstance(t.get("related_claim_ids"), list):
            t["related_claim_ids"] = []
        if isinstance(t.get("parts"), list) and t["parts"]:
            # The status is what the parts say, never what was stored; a
            # host-wide question is partial while its hosts in scope have
            # not reached depth (live from the ledger, nothing stored).
            t["status"] = effective_status(case_dir, t)
        clean.append(t)
    store["tasks"] = clean
    return store


def load_tasks(case_dir: str | os.PathLike) -> dict[str, Any]:
    path = tasks_path(case_dir)
    if not path.is_file():
        return empty_tasks(Path(case_dir).resolve().name)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return empty_tasks(Path(case_dir).resolve().name)
    if not isinstance(data, dict):
        return empty_tasks()
    data.setdefault("schema_version", SCHEMA_VERSION)
    data.setdefault("tasks", [])
    data.setdefault("next_id", 1)
    if not isinstance(data["tasks"], list):
        data["tasks"] = []
    if _migrate_task_statuses(data):
        try:
            save_tasks(case_dir, data)
        except OSError:
            pass
    return _normalize_store(data, case_dir)


def save_tasks(case_dir: str | os.PathLike, store: dict[str, Any]) -> Path:
    path = tasks_path(case_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    store = dict(store)
    store["schema_version"] = SCHEMA_VERSION
    store["updated_at"] = _utcnow()
    with _STORE_LOCK:
        _write_atomic(path, json.dumps(store, indent=2, ensure_ascii=False) + "\n")
    try:
        from core.investigation_orchestrator import mark_state_dirty
        mark_state_dirty(case_dir, reason="investigation_tasks_save")
    except Exception:
        pass
    return path


def normalize_request_text(text: str) -> str:
    """Deterministic normalization for exact-match fingerprints."""
    return re.sub(r"\s+", " ", (text or "").strip()).casefold()


def fingerprint_text(text: str) -> str:
    norm = normalize_request_text(text)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def read_case_markdown(case_dir: str | os.PathLike) -> str:
    """Return CASE.md or CLAUDE.md text (empty if neither exists)."""
    root = Path(case_dir).resolve()
    for name in ("CASE.md", "CLAUDE.md"):
        p = root / name
        if p.is_file():
            try:
                return p.read_text(encoding="utf-8")
            except OSError:
                return ""
    return ""


def case_markdown_version(text: str) -> str:
    """The version of a brief's text: what an editor saw when it read the
    brief, and what a save sends back to say which text it changed. Line
    ends count as the reader sees them (read_text turns CRLF and CR into
    LF), so text that was written and the same file read back agree."""
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class CaseMarkdownConflict(Exception):
    """The brief changed after the writer read it. Carries the text that is
    there now and its version, so the writer can show it instead of
    overwriting it."""

    def __init__(self, current: str):
        super().__init__("the brief changed since it was read")
        self.current = current
        self.version = case_markdown_version(current)


def _brief_path(root: Path) -> Path:
    path = root / "CASE.md"
    if not path.is_file() and (root / "CLAUDE.md").is_file():
        path = root / "CLAUDE.md"
    return path


class _BriefLock:
    """An exclusive flock on the case's .atlas/brief.lock for one read-check-
    replace of the brief. Every writer of the brief takes it, in this and in
    any other process (dashboard, CLI, a run), so two writers cannot both
    read the same text and the second one's replace drop the first one's
    change. Not reentrant: hold it once per write."""

    def __init__(self, root: Path):
        self.path = root / ".atlas" / "brief.lock"

    def __enter__(self):
        import fcntl
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(self.path, "a")
        fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        self.fh.close()   # closing the descriptor releases the flock


def write_case_markdown(case_dir: str | os.PathLike, text: str, *,
                        base_version: str | None = None) -> Path:
    """Replace the case file whole: written beside it and renamed over it,
    so a run reading the brief at that moment sees the old text or the
    new, never half of either.

    ``base_version`` is the version of the text the writer started from
    (case_markdown_version). When the brief no longer has that version,
    nothing is written and CaseMarkdownConflict carries what is there now:
    a writer that read the brief earlier never overwrites a change made
    since."""
    root = Path(case_dir).resolve()
    with _BriefLock(root):
        path = _brief_path(root)
        if base_version is not None:
            current = read_case_markdown(root)
            if case_markdown_version(current) != base_version:
                raise CaseMarkdownConflict(current)
        _write_atomic(path, text)
    return path


def edit_case_markdown(case_dir: str | os.PathLike, edit) -> tuple[str, str]:
    """Apply ``edit`` (text -> text) to the brief as one step: read, edit and
    replace under the brief lock, so an append never loses a line another
    writer saved in between. Writes nothing when ``edit`` returns its input.
    Returns (before, after)."""
    root = Path(case_dir).resolve()
    with _BriefLock(root):
        before = read_case_markdown(root)
        after = edit(before)
        if after != before:
            _write_atomic(_brief_path(root), after)
    return before, after


def _strip_noncontent_markdown(markdown: str) -> str:
    """Remove Markdown constructs that are never investigator input.

    - HTML comments (``<!-- … -->``, multi-line; an unterminated comment is
      stripped to end-of-file). CASE.md templates carry documentation about
      Atlas's internals inside comments — commented text is not a request.
    - Fenced code blocks (``` / ~~~). Examples and file listings inside
      fences are illustrations, not requests.

    This runs before any section/bullet parsing so documentation can never
    leak into the task store regardless of which section it sits in.
    """
    lines = strip_html_comments(markdown).splitlines()
    return "\n".join(line for line, fenced in zip(lines, fenced_flags(lines))
                     if not fenced)


def strip_html_comments(markdown: str) -> str:
    """``markdown`` without HTML comments (``<!-- … -->``, multi-line; an
    unterminated comment is stripped to end-of-file). A brief's comments
    document the template for the analyst; no parser and no prompt reads
    them as the analyst's input."""
    # String scan — regex with DOTALL can't express the "unterminated
    # comment swallows the rest" rule cleanly.
    parts: list[str] = []
    rest = markdown
    while True:
        start = rest.find("<!--")
        if start == -1:
            parts.append(rest)
            break
        parts.append(rest[:start])
        end = rest.find("-->", start + 4)
        if end == -1:
            break  # unterminated comment: drop everything after it
        rest = rest[end + 3:]
    return "".join(parts)


_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")


def _fence_walk(lines: list[str]):
    """Per line: whether it belongs to a fenced code block (``` / ~~~),
    the fence lines included, and the character of the block open after
    it. A block closes on a fence of its own character; an unclosed one
    runs to the end, as Markdown renders it."""
    open_char = ""
    for line in lines:
        m = _FENCE_RE.match(line)
        if m and not open_char:
            open_char = m.group(1)[0]
            yield True, open_char
        elif m and m.group(1)[0] == open_char:
            open_char = ""
            yield True, open_char
        else:
            yield bool(open_char), open_char


def fenced_flags(lines: list[str]) -> list[bool]:
    """Per line, whether it belongs to a fenced code block."""
    return [fenced for fenced, _ in _fence_walk(lines)]


def open_fence(lines: list[str]) -> str:
    """The character of a fenced block still open after ``lines``; ""
    when every block is closed. A text cut inside a block closes it."""
    char = ""
    for _, char in _fence_walk(lines):
        pass
    return char


# Lines the parsers would read if they were not inside a block: a heading, a
# bullet or numbered item, a table row.
_PARSED_SHAPE_RE = re.compile(r"^\s{0,3}#{1,6}\s|^\s*(?:[-*+]|\d+[.)])\s+\S|^\s*\|")


def unclosed_fence(markdown: str) -> dict[str, Any] | None:
    """Where a fenced block that never closes opens in a brief, and what it hides.

    An unclosed block runs to the end, as Markdown renders it, so every
    request, Evidence Links row and fact after its opening line reads as
    code and no parser sees it. Returns ``{"line": <1-based line of the
    opening fence>, "hidden": [<lines after it shaped like headings,
    bullets or table rows>], "hidden_requests": <requests the brief would
    hold if the block were closed, less those it holds>}``, or None when
    every block closes or nothing of that shape follows. HTML comments are
    blanked as the parsers drop them, keeping the file's own numbering.
    Like the parsers, a block closes on any fence of its own character.
    """
    from core.case_knowledge import comment_line_indexes

    lines = (markdown or "").splitlines()
    commented = comment_line_indexes(lines)
    view = ["" if i in commented else line for i, line in enumerate(lines)]
    opener, char = None, ""
    for i, line in enumerate(view):
        m = _FENCE_RE.match(line)
        if m and not char:
            opener, char = i, m.group(1)[0]
        elif m and m.group(1)[0] == char:
            opener, char = None, ""
    if opener is None:
        return None
    hidden = [view[i].strip() for i in range(opener + 1, len(view))
              if _PARSED_SHAPE_RE.match(view[i])]
    if not hidden:
        return None
    closed = "\n".join(view[:opener] + view[opener + 1:])
    gained = len(parse_case_requests(closed)) - len(parse_case_requests(markdown))
    return {"line": opener + 1, "hidden": hidden, "hidden_requests": max(0, gained)}


_EMPHASIS_PAIR_RE = re.compile(r"(\*\*|__)(.+?)\1")
_EMPHASIS_SINGLE_RE = re.compile(r"(?<![\w*])([*_])(?=\S)(.+?)(?<=\S)\1(?![\w*])")


def _strip_inline_emphasis(text: str) -> str:
    """``**Was it compromised?**`` is the question, not its markup: the
    stars otherwise survive into task text, headings and the report."""
    text = _EMPHASIS_PAIR_RE.sub(r"\2", text)
    return _EMPHASIS_SINGLE_RE.sub(r"\2", text).strip()


# The objective a run falls back to when the case names none. A run with no
# question would otherwise be refused outright, which is the wrong answer for
# a disk handed over with "look at it": that IS the question. Deliberately
# broad — it puts no host, artifact or theory into the run that the evidence
# did not.
DEFAULT_OBJECTIVE = "What happened on the Host(s)?"


def parse_case_request_items(markdown: str) -> list[dict[str, Any]]:
    """The investigation requests of CASE.md / CLAUDE.md as items.

    Each item is ``{"text", "children", "first_line"}``: the request's
    whole text, its nested bullets (each joined the same way), and the
    request's first physical line as an earlier reader took it (marker
    removed, emphasis stripped), which is how a store written by that reader
    is recognised.

    Preferred: bullet/numbered lines under ``## Investigation Requests``
    (aliases: Scope, Requests).

    Compat: if no such section exists, collect bullets from the body while
    skipping known metadata / evidence / output headings.

    Structural rules (CommonMark list items):
    - anything inside HTML comments or fenced code blocks is not read
      (see :func:`_strip_noncontent_markdown`)
    - a line after a bullet that is not blank, not a heading and not a
      bullet continues the item (an indented continuation or a lazy one);
      a blank line or a heading ends it
    - nested bullets (indent >= 2) are the item's children, not requests
    """
    if not markdown or not markdown.strip():
        return []

    lines = _strip_noncontent_markdown(markdown).splitlines()
    section_items: list[dict[str, Any]] = []
    in_section = False
    found_section = False
    skip_headings = frozenset({
        "case metadata", "evidence files", "output directories",
        "mounted", "investigation discipline", "second brain",
        "evidence integrity",
        "evidence links", "evidence map", "hosts and evidence",
        "hosts & evidence", "evidence inventory",
        # The analyst's prior knowledge is leads, never requests
        # (core.case_knowledge reads it).
        "what you already know", "what we already know", "prior knowledge",
        "known indicators", "analyst notes", "background",
        # The Environment table states the owner's ranges and domains
        # (core.own_assets.environment_rows), never a request.
        "environment", "umgebung",
    })

    body_items: list[dict[str, Any]] = []
    in_skip = False
    # The item being read: its lines, its children's lines, and which of
    # the two the next continuation line belongs to.
    current: dict[str, Any] | None = None

    def _close() -> None:
        nonlocal current
        if current is None:
            return
        text = _strip_inline_emphasis(" ".join(current["lines"]).strip())
        first = _strip_inline_emphasis(current["lines"][0].strip()) if current["lines"] else ""
        children = [_strip_inline_emphasis(" ".join(c).strip()) for c in current["children"]]
        item = {"text": text, "children": [c for c in children if c], "first_line": first}
        if text and not _CASE_ID_LINE_RE.match(text):
            if found_section:
                if current["in_section"]:
                    section_items.append(item)
            elif not current["in_skip"]:
                body_items.append(item)
        current = None

    for line in lines:
        hm = _HEADING_RE.match(line)
        if hm:
            _close()
            title = hm.group(1).strip().casefold()
            # Strip trailing markdown emphasis
            title = title.strip("*_ ")
            if title in _SECTION_HEADINGS:
                found_section = True
                in_section = True
                in_skip = False
            else:
                in_section = False
                in_skip = title in skip_headings or title.startswith("case:")
            continue
        if not line.strip() or _THEMATIC_BREAK_RE.match(line):
            # A break ends the item above as a blank line does: CommonMark
            # lets it interrupt a list item, so it is never its continuation.
            _close()
            continue
        bm = _BULLET_RE.match(line)
        if bm:
            indent = len(line) - len(line.lstrip(" \t"))
            if indent >= 2 and current is not None:
                # A nested bullet is a child of the request above.
                current["children"].append([bm.group(1).strip()])
                current["tail"] = "child"
                continue
            _close()
            current = {"lines": [bm.group(1).strip()], "children": [], "tail": "item",
                       "in_section": in_section, "in_skip": in_skip}
            continue
        if current is None:
            continue
        # A continuation line of the item or of its last child.
        cont = line.strip()
        if current["tail"] == "child" and current["children"]:
            current["children"][-1].append(cont)
        else:
            current["lines"].append(cont)
    _close()

    if found_section:
        return section_items
    return body_items


def parse_case_requests(markdown: str) -> list[str]:
    """The investigation request texts (see :func:`parse_case_request_items`)."""
    return [item["text"] for item in parse_case_request_items(markdown)]


# Atlas's own objective marker, the one the run prompt writes
# ("CASE_QUESTION: ..."): as a heading or a line, emphasis allowed.
_CASE_QUESTION_RE = re.compile(r"^\s{0,3}(?:#{1,6}\s+)?[*_]*CASE_QUESTION[*_]*\s*:[*_\s]*(.*)$")


def depth_hold(case_dir, task: dict[str, Any]) -> tuple[bool, str]:
    """(held, depth line) of a host-wide question (core.evidence_depth
    .task_depth): held while a host in its scope has a cheap or medium
    class that carries no depth (neither read nor left on a checked fact;
    a leave on the model's judgement does not lift it). Read live from the
    ledger; a check that cannot run holds nothing."""
    try:
        from core.evidence_depth import task_depth
        reached, line = task_depth(case_dir, task)
        return (not reached), line
    except Exception:  # noqa: BLE001
        return False, ""


def effective_status(case_dir, task: dict[str, Any], loaded: str = "") -> str:
    """The status a task with parts shows at every load: its parts' status
    (request_parts.derive_status), ``partial`` for an ``answered`` question
    depth_hold holds. A writer that compares a task's status to decide on a
    save compares this one, so a held question loaded ``partial`` is not
    saved, stamped and marked dirty on each read. ``loaded`` is the status
    the task loaded with, passed only when the caller has not changed its
    parts since: a derived status equal to it keeps the load's verdict
    without a second ledger read. With no case_dir it is derive_status."""
    from core.request_parts import derive_status
    status = derive_status(task)
    if case_dir and status == "answered" and status != loaded and depth_hold(case_dir, task)[0]:
        return "partial"
    return status


def case_question(markdown: str) -> str:
    """The brief's main question: the text after the first ``CASE_QUESTION:``
    marker, a heading's line or a paragraph's lines; "" for none."""
    lines = _strip_noncontent_markdown(markdown or "").splitlines()
    for i, line in enumerate(lines):
        m = _CASE_QUESTION_RE.match(line)
        if not m:
            continue
        text = [m.group(1)]
        if not _HEADING_RE.match(line):
            for nxt in lines[i + 1:]:
                if (not nxt.strip() or _HEADING_RE.match(nxt) or _BULLET_RE.match(nxt)
                        or _THEMATIC_BREAK_RE.match(nxt)):
                    break
                text.append(nxt.strip())
        return _strip_inline_emphasis(" ".join(text)).strip("*_ ")
    return ""


def brief_request_items(markdown: str) -> list[dict[str, Any]]:
    """What the brief asks, as tracked tasks take it: its requests, led by its
    main question when it states one that no request repeats. Beside
    requests the question is one obligation (``whole``: one part, its own
    text): the requests spell out what it asks, and a split of the summary
    would ask each of their things again. A brief whose only ask is its
    main question gets that one task, split like any request."""
    items = parse_case_request_items(markdown)
    q = case_question(markdown)
    if q and fingerprint_text(q) not in {fingerprint_text(i["text"]) for i in items}:
        items.insert(0, {"text": q, "children": [], "first_line": q, "whole": bool(items)})
    return items


def _next_task_id(store: dict[str, Any]) -> str:
    n = int(store.get("next_id") or 1)
    store["next_id"] = n + 1
    return f"task-{n:04d}"


def _make_task(store: dict[str, Any], text: str, *, status: str = "open") -> dict[str, Any]:
    now = _utcnow()
    status = normalize_task_status(status)
    return {
        "id": _next_task_id(store),
        "text": text.strip(),
        "status": status if status in TASK_STATUSES else "open",
        "related_claim_ids": [],
        "superseded_by": "",
        "created_at": now,
        "updated_at": now,
    }


def list_tasks(
    case_dir: str | os.PathLike,
    *,
    statuses: Optional[set[str] | frozenset[str]] = None,
) -> list[dict[str, Any]]:
    store = load_tasks(case_dir)
    tasks = list(store.get("tasks") or [])
    if statuses is not None:
        tasks = [t for t in tasks if t.get("status") in statuses]
    return tasks


def actionable_tasks(case_dir: str | os.PathLike) -> list[dict[str, Any]]:
    return list_tasks(case_dir, statuses=_ACTIONABLE)


def format_tasks_for_prompt(case_dir: str | os.PathLike, *, how: bool = True) -> str:
    """Compact open-work summary for system/user prompts: the actionable
    requests, then the answered ones whose answer rests below the answer
    floor (weakly_answered) under the header and how-to the objective
    carries. ``how`` false lists them under the header and its reason
    alone, for a session the analyst leads (a chat): the how-to is an
    instruction to work, and there the analyst says what is worked on."""
    every = list_tasks(case_dir)
    tasks = [t for t in every if t.get("status") in _ACTIONABLE]
    try:
        weak = weakly_answered(case_dir, every)
    except Exception:  # noqa: BLE001 - the task block stands without the note
        weak = []
    if not tasks and not weak:
        answered = [t for t in every if t.get("status") == "answered"]
        if not answered:
            return (
                "# Investigation Tasks\n\n"
                "(none yet — ensure CASE.md has an Investigation Requests section)\n"
            )
        return (
            "# Investigation Tasks\n\n"
            f"All inbox requests answered ({len(answered)}). "
            "Append new requests to CASE.md to continue.\n"
        )
    lines = ["# Investigation Tasks", ""]
    for t in tasks:
        lines.append(f"- [{t.get('status')}] **{t.get('id')}**: {t.get('text')}")
        from core.request_parts import open_parts, refuted_note
        pending = open_parts(t)
        if pending:
            # A part an answer was withdrawn from says so here too: this
            # block is what a later turn reads of an open part.
            said: dict[str, str] = {}
            lines.append("  open parts: " + "; ".join(
                f"{p['id']} {p['text']} ({p['type']}){refuted_note(p, said, how)}" for p in pending))
    if weak:
        lines.append(f"{WEAK_HEADER} ({WEAK_HOW if how else WEAK_WHY}):")
        for t, note in weak:
            lines.append(f"- [{t.get('status')}] **{t.get('id')}**: {t.get('text')} [{note}]")
    lines.append("")
    return "\n".join(lines)


# An answered request whose answer rests below the answer floor is named to
# every reader of "what is left to do" (the objective, the task block, the
# rerun brief) under one header and one how-to. Every exit the how-to names
# resolves through the claim graph, so it holds in a session whose trace
# does not hold the weak finding (a run after a finished run keeps the
# graph and the tasks and starts a new trace; record_finding's supersedes=
# resolves a claim an answer below the floor rests on through the graph,
# replace_weak_answer). A record that restates the
# weak finding at a stronger tier folds into its claim and returns the same
# id: nothing is left to replace, which is why the exits are conditional on
# a new id (claim.supersede with the node's own id withdraws it). Every
# exit re-binds the answered part; a new finding that restates the value
# the part prints keeps it (request_parts.assign's stored), so the note
# names that value and a confirmation never changes the answer. Whether a
# record confirms the answer is the model's to say, by the name: a record
# that names nothing replaces nothing.
WEAK_HEADER = "Answers to confirm or correct"
WEAK_WHY = f"each rests on a finding below {ANSWER_FLOOR}"
# A read that shows the answer wrong withdraws it (the one wording,
# core.claim_graph.withdraw_exit): supersede with a new id hands the weak
# finding's typed rows and question links to the belief that refutes it.
# The refuting record names nothing in supersedes=, and is linked to the
# part only when it states the right answer; when it states none, the part
# is limited. What confirms is said by method, not by artifact: a row
# confirms an answer through what it ties the value to.
def _replace_call(old_id: str, new_id: str) -> str:
    """The call that replaces a weak finding by a new one (the how-to's
    placeholders, or the ids a not-applied reply names)."""
    return f"claim.supersede(old_id={old_id}, new_id={new_id})"


def _link_call(task: str, parts: list[str], new_id: str) -> str:
    """The call that binds ``new_id`` to a request's parts beside what they
    are bound to (the how-to's placeholders, or the ids a reply names)."""
    return (f"misc.update_investigation_task({task}, parts={{"
            + ", ".join(f'"{p}": {{"claim_ids": ["{new_id}"]}}' for p in parts) + "})")


WEAK_HOW = (
    f"{WEAK_WHY}: read the evidence that settles it and record what "
    "it shows (a row that holds the value confirms the answer only when it ties the value to what the "
    "request asks about; one that ties it only to something else does not confirm it); "
    "when it confirms or sharpens the answer, name the weak finding in that record's "
    "supersedes=<id named>, which replaces it (the reply says replaced_weak_answer, or why not); a record "
    "made without the name replaces nothing: then replace the weak "
    f"finding with {_replace_call('<id named>', '<new id>')}, or link the new one to the part with "
    f"{_link_call('task_id', ['<part>'], '<new id>')}; when it shows the "
    f"answer wrong, record it without supersedes=, withdraw the weak finding with "
    f"{withdraw_exit('<id named>', '<new id>')} and link the new "
    "one to the part the same way when it states the right answer, or limit the part when it states none: "
    'parts={"<part>": {"limitation": {"basis": "examined", "reason": ..., "call_ids": [...]}}}; where a '
    "basis is named, that basis is the id to replace, never the conclusion; an answer no evidence "
    "settles stays as it is")
_WEAK_SHOWN = 3     # parts named per request; a host-wide request has one part per host


def weakly_answered(case_dir: str | os.PathLike,
                    tasks: list[dict[str, Any]] | None = None) -> list[tuple[dict[str, Any], str]]:
    """The answered requests whose answer rests below the answer floor
    (request_parts.weak_answers), each with a note: per part the value it
    prints (when it prints one: the answer to confirm), the belief it is
    bound to, that belief's tier and, for a conclusion a basis bounds,
    the basis that sets the tier (the id to replace). The note names the
    first parts and counts the rest. Read live: a tier bound moves on every
    load of the graph, so nothing of it is stored."""
    tasks = [t for t in (list_tasks(case_dir) if tasks is None else tasks) if t.get("status") == "answered"]
    if not tasks:
        return []
    from core.request_parts import weak_answers
    nodes, hosts = _graph_nodes(case_dir), _known_hosts(case_dir)
    out = []
    for t in tasks:
        weak = weak_answers(t, nodes, known_hosts=hosts)
        if not weak:
            continue
        printed = {str(p.get("id")): str(p.get("value") or "") for p in t.get("parts") or [] if isinstance(p, dict)}
        named = []
        for pid, n in weak[:_WEAK_SHOWN]:
            by = str((n.get("tier_bound") or {}).get("by") or "")
            named.append(" ".join(x for x in (pid, printed.get(pid, "")) if x) + (" " if pid else "")
                         + f"by {n.get('id')} ({n.get('confidence')}"
                         + (f", set by its basis {by}" if by and by != "review" else "") + ")")
        more = len(weak) - _WEAK_SHOWN
        out.append((t, ", ".join(named) + (f" and {more} more part{'' if more == 1 else 's'}" if more > 0 else "")))
    return out


def weak_answer_block(case_dir: str | os.PathLike) -> str:
    """What an objective carries after its questions and its work: the
    answered requests to confirm or correct, "" for none. Added to the
    objective, never in place of it; a reader of the questions alone cuts
    it off at the header (strip_weak_block). A note that cannot be read
    costs no caller its objective: "" then."""
    try:
        rows = weakly_answered(case_dir)
    except Exception:  # noqa: BLE001 - the objective stands without the note
        return ""
    if not rows:
        return ""
    return (f"\n{WEAK_HEADER} ({WEAK_HOW}):\n"
            + "\n".join(f"- {t.get('id')}: {t.get('text')} [{note}]" for t, note in rows))


def strip_weak_block(objective: str) -> str:
    """An objective without the answers to confirm that follow its
    questions: cut at the header where it starts a line, whatever the
    punctuation of the request before it. For a reader of the questions
    themselves (the free-question gate, the run's reviewer)."""
    return re.split(r"(?m)^[ \t]*" + re.escape(WEAK_HEADER + " ("), objective or "", maxsplit=1)[0].strip()


def weak_bases(case_dir: str | os.PathLike, nodes: dict[str, dict] | None = None,
               tasks: list[dict[str, Any]] | None = None) -> dict[str, list[tuple[dict, dict]]]:
    """The claims answers below ANSWER_FLOOR rest on, each with its
    (task, part) pairs: the claim an answered part is bound to when every
    belief it is bound to is below the floor, or, for a bound conclusion,
    the basis that sets its tier (tier_bound.by). A part counts though a
    linked belief already carries its value (weakly_answered lists it no
    longer): the part still rests on the weak claim. The ids
    record_finding's supersedes= replaces by name (replace_weak_answer)."""
    from core.conclusion_door import TIER_RANK
    from core.request_parts import _current, _tier
    floor, gone = TIER_RANK[ANSWER_FLOOR], ("superseded", "withdrawn", "dropped")
    nodes = _graph_nodes(case_dir) if nodes is None else nodes
    out: dict[str, list[tuple[dict, dict]]] = {}
    for t in list_tasks(case_dir) if tasks is None else tasks:
        if t.get("status") != "answered":
            continue
        for part in t.get("parts") or []:
            if not isinstance(part, dict) or part.get("status") != "answered" or part.get("kind") == "umbrella":
                continue
            bound_all = _current(nodes, part.get("claim_ids") or [])
            if not bound_all or any(_tier(n) >= floor for n in bound_all):
                continue
            bound = bound_all[0]
            by = str((bound.get("tier_bound") or {}).get("by") or "")
            old_id = by if bound.get("kind") == "conclusion" and by and by != "review" else str(bound.get("id"))
            old = nodes.get(old_id)
            if isinstance(old, dict) and old.get("kind") == "claim" and str(old.get("status") or "") not in gone \
                    and _tier(old) < floor:
                out.setdefault(old_id, []).append((t, part))
    return out


def replace_weak_answer(case_dir: str | os.PathLike, new_id: str, old_id: str) -> tuple[bool, str]:
    """record_finding's supersedes= named ``old_id``, a claim an answer
    below ANSWER_FLOOR rests on (weak_bases), on the record that minted
    ``new_id``: the record replaces it (claim_graph.supersede, which moves
    the parts) when it is that answer confirmed. The model's name says so;
    the structure checks the name: ``new_id`` is at or above the floor, the
    old claim states the value a part prints and the new one restates it
    for that part (request_parts._states, _restates), the two meet by host
    (claim_graph._hosts_meet), the new one names every hard identifier the
    old one names, and every part the old one answers keeps its answer and
    value when carried (_carry_changes). A record that names nothing replaces
    nothing: one that shows the answer wrong withdraws the weak claim
    (withdraw_exit), so nothing it carried passes to it. Returns whether
    it was replaced and the reply line: the replacement, or why the name
    was not applied with the exit that fits that reason ("" for a record
    that folded into ``old_id`` itself)."""
    from core.claim_graph import _hosts_meet, supersede, withdraw_exit
    from core.conclusion_door import TIER_RANK
    from core.request_parts import _restates, _states, _tier
    new_id, old_id = str(new_id), str(old_id)
    if new_id == old_id:
        return True, ""
    nodes, tasks, hosts = _graph_nodes(case_dir), list_tasks(case_dir), _known_hosts(case_dir)
    new, old = nodes.get(new_id) or {}, nodes.get(old_id) or {}
    tier = str(new.get("confidence") or "")
    stands = f"supersedes={old_id} not applied, {old_id} stands: "
    if old.get("status") == "superseded" and str(old.get("superseded_by") or "") == new_id:
        # Replaced already by the record in the named finding's own words
        # (supersedes_entry): the parts it moved, or the conclusions it bases.
        answers = [f"{t.get('id')} {p.get('id')} {p.get('value') or ''}".strip()
                   for t in tasks for p in t.get("parts") or []
                   if isinstance(p, dict) and any(c == new_id or new_id in ((nodes.get(c) or {}).get("basis_ids") or [])
                                                  for c in p.get("claim_ids") or [])]
    else:
        # Each reason names the exit that fits it, never an identifier to add.
        pairs = weak_bases(case_dir, nodes, tasks).get(old_id) or []
        confirmed = [(t, p) for t, p in pairs
                     if p.get("value") and _states(old, p, str(p.get("value")), hosts)
                     and _restates(p, str(t.get("text") or ""), new, str(p.get("value")), hosts)]
        answers = [f"{t.get('id')} {p.get('id')} {p.get('value')}" for t, p in confirmed]
        named = ", ".join(f"{t.get('id')} {p.get('id')} {p.get('value') or ''}".strip() for t, p in pairs)
        missing = ", ".join(_anchors_missing(str(old.get("statement") or ""), str(new.get("statement") or "")))
        if _tier(new) < TIER_RANK[ANSWER_FLOOR]:
            why = f"{new_id} is {tier}, below {ANSWER_FLOOR}"
        elif not pairs:
            why = f"no answer below {ANSWER_FLOOR} rests on it"
        elif not confirmed:
            why = (f"{new_id} does not state the answer {named} as {old_id} does; when {new_id} shows that "
                   f"answer wrong, withdraw {old_id} with {withdraw_exit(old_id, new_id)}")
        elif not _hosts_meet(new, old, hosts):
            why = f"{new_id} and {old_id} are not on the same host"
        elif missing:
            why = (f"{old_id} names {missing}, which {new_id} does not; replace {old_id} with "
                   f"{_replace_call(old_id, new_id)} only when the evidence shows {missing} wrong or "
                   f"{new_id} states it too")
        elif changed := _carry_changes(tasks, old_id, new_id, nodes, hosts):
            links: dict[str, list[str]] = {}
            for t, p in confirmed:
                links.setdefault(str(t.get("id")), []).append(str(p.get("id")))
            why = (f"carried to {new_id}, the answer{'s' if len(changed) > 1 else ''} {', '.join(changed)} "
                   f"{old_id} gives would change; link {new_id} to the part it confirms with "
                   + " and ".join(_link_call(f'task_id="{tid}"', pids, new_id) for tid, pids in links.items()))
        else:
            why = ""
        if why:
            return False, stands + why + "; record nothing the evidence does not show"
        r = supersede(case_dir, old_id, new_id,
                      reason=f"confirmed by {new_id} at {tier} (supersedes=): " + "; ".join(answers))
        if not r.get("success"):
            return False, stands + str(r.get("error") or "the supersede failed")
    still = {str(t.get("id")) for t, _n in weakly_answered(case_dir)}
    return True, (f"{old_id} ({old.get('confidence')}) replaced by {new_id}, which states the answer "
                  f"{', '.join(answers)} at {tier}; "
                  + (f"it still rests below {ANSWER_FLOOR}" if any(a.split()[0] in still for a in answers)
                     else "settled, no further call for it"))


def _anchors_missing(old: str, new: str) -> list[str]:
    """The hard identifiers the statement ``old`` names that ``new`` does
    not (claim_graph.statement_anchor_kinds), read across two statements:
    an ISO time is compared with a space between date and clock, and a
    minute time is named by a second time that starts with it (a record
    that cites a row gives the row's seconds). claim_graph drops the minute
    under a second time only within one statement."""
    from core.claim_graph import statement_anchor_kinds

    def kinds(text: str) -> set[tuple[str, str]]:
        return {(k, re.sub(r"^(\d{4}-\d{2}-\d{2})t", r"\1 ", v) if k.startswith("time") else v)
                for k, v in statement_anchor_kinds(text)}
    new_kinds = kinds(new)
    seconds = [v for k, v in new_kinds if k == "time_s"]
    return sorted({v for k, v in kinds(old) - new_kinds
                   if not (k == "time_m" and any(s.startswith(v) for s in seconds))})


def _carry_changes(tasks: list[dict[str, Any]], old_id: str, new_id: str, nodes: dict[str, dict],
                   hosts: list[str]) -> list[str]:
    """The answers ``old_id`` gives ("<task> <part> <value>") whose status
    or value request_parts.carry would change when it moves them to
    ``new_id``: read on copies, so a replacement that would reopen or
    change any answer is not made, and the reply names those."""
    import copy
    from core.request_parts import carry
    out: list[str] = []
    for t in tasks:
        held = {str(p.get("id")): (p.get("status"), str(p.get("value") or ""))
                for p in t.get("parts") or [] if isinstance(p, dict) and old_id in (p.get("claim_ids") or [])}
        if not held:
            continue
        probe = copy.deepcopy(t)
        carry(probe, old_id, new_id, nodes, known_hosts=hosts)
        after = {str(p.get("id")): (p.get("status"), str(p.get("value") or ""))
                 for p in probe.get("parts") or [] if isinstance(p, dict) and str(p.get("id")) in held}
        out += [f"{t.get('id')} {pid} {v}".strip() for pid, (_s, v) in held.items() if after.get(pid) != (_s, v)]
    return out


def objectives_from_tasks(case_dir: str | os.PathLike) -> str:
    """Build a CASE_QUESTION-style string from actionable tasks."""
    tasks = actionable_tasks(case_dir)
    if not tasks:
        return ""
    if len(tasks) == 1:
        return str(tasks[0].get("text") or "").strip()
    parts = [f"{t.get('id')}: {t.get('text')}" for t in tasks]
    return "Investigate the following open requests:\n- " + "\n- ".join(parts)


def _disk_access_blocks_missing_evidence(
    case_dir: str | os.PathLike,
    task_text: str,
) -> Optional[str]:
    """Refuse blocked_missing_evidence when disk media is already staged.

    A disk task marked blocked after export, while analysis/*.raw sits
    registered on mount_plan and TSK never ran, is an access-stage failure,
    not missing evidence.

    Authority: ``core.evidence_access`` (mount_plan + links), not ad-hoc checks.
    """
    try:
        from core.evidence_access import refuse_blocked_missing_evidence
        return refuse_blocked_missing_evidence(case_dir, task_text)
    except Exception:
        return None


@_locked
def repair_tasks_against_access(
    case_dir: str | os.PathLike,
    *,
    persist: bool = True,
) -> dict[str, Any]:
    """Reopen tasks wrongly parked as blocked_missing_evidence while media staged."""
    try:
        from core.evidence_access import refuse_blocked_missing_evidence
    except Exception:
        return {"success": True, "repaired": []}
    store = load_tasks(case_dir)
    repaired: list[str] = []
    now = _utcnow()
    for t in store.get("tasks") or []:
        if t.get("status") != "blocked_missing_evidence":
            continue
        refuse = refuse_blocked_missing_evidence(
            case_dir, str(t.get("text") or ""),
        )
        if refuse:
            t["status"] = "in_progress"
            t["updated_at"] = now
            t["note"] = (
                "auto-repaired: blocked_missing_evidence contradicted "
                "access stage (media staged/planned)"
            )
            repaired.append(str(t.get("id")))
    if persist and repaired:
        save_tasks(case_dir, store)
    return {"success": True, "repaired": repaired}


# A reading (the system baseline) states a fact as well as a claim does.
_SUPPORT_KINDS = frozenset({"claim", "conclusion", "observation"})
_GONE = frozenset({"superseded", "withdrawn", "dropped"})


def active_support(case_dir: str | os.PathLike,
                   claim_ids: list[str] | None) -> list[str]:
    """The subset of ``claim_ids`` that are current beliefs in the graph."""
    ids = [str(c) for c in (claim_ids or []) if c]
    if not ids:
        return []
    try:
        from core.claim_graph import load_graph
        nodes = load_graph(case_dir).get("nodes") or {}
    except Exception:  # noqa: BLE001
        return []
    return [c for c in ids
            if isinstance(nodes.get(c), dict)
            and nodes[c].get("kind") in _SUPPORT_KINDS
            and nodes[c].get("status") not in _GONE]


def answers_resting_only_on(case_dir: str | os.PathLike, claim_id: str) -> list[str]:
    """The answered or partial tasks whose answer rests on ``claim_id`` and
    on no other current belief: the questions a withdrawal of it reopens
    (repair_unsupported_answers)."""
    if not claim_id or not tasks_path(case_dir).is_file():
        return []
    out = []
    for t in load_tasks(case_dir).get("tasks") or []:
        if isinstance(t, dict) and t.get("status") in ("answered", "partial"):
            ids = _support_ids(t)
            if claim_id in ids and not active_support(case_dir, [c for c in ids if c != claim_id]):
                out.append(str(t.get("id")))
    return out


def _support_ids(task: dict[str, Any], related: list[str] | None = None,
                 parts: dict[str, Any] | None = None) -> list[str]:
    """The belief ids a task's answer may rest on: its related ids (the
    list a call passes, an empty one too, which unlinks; the stored ones
    when the call passes none), the beliefs its answered parts
    hold and, for a task with parts, the beliefs a call names for a part
    (each is tested for its part when the parts are read; a task without
    parts reads no ``parts``). One definition for the close and the
    close-out, so the tool refuses no state it stored as supported."""
    own = [p for p in task.get("parts") or [] if isinstance(p, dict)]
    ids: list[Any] = list(related if related is not None else task.get("related_claim_ids") or [])
    ids += [c for p in own if p.get("status") == "answered" for c in p.get("claim_ids") or []]
    for spec in (parts or {}).values() if own else ():
        named = spec.get("claim_ids") if isinstance(spec, dict) else None
        ids += [named] if isinstance(named, str) else named if isinstance(named, list) else []
    return [str(c) for c in ids if c]


def answer_candidates(case_dir: str | os.PathLike, *, limit: int = 8,
                      parts: list[dict[str, Any]] | None = None) -> list[str]:
    """Current beliefs an answer could rest on, strongest first — offered
    back to the model when it tries to close a question without any. With
    the open ``parts``, the beliefs that carry a value one of them asks
    for come first (a baseline reading that states the operating system,
    for a part that asks for it), then conclusions, claims and readings."""
    try:
        from core.claim_graph import load_graph
        nodes = load_graph(case_dir).get("nodes") or {}
    except Exception:  # noqa: BLE001
        return []
    rank = {"CONFIRMED": 3, "LIKELY": 2, "SUSPECTED": 1}
    rows = [n for n in nodes.values()
            if isinstance(n, dict) and n.get("kind") in _SUPPORT_KINDS
            and n.get("status") not in _GONE]

    def answers_a_part(n: dict[str, Any]) -> bool:
        if not parts:
            return False
        try:
            from core.answer_values import VALUE_TYPES, bind
        except Exception:  # noqa: BLE001
            return False
        statement = str(n.get("statement") or "")
        for part in parts:
            typ = str(part.get("type") or "")
            # A belief the binder reads the part's value from, or one whose
            # clause carries the part's words and ties them to no single
            # value (the binder abstained and named them): the answer is in
            # both.
            unbound: list[str] = []
            if typ in VALUE_TYPES and (bind(str(part.get("text") or ""), typ, statement,
                                            candidates=unbound)[0] or unbound):
                return True
        return False

    # Conclusions first, then claims, then readings: a baseline's CONFIRMED
    # observations must not push the analyst's own beliefs off the list.
    order = {"conclusion": 0, "claim": 1, "observation": 2}
    rows.sort(key=lambda n: (not answers_a_part(n),
                             order.get(str(n.get("kind")), 3),
                             -rank.get(str(n.get("confidence")).upper(), 0)))
    return [f"{n.get('id')} [{n.get('confidence')}] "
            f"{str(n.get('statement') or '')[:120]}" for n in rows[:limit]]


def _computer_hosts(case_dir) -> list[str]:
    """The hosts the per-host standard parts apply to, from the evidence
    links (.atlas/evidence_links.json): the labels of the operator's rows
    whose evidence is a computer's own record (kind disk, memory, live, or
    evtx: a Windows event log is its computer's), then every derived label
    (the layout's machines, written only when the operator's table names no
    host), in order, each once. A pcap, tabular, file, other or email row
    is estate-level evidence and names no host of its own. An evtx row
    whose path is a .evtx file labelled by that file's stem names none
    either: Windows names an event log file after its channel (vendor
    knowledge), so the stem label of a loose export (Security.evtx as
    "Security") is a channel, as derive_hosts takes no loose file but a
    disk image as a machine. The rule reads only a path ending in .evtx: a
    folder of event logs (evidence/CORP-WS01, with or without a trailing
    slash) keeps its label as a host. Its limit: a loose CORP-WS01.evtx
    labelled CORP-WS01 is not taken; a host folder or a label other than
    the stem names it. Empty when the links are unreadable."""
    try:
        from core.evidence_links import load_evidence_links
        data = load_evidence_links(case_dir)
    except Exception:  # noqa: BLE001
        return []

    def _stem(path: Any) -> str:
        # The stem of an event log file only; a folder's name is no channel.
        p = PurePosixPath(str(path or "").replace("\\", "/"))
        return p.stem.casefold() if p.suffix.casefold() == ".evtx" else ""

    rows = [e for e in data.get("entries") or [] if isinstance(e, dict)
            and str(e.get("kind") or "") in ("disk", "memory", "live", "evtx")
            and not (e.get("kind") == "evtx" and str(e.get("label") or "").strip().casefold() == _stem(e.get("path")))]
    rows += [r for r in data.get("derived") or [] if isinstance(r, dict)]
    return list(dict.fromkeys(h for h in (str(r.get("label") or "").strip() for r in rows) if h))


def _graph_nodes(case_dir) -> dict[str, dict]:
    try:
        from core.claim_graph import load_graph
        return dict(load_graph(case_dir).get("nodes") or {})
    except Exception:  # noqa: BLE001
        return {}


def _known_hosts(case_dir) -> list[str]:
    try:
        from core.forensic_citation import known_case_hosts
        return list(known_case_hosts(case_dir))
    except Exception:  # noqa: BLE001
        return []


# The shape ``parts`` takes, shown whole wherever the model is told how to
# close or limit a part: a JSON object, never a string.
PARTS_EXAMPLE = ('{"p2": {"claim_ids": ["C0012"]}, "p3": {"limitation": {"basis": "examined", '
                 '"reason": "<what was read and what it held>", "call_ids": [412]}}}')
PARTS_HOW = ("pass parts as a JSON object, for example " + PARTS_EXAMPLE + ": claim_ids links the "
             "belief that answers a part; limitation records why the evidence cannot answer it, with "
             "basis source_absent (the source is not in the evidence), examined (it was read and holds "
             "no answer; cite the read), unreadable (the read failed; cite it) or out_of_scope (the "
             "brief excludes it)")


def nothing_saved(payload: dict[str, Any], parts: Any = None, related: Any = None) -> dict[str, Any]:
    """A refusal that saved nothing of a call carrying parts or links says
    so, because a refusal after the parts are read keeps what held."""
    if parts or related:
        payload["error"] = (str(payload.get("error") or "").rstrip().rstrip(".")
                            + ". Nothing of this call was saved"
                            + (", its parts included" if parts else "") + ".")
    return payload


# The evidence folder's listing: no probe for coverage (it examines no file,
# core.coverage_ledger.NON_PROBE_TOOLS), but it shows what a folder holds,
# which is what shows a source is not there. Routing, not analysis.
_FOLDER_LISTING = "misc_list_evidence_dir"


def _canon_host(links: dict) -> Any:
    """A host label as the Evidence Links resolve it (an alias as its host),
    casefolded; one links read for a pass over many labels."""
    aliases = {str(k).casefold(): str(v) for k, v in (links.get("aliases") or {}).items()}
    return lambda h: aliases.get(str(h or "").strip().casefold(), str(h or "").strip()).casefold()


def _host_evidence(case_dir, hosts: list[str], media: Optional[list]) -> list[tuple[str, str, str, bool]]:
    """The hosts of ``hosts`` (aliases resolved, each once) that the
    Evidence Links give evidence still in the case, as (host casefolded,
    label, the path to name, image): the host's own medium of the access
    plan when it has one (``media`` as media_hosts gives it), else the
    first linked path that exists (the operator's rows less alias and
    principal rows, then the layout's)."""
    from core.evidence_links import load_evidence_links, resolve_host_label
    root = Path(case_dir)
    links = load_evidence_links(case_dir)
    canon = _canon_host(links)
    rows = [r for r in list(links.get("entries") or []) + list(links.get("derived") or [])
            if r.get("kind") not in ("alias", "principal") and r.get("label") and r.get("path")]
    out, seen = [], set()
    for h in hosts:
        cf = canon(h)
        if not cf or cf in seen:
            continue
        seen.add(cf)
        label = resolve_host_label(case_dir, str(h).strip()) or str(h).strip()
        imgs = [str(m.get("path")) for m in media or [] if m.get("file_exists") and m.get("path")
                and canon(m.get("link_host")) == cf]
        paths = [str(r["path"]) for r in rows if canon(r["label"]) == cf
                 and (root / str(r["path"]) if not os.path.isabs(str(r["path"])) else Path(str(r["path"]))).exists()]
        if imgs or paths:
            name = imgs[0] if imgs else paths[0]
            if os.path.isabs(name):
                try:
                    name = Path(name).resolve().relative_to(root.resolve()).as_posix()
                except (ValueError, OSError):
                    pass
            out.append((cf, label, name, bool(imgs)))
    return out


def _host_looks(case_dir, entries: Optional[list] = None) -> tuple[dict[str, int], dict[str, tuple[int, str]]]:
    """Which hosts an analyst call looked into: {host casefolded: the first
    such call's id}; and for the hosts none looked into, the first analyst
    call that only opened or identified their evidence: {host: (call id,
    tool as the tool list spells it)}.

    An analyst call is one the model made and that ran: a tool call that is
    no entry in the analyst's own words, no intake read (``intake``) and no
    lane's or loop's pass (``source``), that names its tool (a bare program
    is a call Atlas made itself, as the contents index's own listing), taken
    as the read rule takes it (a background job by its outcome) and
    successful (a path lookup that answered its component is not there
    included). It looks when its tool lists files in or reads the content
    of what it names (core.coverage_ledger.is_probe_tool, or the evidence
    folder's listing); any other (a partition table, a stat, a container's
    metadata) only opened or identified it. It reaches a host when it named
    evidence the Evidence Links give that host (core.provenance
    .call_provenance: the folder, the image, its mount, a copy by its
    producer chain); a call pointed at a folder above the host's evidence
    reaches none. ``entries`` are the trace's tool calls, read from the
    case's trace when not given."""
    from core.coverage_ledger import _entry_tool, is_probe_tool, resolved_entry
    from core.evidence_links import load_evidence_links
    from core.forensic_citation import own_words_entry
    from core.provenance import call_provenance
    if entries is None:
        from core.execution_log import trace_tool_calls
        entries = trace_tool_calls(case_dir) or []
    canon = _canon_host(load_evidence_links(case_dir))
    looks: dict[str, int] = {}
    opens: dict[str, tuple[int, str]] = {}
    jobs: dict = {}
    for e in entries:
        if e.get("type") != "tool_call" or own_words_entry(e) or e.get("intake") or e.get("source"):
            continue
        e = resolved_entry(case_dir, e, jobs)
        tool = _entry_tool(e) if e is not None else ""
        # A path lookup whose component is not there answered (the tool's
        # path_not_found gate, as core.middleware records it): it listed the
        # folder the source would be in.
        if not tool or (e.get("success") is not True
                        and not str(e.get("stderr") or "").startswith("[path_not_found]")):
            continue
        try:
            reached = {canon(h) for h in call_provenance(e, case_dir)["hosts"]}
        except Exception:  # noqa: BLE001 - a call whose inputs cannot be placed reaches no host
            continue
        look = is_probe_tool(tool) or tool == _FOLDER_LISTING
        for h in reached:
            if look:
                looks.setdefault(h, e.get("call_id"))
            else:
                opens.setdefault(h, (e.get("call_id"), tool))
    return looks, opens


def _part_hosts(case_dir, part: dict[str, Any], reason: str) -> tuple[list[str], bool]:
    """The hosts a part is about, and whether they are its own: its host
    field or hosts list; else the case hosts (an alias as written) its own
    words or the limit's reason name. A part split from the brief's
    questions carries no host field, so its words are what place it."""
    hosts = [str(h).strip() for h in [part.get("host"), *(part.get("hosts") or [])] if str(h or "").strip()]
    if hosts:
        return hosts, True
    from core.evidence_links import load_evidence_links
    from core.forensic_citation import host_mentioned, known_case_hosts
    words = f"{part.get('text') or ''}\n{reason}"
    names = dict.fromkeys([*known_case_hosts(case_dir), *(load_evidence_links(case_dir).get("aliases") or {})])
    return [h for h in names if host_mentioned(h, words)], False


def _unlooked_refusal(case_dir, hosts: list[str], media: Optional[list], memo: Optional[dict],
                      entries: Optional[list]) -> Optional[str]:
    """Why no source can be called absent on ``hosts`` yet: evidence the
    links give one of them is in the case and no analyst call looked into
    it (_host_looks), so what it holds is unknown. ``memo`` keeps the
    looks for a pass over many parts (filled on first need)."""
    held = _host_evidence(case_dir, hosts, media)
    if not held:
        return None
    if memo is not None and "looks" in memo:
        looks, opens = memo["looks"], memo["opens"]
    else:
        looks, opens = _host_looks(case_dir, entries)
        if memo is not None:
            memo.update(looks=looks, opens=opens)
    unlooked = [(label, path, image, opens.get(cf)) for cf, label, path, image in held if cf not in looks]
    if not unlooked:
        return None
    label, path, image, opened = unlooked[0]
    if opened:
        head = (f"'{path}' ({label}'s evidence) was only opened or identified (call {opened[0]}, {opened[1]}); "
                "no analyst call listed or read a file in it")
    else:
        head = (f"'{path}' ({label}'s evidence) is in this case and no successful analyst call named '{path}' or a "
                "file in it")
    rest = [f"'{p}' ({h})" for h, p, _i, _o in unlooked[1:]]
    more = (f" The same holds for {len(rest)} more host{'s' if len(rest) > 1 else ''} of the part: "
            + ", ".join(rest[:3]) + (", ..." if len(rest) > 3 else "") + ".") if rest else ""
    how = (" (tsk_fls over its directory)" if image
           else " (misc_list_evidence_dir over the folder)" if (Path(case_dir) / path).is_dir() else "")
    return (head + " (Atlas's intake listing and a call pointed at a folder above it are not looks), so what it "
            "holds is unknown and no source can be called absent from it." + more
            + f" Look for the source in it{how} or read a file of it; if the source is not there, limit the part as "
            "source_absent; if a read of it holds no answer, limit it as examined citing that read; if it does "
            "not open or parse, limit it as unreadable citing the failed call; until then leave the part open.")


def _off_host_refusal(case_dir, part: dict[str, Any], reason: str, cited: list[tuple[int, dict]],
                      basis: str) -> Optional[str]:
    """Why the calls ``cited`` (call id, entry: the ones that read, or
    failed to read, the source) limit no part about a host whose evidence
    the links hold: none of them reached that host's evidence. A part's own
    hosts must each be reached; a part with no host is about the hosts its
    words and the reason name (_part_hosts), and one of them must be (they
    name other hosts as values: no logon from one host on another's log).
    Reach is the call's hosts (core.provenance.call_provenance) and, for a
    call over a multi-host export or a copy, the hosts the contents index
    says its rows came from (hosts_covered): the limit states what the read
    held."""
    from core.evidence_links import load_evidence_links
    hosts, own = _part_hosts(case_dir, part, reason)
    held = _host_evidence(case_dir, hosts, None)
    if not held:
        return None
    canon = _canon_host(load_evidence_links(case_dir))
    reached: dict[str, str] = {}
    for cid, ent in cited:
        found: list[str] = []
        try:
            from core.provenance import call_provenance
            found += list(call_provenance(ent, case_dir)["hosts"])
        except Exception:  # noqa: BLE001
            pass
        try:
            from core.contents_index import hosts_covered, index_on
            if index_on():
                found += hosts_covered(case_dir, cid, ent)
        except Exception:  # noqa: BLE001
            pass
        for h in found:
            reached.setdefault(canon(h), str(h))
    missing = [x for x in held if x[0] not in reached]
    if not missing or (not own and len(missing) < len(held)):
        return None
    _cf, label, path, _image = missing[0]
    ids = [cid for cid, _e in cited]
    calls = f"call{'s' if len(ids) > 1 else ''} {', '.join(map(str, ids))}"
    who = f"part {part['id']}" if part.get("id") else "the part"
    act = "read" if basis == "examined" else "failed to read"
    way = f" Cite the call that {act} {label}'s evidence, or read it first."
    if not reached:
        # A call over a folder above the host's evidence (a grep over
        # evidence/) or over no linked evidence is placed on no host.
        return (f"{who} is about {label}, and the cited {calls} {'were' if len(ids) > 1 else 'was'} pointed at a "
                f"folder above {label}'s evidence ('{path}') or named none of it, so "
                f"{'they are' if len(ids) > 1 else 'it is'} placed on no host." + way)
    return (f"{who} is about {label}, and the cited {calls} reached {', '.join(sorted(reached.values()))}'s "
            f"evidence, not {label}'s ('{path}'): a read of another host's evidence limits no part of this one."
            + way)


def _limitation_refusal(case_dir, part: dict[str, Any], basis: str, reason: str,
                        call_ids: list, *, known: Optional[dict] = None, by_call: Optional[dict] = None,
                        attempts: Optional[list] = None, media: Optional[list] = None,
                        entries: Optional[list] = None, looks: Optional[dict] = None) -> Optional[str]:
    """Why a limitation cannot be recorded: a basis outside the set, a reason
    too short to state anything, an absent source the case holds or whose
    image no call opened (or none could open), or on a host whose linked
    evidence no analyst call looked into (_unlooked_refusal), an
    examination without a successful read of the source, an unreadable
    source without a failed read (or whose image's filesystem a call read
    all the same), either one resting on calls that reached another host's
    evidence (_off_host_refusal), or an exclusion the brief does not make.

    The keywords are what a pass over many limitations loads once
    (recheck_limitations): ``known`` the case's known artefacts, ``by_call``
    the trace by call id (the live log's index when not given), ``entries``
    the trace's tool calls and ``attempts`` its read attempts
    (core.coverage_ledger._read_attempts; both read from the case's trace
    when ``attempts`` is not given), ``media`` the access plan's media with
    their hosts (core.evidence_access.media_hosts), ``looks`` a dict the
    pass keeps, which the door fills with _host_looks on first need."""
    from core.request_parts import LIMITATION_BASES
    if basis not in LIMITATION_BASES:
        return f"limitation basis must be one of {', '.join(LIMITATION_BASES)}, not {basis!r}"
    reason = str(reason or "").strip()
    if len(reason) < 20:
        return "a limitation needs a reason of at least 20 characters naming the source and what was done"
    try:
        from core.entities import artifact_tokens
        tokens = {t.lower() for t in artifact_tokens(reason)}
    except Exception:  # noqa: BLE001
        tokens = set()
    named = set(tokens)
    # A word in capitals names a source only when the case knows an
    # artefact by that name (a hive, a journal): an acronym or a binary's
    # name written in capitals is a word of the reason, never a source the
    # cited calls must name.
    caps = {w.lower().strip("'\"`,.;:()") for w in reason.split()
            if re.match(r"^\$?[A-Za-z][\w.$-]{2,}$", w.strip("'\"`,.;:()")) and w.strip("'\"`,.;:()").upper() == w.strip("'\"`,.;:()")}
    # Every capitals word names a source for source_absent (the index is
    # searched for it, which guards against a false absence); where the
    # cited calls must name the source (examined, unreadable) only the
    # ones the case knows as artefacts do.
    named |= caps
    if caps and basis in ("examined", "unreadable"):
        try:
            from core.artifact_value import known_artifacts
            known_names = set()
            for v in (known_artifacts(case_dir) if known is None else known).values():
                n = str(v.get("name") or "").lower()
                known_names |= {n, n.rsplit(".", 1)[0]}
        except Exception:  # noqa: BLE001
            known_names = set()
        named -= (caps - known_names) - tokens
    if basis == "source_absent":
        if known is None:
            try:
                from core.artifact_value import known_artifacts
                known = known_artifacts(case_dir)
            except Exception:  # noqa: BLE001
                known = {}
        hits = [v for v in known.values()
                if str(v.get("name") or "").lower() in named
                or str(v.get("name") or "").lower().rsplit(".", 1)[0] in named]
        try:
            from core.contents_index import find_by_names, index_on
            scoped = index_on()
        except Exception:  # noqa: BLE001
            scoped = False
        # The source is absent on the host the part names: its host field or
        # hosts list, else the case hosts its reason names.
        from core.forensic_citation import host_mentioned, known_case_hosts
        case_hosts = list(dict.fromkeys(known_case_hosts(case_dir)))
        hosts = [str(h).strip() for h in [part.get("host"), *(part.get("hosts") or [])] if str(h or "").strip()]
        own_hosts = bool(hosts)
        if not hosts:
            hosts = [h for h in case_hosts if host_mentioned(h, reason)]
        if scoped:
            # The index answers below the value threshold too. A host label
            # written in capitals is the place, not the source (an image
            # file is often named after its host).
            named -= {h.casefold() for h in case_hosts}
            hits = [v for v in hits if str(v.get("name") or "").lower() in named
                    or str(v.get("name") or "").lower().rsplit(".", 1)[0] in named]
            hits += [{"name": r["name"], "host": r["host"] or "", "lpath": r["path"]}
                     for r in find_by_names(case_dir, named, hosts=hosts or None)]
            if hosts:
                want = {h.casefold() for h in hosts}
                hits = [v for v in hits if not str(v.get("host") or "") or str(v["host"]).casefold() in want]
            elif len(case_hosts) >= 2 and hits:
                holders = sorted({str(v.get("host") or "") for v in hits} - {""})
                if holders:
                    return (f"'{hits[0].get('lpath') or hits[0].get('name')}' is present in this case on "
                            f"{', '.join(holders[:8])}" + (f" and {len(holders) - 8} more" if len(holders) > 8 else "")
                            + "; say which host the part means (host in the reason or the part) and "
                            "limit it there, or examine the source")
        # An evidence medium the reason names (an image, a container) is the
        # place the source was looked for, as a host label is, never the
        # source: "not in <image>" after a listing of it is the absence the
        # refusal below asks for. Whether the medium can hold an absence is
        # its open state's question (refuse_absent_from_unopened), not its
        # presence. A file inside an image (an index row, lpath) stays a hit; a
        # case file is the medium by its path, or by its name when the
        # sighting gives none (a file of the evidence folder).
        try:
            from core.evidence_access import media_hosts
            media = media_hosts(case_dir) if media is None else media
            places = {os.path.realpath(p if os.path.isabs(p) else os.path.join(str(case_dir), p))
                      for p in (str(m.get("path") or "") for m in media) if p}
        except Exception:  # noqa: BLE001 - without a plan no name is a medium
            places = set()
        if places:
            names = {os.path.basename(p).lower() for p in places}

            def _medium(v: dict) -> bool:
                if v.get("lpath"):
                    return False
                at = str(v.get("abs") or v.get("path") or "")
                if at:
                    return os.path.realpath(at if os.path.isabs(at) else os.path.join(str(case_dir), at)) in places
                return str(v.get("name") or "").lower() in names
            hits = [v for v in hits if not _medium(v)]
        for v in hits:
            where = v.get("lpath") or v.get("path") or v.get("name")
            on = f" on {v['host']}" if str(v.get("host") or "").strip() else ""
            return (f"'{where}' is present in this case{on} (see the listing or path it was seen in); "
                    "a source the case holds cannot be called absent: examine it and limit the "
                    "part on what the examination gave, or answer it")
        # Absent from what was listed is absent only when everything in
        # scope could be listed: an image of these hosts that no call
        # opened, or none could open, holds what nobody knows (whatever the
        # index switches say; the second is the part's unreadable). A part
        # with no host of its own is scoped by the media its reason names
        # as well.
        try:
            from core.evidence_access import refuse_absent_from_unopened
            held = refuse_absent_from_unopened(case_dir, hosts, "" if own_hosts else reason, media=media)
        except Exception:  # noqa: BLE001 - an unreadable plan holds nothing
            held = None
        if held:
            return held
        # Evidence of a host in scope that no analyst call looked into holds
        # what nobody knows, opened or not, whatever the reason names. The
        # limit of this rule: one look into a host's evidence licenses an
        # absence on every part of that host. A part with no host is scoped
        # by its own words as well as the reason (_part_hosts).
        try:
            return _unlooked_refusal(case_dir, _part_hosts(case_dir, part, reason)[0], media, looks, entries)
        except Exception:  # noqa: BLE001 - links or a trace that cannot be read hold no refusal
            return None
    if basis == "out_of_scope":
        try:
            brief = read_case_markdown(case_dir)
        except Exception:  # noqa: BLE001
            brief = ""
        if not re.search(r"(?i)out of scope|not (?:part of|in) (?:the )?scope|excluded|ausgenommen|nicht (?:teil|gegenstand)", brief or ""):
            return "out_of_scope needs the brief to exclude the source (a phrase such as 'out of scope' or 'excluded')"
        return None
    # examined / unreadable: the cited calls must be reads of the source
    ids = [int(c) for c in call_ids if str(c).strip().isdigit()]
    if not ids:
        return f"{basis} needs call_ids: the call(s) that read (or failed to read) the source"
    by = by_call
    if by is None:
        try:
            from core.execution_log import log
            by = log.index().by_call_id or {}
        except Exception:  # noqa: BLE001
            by = {}
    from core.coverage_ledger import (_OPEN_ATTEMPT_TOOLS, _entry_tool, _failed_attempt, is_probe_tool,
                                      reads_content, resolved_entry)
    seen_any = False
    read_since = ""
    jobs: dict = {}
    cited: list[str] = []
    held_by: list[tuple[int, dict]] = []                  # the cited calls the basis accepts
    for cid in ids:
        ent = by.get(cid) or by.get(str(cid)) or {}
        if not ent:
            continue
        seen_any = True
        # The cited call as the read rule sees it (core.coverage_ledger): a
        # background job's start by the job's outcome; a sub-command by its
        # own program's tool; a call of no analyst tool reads nothing.
        ent = resolved_entry(case_dir, ent, jobs)
        if ent is None:
            cited.append(f"call {cid} starts a background job that has not finished (or Atlas stopped it), "
                         "so it read nothing yet")
            continue
        if named and not any(n in json.dumps(ent, ensure_ascii=False).lower() for n in named):
            cited.append(f"call {cid} does not name the source")
            continue
        tool = _entry_tool(ent)
        if basis == "examined":
            if ent.get("success") is True and reads_content(tool):
                held_by.append((cid, ent))
                continue
            cited.append(f"call {cid} " + ("failed" if ent.get("success") is False
                                           else "names the source without reading its content"))
            continue
        if tool and (is_probe_tool(tool) or tool in _OPEN_ATTEMPT_TOOLS) and _failed_attempt(ent):
            # A failed open of an image is no proof against a call that went
            # through its filesystem (file-level failures, a parser on one
            # file, are the file's own and stand).
            read = _read_of_failed_open(case_dir, ent, tool, attempts, entries)
            if read is None:
                held_by.append((cid, ent))
                continue
            read_since = (f"call {cid} did not open the image, but call {read.get('call_id')} "
                          f"({_entry_tool(read)}) read its filesystem")
            cited.append(read_since)
            continue
        cited.append(f"call {cid} " + _not_a_failed_read(ent, tool))
    if held_by:
        # The calls the basis accepts must have reached the part's host.
        try:
            return _off_host_refusal(case_dir, part, reason, held_by, basis)
        except Exception:  # noqa: BLE001 - links that cannot be read hold no refusal
            return None
    if not seen_any:
        return f"none of the cited call ids {ids} is in this run's trace"
    if read_since:
        return (f"{read_since}: the image is readable, so the part is not unreadable on that call. Look "
                "for the source in it (tsk.fls over its directory): read it and limit the part as examined "
                "citing that read, limit it as source_absent if it is not there, or answer it. A volume of "
                "the image that does not open is cited by the failed open at that volume's own "
                "offset_sectors.")
    if basis == "examined":
        return ("examined needs a successful read of the source among the cited calls: a parse, query or "
                "read that names it. A listing or a stat that only names the path does not count, and a "
                "background job's start counts once the job has finished (job.job_status). Cited: "
                + "; ".join(cited))
    return ("unreadable needs a failed read of the source among the cited calls: a call that ran on the "
            "source and failed with the tool's own error (a filesystem that does not open, a parser that "
            "cannot read the file). Not a failed read: a call a gate turned away, one with invalid "
            "arguments, one a stop cut short, a background job still running. Cite the call that failed on "
            "the source; if none did, read the source first. Cited: " + "; ".join(cited))


def _not_a_failed_read(ent: dict, tool: str) -> str:
    """Why a cited call is no failed read of the source (the read rule,
    core.coverage_ledger._failed_attempt), in the words of the refusal."""
    if ent.get("success") is not False:
        return "succeeded"
    if ent.get("interrupted"):
        return "was cut short by a stop"
    fc = str(ent.get("failure_class") or "")
    if fc == "gate_refusal":
        return "was turned away by a gate and never ran on the source"
    if fc == "analyst_error":
        return "had invalid arguments"
    if fc == "expected_nonzero":
        return "answered (nothing matched); it did not fail"
    if fc == "view_lost":
        return ("was refused because the raw view it read changed under it (its daemon stopped or "
                "restarted), which says nothing about the source; run the read again on the image")
    return "is not a read of the source"


def _read_of_failed_open(case_dir, ent: dict, tool: str, attempts: Optional[list],
                         entries: Optional[list] = None) -> Optional[dict]:
    """The call that went through the filesystem of the image a cited failed
    open named (core.coverage_ledger.read_of_failed_open), None when
    ``tool`` opens no image's filesystem or no call did. ``entries`` are
    the trace's tool calls and ``attempts`` its read attempts, both read
    from the case's trace when ``attempts`` is not given."""
    try:
        from core.coverage_ledger import _OPEN_ATTEMPT_TOOLS, _read_attempts, read_of_failed_open
        from core.evidence_access import is_tsk_open_tool
        if tool not in _OPEN_ATTEMPT_TOOLS and not is_tsk_open_tool(tool):
            return None
        if attempts is None:
            from core.execution_log import trace_tool_calls
            entries = trace_tool_calls(case_dir) or []
            attempts = _read_attempts(Path(case_dir).resolve(), entries)
        return read_of_failed_open(case_dir, ent, attempts, entries)
    except Exception:  # noqa: BLE001 - the cited failed open stands when the trace cannot be read
        return None


def _link_objections(task: dict[str, Any], part: dict[str, Any], ids: list[str], nodes: dict[str, dict],
                     case_hosts: list[str], scope_hosts: tuple[str, ...], sole: bool, *,
                     structure: bool) -> dict[str, dict[str, Any]]:
    """Why each belief named for a part cannot answer it, read from what
    the store holds and never from what its words mean; keyed by id in the
    order sent, a belief that may answer is not in it. The classes:
    "host", the belief is not on the part's host (request_parts.
    host_objection); "scope", an absence that covers fewer hosts than the
    part asks about (a "no" on one host never answers a question over the
    estate; for a part on one host, an absence over other hosts);
    "statement", only with ``structure`` (the structural gate): no current
    belief, a gap, or an absence for a part that is not yes/no (an absence
    answers a yes/no part "no"). Each entry carries its reason (a clause
    naming the id), its steps (the ways on) and, for a scope, the hosts
    missing; ``node`` for a belief recorded on another host (its own
    host's part may take it, _link_refusal)."""
    from core.answer_synthesis import ABSENCE, GAP, classify_statement
    from core.conclusion_door import absence_hosts_missing, absence_reads, absence_unread
    from core.forensic_citation import hosts_named
    from core.request_parts import _current, host_objection
    yes_no = str(part.get("type") or "") == "yes_no"

    def unread(cid: str, n: dict, hosts) -> tuple[str, list[str]]:
        """The clause for an absence whose named or recorded hosts its
        searches did not read (conclusion_door.absence_unread), and the
        hosts they read; ("", []) when its reads drop none."""
        gone, read = absence_unread(n, hosts)
        if not gone:
            return "", []
        said = "names" if hosts_named(str(n.get("statement") or ""), hosts) else "is recorded on"
        return f"{cid}'s absence {said} {', '.join(gone[:4])}, but its searches read {', '.join(read[:4])} only", read
    h = str(part.get("host") or "").strip()
    states = "link the belief that states the answer"
    need: str | None = None
    out: dict[str, dict[str, Any]] = {}
    if not h and not structure:
        return out      # no host to be on, and the words are the typed read's
    for cid in dict.fromkeys(str(c) for c in ids):
        n = next(iter(_current(nodes, [cid])), None)
        if n is None:
            if structure:
                out[cid] = {"kind": "statement", "reason": f"{cid} is not a current belief", "steps": [states]}
            continue
        said = classify_statement(str(n.get("statement") or ""))
        if structure and (said == GAP or (said == ABSENCE and not yes_no)):
            out[cid] = {"kind": "statement", "steps": [states],
                        "reason": f"{cid} states {'a gap' if said == GAP else 'an absence'}, which is no answer"}
            continue
        own = str(n.get("host") or "").strip()
        if h:
            why = host_objection(part, n, scope_hosts, sole)
            if why == "scope":
                # An absence over other hosts, or one whose searches did not
                # read the host it names: the reads are said, and the record
                # again is offered only when they reached this part's host.
                gone, read = unread(cid, n, scope_hosts)
                steps = [f"link an absence about {h}"] if not gone else [
                    *([_record_again(cid, n, f"naming the hosts its searches read ({', '.join(read[:4])})")]
                      if h in read else []), f"link an absence from a search of {h}'s evidence"]
                out[cid] = {"kind": "scope", "missing": [h], "steps": steps, "read": gone,
                            "reason": gone or f"{cid}'s absence covers fewer hosts than the part asks about (not {h})"}
            elif why == "none" and said == ABSENCE:
                # No host by name and none on record: the names are what a
                # successor has to add, so the record is named, never a
                # bare host= (the record path drops a host nothing names).
                where = f"is recorded on {own} as an estate belief" if own else "is recorded on none"
                read = absence_reads(n, scope_hosts)
                if read and h not in read:
                    # Its reads name the hosts a record again would name,
                    # and this part's host is not among them.
                    where += f", and its searches read {', '.join(read[:4])} only"
                    steps = [f"link an absence from a search of {h}'s evidence"]
                else:
                    steps = [_record_again(cid, n, f"naming the hosts its searches read ({', '.join(read[:4])})"
                                           if read else "naming the hosts it holds for (the ones its searches read)"),
                             f"link an absence about {h}"]
                out[cid] = {"kind": "host", "reason": f"{cid} states an absence that names no host and {where}",
                            "steps": steps}
            elif why == "none":
                # On no host by what it says or by its reads (a belief whose
                # cited calls read this part's host alone is on it,
                # request_parts.read_host): naming the host is the analyst's,
                # offered only when its cited calls read this host or no
                # case host (reads of two hosts, or one beside a call that
                # read none). A record naming a host its reads exclude is
                # the relabel the host rule stops, so it is never a step.
                read = absence_reads(n, case_hosts)
                if read and h.casefold() not in {x.casefold() for x in read}:
                    out[cid] = {"kind": "host", "steps": [f"link a belief from {h}'s evidence"],
                                "reason": (f"{cid} is recorded on no host and does not name {h}, and the calls "
                                           f"behind it read the evidence of {', '.join(read[:4])} only")}
                    continue
                out[cid] = {"kind": "host", "reason": f"{cid} is recorded on no host and does not name {h}",
                            "steps": [f"if {cid} is about {h}, " + _record_again(cid, n, f"naming {h}"),
                                      f"link a belief from {h}'s evidence"]}
            elif why:
                # Recorded on or naming other hosts. When the calls it cites
                # read this part's host alone, it is a read of this host's
                # evidence that its record places elsewhere: the step is the
                # record again naming this host beside the other (whether it
                # is about this host is the analyst's, the reads cannot say),
                # never a link of a belief from this host's evidence, which
                # it already is.
                from core.request_parts import read_host
                named = [] if own else hosts_named(str(n.get("statement") or ""), scope_hosts)
                read, seen = read_host(n)
                seen = seen[:8]
                pinned = bool(read) and read.casefold() == h.casefold()
                where = (f"is recorded on {own} and does not name {h}" if own else
                         f"is recorded on no host and names {', '.join(named[:4])}, not {h}" if named else
                         "is recorded on no host and names none")
                if read and (pinned or not (own or named)):
                    where += (f", and the call{'s' if len(seen) > 1 else ''} it cites ({', '.join(seen)}) read "
                              f"{read}'s evidence only")
                beside = ", ".join(named[:4]) or own
                out[cid] = {"kind": "host", "reason": f"{cid} {where}", "node": n,
                            "steps": [f"if {cid} is about {h}, " + _record_again(cid, n, f"naming {h} beside {beside}")]
                            if pinned else [f"link a belief from {h}'s evidence"]}
        elif structure and said == ABSENCE:
            if need is None:
                need = str(part.get("text") or "")
                if not hosts_named(need, case_hosts):
                    need = str(task.get("text") or "")
            missing = absence_hosts_missing(n, need, case_hosts)
            if missing:
                gone = unread(cid, n, case_hosts)[0]
                out[cid] = {"kind": "scope", "missing": missing, "read": gone,
                            "steps": [f"link an absence over {', '.join(missing[:8])} too"],
                            "reason": gone or f"{cid}'s absence covers fewer hosts than the part asks about "
                                              f"(not {', '.join(missing[:8])})"}
    return out


# How a record-again step ends: the supersession itself links the new id to
# the part whose link of the old one was refused (the part's ``awaits``,
# read by carry_links_on_supersede), so the route is one call, not a record
# and then a link that needs the record's id. _link_refusal knows a step
# for a record again by this ending.
_RECORD_LINKS = "replacing it links the new id to this part"


def _record_again(cid: str, node: dict[str, Any], naming: str) -> str:
    """The way to record belief ``cid`` again ``naming`` its host(s) and
    put the record in its place, by the route its origin takes:
    record_finding's supersedes= names only a standing finding
    (tools/_gates/supersedes_target), a conclusion changes only through
    claim.promote_conclusion, and a claim is replaced by claim.supersede.
    Every one of them supersedes ``cid``, which links the new id to the
    part (_RECORD_LINKS). A finding's step names the calls the finding
    cites (at most 8), so the record can cite them when the conversation
    no longer holds those calls."""
    if node.get("kind") == "conclusion":
        bases = ",".join(str(b) for b in node.get("basis_ids") or []) or "<its bases>"
        return (f"promote {cid} again {naming} in its statement with claim.promote_conclusion(basis_ids={bases}, "
                f"supersedes='{cid}'); {_RECORD_LINKS}")
    if node.get("source_finding_call_id") or node.get("merged_finding_call_ids"):
        calls = [int(c) for c in node.get("analyst_call_ids") or node.get("input_call_ids") or []
                 if str(c).isdigit()][:8]
        cite = f" and input_call_ids={calls}" if calls else ""
        return f"record {cid} again {naming} in the description, with supersedes='{cid}'{cite}; {_RECORD_LINKS}"
    return (f"record {cid} again {naming} in its statement with claim.add_claim and put the new id in its place "
            f"with claim.supersede(old_id='{cid}', new_id=<the new id>); {_RECORD_LINKS}")


def _store_awaits(case_dir: str | os.PathLike, task_id: str, awaiting: dict[str, list[dict]]) -> None:
    """Each refused part of ``task_id`` still open keeps every belief whose
    record again would answer it (``awaits``: [{"id", "step"}], one per
    belief, a later refusal's step replacing an earlier one of the same
    belief), for carry_links_on_supersede and for every later line of the
    part (request_parts.refuted_note). Written apart from the refused
    call's own write, which leaves the file as it is when the call set
    nothing else."""
    from core.request_parts import awaited
    store = load_tasks(case_dir)
    task = next((t for t in store.get("tasks") or [] if isinstance(t, dict) and str(t.get("id")) == task_id), None)
    hit = False
    for p in (task or {}).get("parts") or []:
        new = awaiting.get(str(p.get("id"))) if isinstance(p, dict) else None
        if not new or p.get("status") != "open":
            continue
        ids = {a["id"] for a in new}
        merged = [a for a in awaited(p) if a["id"] not in ids] + new
        if p.get("awaits") != merged:
            p["awaits"] = merged
            hit = True
    if hit:
        save_tasks(case_dir, store)


def _drop_awaited(part: dict[str, Any], claim_id: str) -> bool:
    """``part`` waits no more for a record again of ``claim_id``; whether
    it did."""
    rest = [a for a in part.get("awaits") or [] if isinstance(a, dict) and a.get("id") != claim_id]
    if rest == (part.get("awaits") or []):
        return False
    if rest:
        part["awaits"] = rest
    else:
        part.pop("awaits", None)
    return True


def _link_refusal(task: dict[str, Any], part: dict[str, Any], ids: list[str], why: dict[str, dict[str, Any]],
                  scope_hosts: tuple[str, ...], kept: str = "",
                  linked_to: dict[str, set[str]] | None = None) -> dict[str, Any]:
    """The refusal of a part's link when none of the named beliefs may
    answer it (_link_objections). One class of reason keeps its own
    sentence (scope, statement). A belief off the part's host, or reasons
    of several classes, name each id with its own reason, then the ways on
    once; the gate is the first class present in the order host
    (task_part_host), scope, statement (task_part_unsupported). A belief
    recorded on another host is pointed to its own host's part while that
    part is open. A scope reason that names what an absence's searches
    read is named per id too, with its own ways on. ``kept``: the belief
    an answered part keeps, named in place of the limitation (a limit
    would drop an answer the link never touched). ``linked_to``: part id ->
    the beliefs the same call links to it; a sibling the call links the
    belief to is not offered (its own line says how that link went)."""
    from core.request_parts import sibling_part
    pid = part.get("id")
    kinds = {w["kind"] for w in why.values()}
    head = f"part {pid} ({part.get('text')!r}) is not answered by {ids}: "
    if kinds == {"scope"} and not any(w.get("read") for w in why.values()):
        missing = sorted({h for w in why.values() for h in w["missing"]})
        return {"success": False, "gate": "task_part_unsupported",
                "error": (head + f"{'its absence covers' if len(why) == 1 else 'their absences cover'} "
                          f"fewer hosts than the part asks about (not {', '.join(missing[:8])}). "
                          "Link an absence over those hosts too"
                          + (f"; else the part stays answered by {kept}" if kept else ", or limit the part")
                          + f"; {PARTS_HOW}")}
    if kinds <= {"statement"}:
        return {"success": False, "gate": "task_part_unsupported",
                "error": (head + "none of them is a current belief that states something (a gap"
                          + ("" if str(part.get("type") or "") == "yes_no" else " or an absence")
                          + f" is no answer). Link the belief that states the answer, or limit the part; {PARTS_HOW}")}
    ways = "; or ".join(dict.fromkeys(s for w in why.values() for s in w["steps"]))
    hints = []
    for cid, w in why.items():
        sib = sibling_part(task, part, w["node"], scope_hosts) if w.get("node") else None
        if sib is not None and cid not in (linked_to or {}).get(str(sib.get("id")), ()):
            hints.append(f". {cid} may answer {sib.get('id')} ({sib.get('text')!r}), which is open")
    # Every belief whose record again would answer the part, as each such
    # step promises: the part waits for each one's successor (update_task
    # stores them as ``awaits``).
    again = [{"id": cid, "step": s} for cid, w in why.items() for s in w["steps"] if s.endswith(_RECORD_LINKS)]
    return {"success": False, "gate": "task_part_host" if "host" in kinds else "task_part_unsupported",
            "error": (head + "; ".join(w["reason"] for w in why.values())
                      + ("; a part on one host takes a belief about that host. " if "host" in kinds else ". ")
                      + ways[:1].upper() + ways[1:]
                      + (f"; else the part stays answered by {kept}" if kept else ", or limit the part")
                      + "".join(hints) + f"; {PARTS_HOW}"),
            **({"_awaits": again} if again else {})}


def part_gate_structural_on() -> bool:
    """ATLAS_PART_GATE_STRUCTURAL: a part the analyst links a belief
    to is checked for structure only, never by its words."""
    from core.envfile import env_flag
    return env_flag("ATLAS_PART_GATE_STRUCTURAL", True)


@_locked
def update_task(
    case_dir: str | os.PathLike,
    task_id: str,
    *,
    status: Optional[str] = None,
    related_claim_ids: Optional[list[str]] = None,
    parts: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Update one task's status, related claim ids and/or parts. Persists.

    ``parts`` maps part ids to ``{"claim_ids": [...]}`` (the beliefs that
    answer the part, tested for a value of the part's kind) or
    ``{"limitation": {"basis", "reason", "call_ids"}}``. A task with parts
    takes its status from them. Under the structural gate ``answered`` with
    ``related_claim_ids`` and no ``parts`` names those beliefs for the only
    part of a one-part task; ``partial`` stores the links and leaves the
    part to the typed test: only when that test answers the part is the
    request stored ``answered``, with a note. ``answered`` is refused while
    a part is open or no part is answered. ``blocked_missing_evidence`` is refused
    while a part is open; asked with no part open and a part answered it is
    stored as ``answered`` with a note. A held host-wide close
    (``depth_hold``) is refused whatever label was asked. ``answered`` and
    ``partial`` need a current belief: a related id, one an answered part
    holds, or one the call names for a part (``_support_ids``, read the
    same way at close-out).

    A refusal after the parts are read keeps what held. Each part is judged
    on its own: a refused part is put back, the others stay. A refused
    status is stored as the status the parts give. A refused ``answered``
    is stored exactly as the same call with ``status="partial"`` stores it
    (a refused ``blocked_missing_evidence`` keeps its limitations also
    where no belief supports ``partial``); a close that named its beliefs
    for the only part of a one-part task stores what the call without its
    status and with ``parts={"p1": {"claim_ids": [...]}}`` stores (the
    part answered, where ``partial`` names them for no part). The reply (``success`` false,
    ``gate``, ``error``, ``parts``; ``verdicts`` and ``refused`` where a
    count or one reason cannot carry them) reads the final state against
    the state at entry, and the task is written only when a part or a link
    changed. A status refused before the parts are read (a
    label that is no status, the status contract, no supporting belief, an
    unrelated belief) saves nothing of the call, and says so.
    """
    store = load_tasks(case_dir)
    found = None
    for t in store.get("tasks") or []:
        if t.get("id") == task_id:
            found = t
            break
    if found is None:
        return {"success": False, "error": f"unknown task id: {task_id}"}
    import copy as _copy
    # The task as this call found it: a refusal reports and writes the
    # difference to it.
    entry = _copy.deepcopy(found)

    def _veto(payload: dict) -> dict:
        # A status refused before the parts are read saves nothing of the
        # call (its parts could give the very status refused), and says so,
        # because a refusal after them keeps what held.
        return nothing_saved(payload, parts, related_claim_ids)

    if status is not None:
        status = normalize_task_status(status)
        if status not in TASK_STATUSES:
            return _veto({"success": False, "error": f"invalid status {status!r}; "
                                                     f"expected one of {sorted(TASK_STATUSES)}"})
        if status == "blocked_missing_evidence":
            refuse = _disk_access_blocks_missing_evidence(
                case_dir, str(found.get("text") or ""),
            )
            if refuse:
                return _veto({"success": False, "gate": "task_status_contract", "error": refuse})
        from core.deferred_intents import coverage_honesty_on
        # Coverage honesty: an answer is not refused for evidence nobody
        # read; the report says what was not read (ATLAS_COVERAGE_HONESTY).
        if status == "answered" and not coverage_honesty_on():
            try:
                from core.evidence_access import refuse_diskish_answered
                refuse_ans = refuse_diskish_answered(
                    case_dir, str(found.get("text") or ""),
                )
            except Exception:
                refuse_ans = None
            if refuse_ans:
                return _veto({"success": False, "gate": "task_status_contract", "error": refuse_ans})
            try:
                from core.coverage_ledger import refuse_answered_unseen_coverage
                refuse_cov = refuse_answered_unseen_coverage(
                    case_dir, str(found.get("text") or ""),
                )
            except Exception:
                refuse_cov = None
            if refuse_cov:
                return _veto({"success": False, "gate": "task_coverage_disposition", "error": refuse_cov})
        if status in ("answered", "partial"):
            # A question is answered *by* something. The dashboard, the
            # report's answers section and the finish classification all
            # derive the answer from the linked beliefs — a task marked
            # answered with none is a green tick over nothing ("Marked
            # answered, but no linked claims were found").
            from core.request_parts import open_parts as _open_parts
            proposed = (related_claim_ids if related_claim_ids is not None
                        else found.get("related_claim_ids") or [])
            # Support is read as the close-out reads it: a part that holds
            # its belief, or a belief this call names for a part, supports
            # the status as a related id does (the parts test each below).
            if not active_support(case_dir, _support_ids(found, related_claim_ids, parts)):
                offered = answer_candidates(case_dir, parts=_open_parts(found))
                return _veto({
                    "success": False,
                    "gate": "task_answer_unsupported",
                    "error": (
                        f"{status!r} needs the belief(s) that answer it: pass "
                        "related_claim_ids=[...] naming current claim, "
                        "conclusion or observation ids (record the finding first, or "
                        "record the conclusion with claim.promote_conclusion(basis_ids=...) "
                        "naming the claims it rests on). Nothing given resolves to an "
                        "active belief."
                    ),
                    "candidates": offered,
                })
            # And the belief has to be *about* the question: one claim does
            # not close several questions that ask about different things.
            # An umbrella question ("what happened?") is answered by anything.
            unrelated = _unrelated_support(case_dir, str(found.get("text") or ""), proposed)
            if unrelated is not None and found.get("parts"):
                # A belief that answers a part of the request is related to
                # it whatever vocabulary the other parts use: one a part
                # already holds as its answer (a refused close stores the
                # parts it settled, and the close sent after it names the
                # same beliefs), or one that answers a part by the typed
                # test. What the request asks does not change with a part's
                # state, so the copy is tested with every part open: a
                # belief that states what a limited part asks for is related.
                from core.request_parts import assign as _assign
                holding = {str(c) for p in found["parts"] if isinstance(p, dict) and p.get("status") == "answered"
                           for c in p.get("claim_ids") or []}
                probe = {"text": found.get("text"), "parts": [
                    {**p, "status": "open"} for p in json.loads(json.dumps(found.get("parts"))) if isinstance(p, dict)]}
                if holding & {str(c) for c in proposed if c} or _assign(
                        probe, _graph_nodes(case_dir), proposed, known_hosts=_known_hosts(case_dir), lenient=True):
                    unrelated = None
            if unrelated is not None:
                return _veto({
                    "success": False,
                    "gate": "task_answer_unrelated",
                    "error": (
                        f"{status!r} needs a belief that speaks to this question. "
                        f"None of {unrelated} shares anything with "
                        f"{str(found.get('text') or '')[:80]!r} — link the claim that "
                        "does (or record it first), or keep the task open."
                    ),
                    "candidates": answer_candidates(case_dir, parts=_open_parts(found)),
                })
        found["status"] = status
    if related_claim_ids is not None:
        found["related_claim_ids"] = list(dict.fromkeys(related_claim_ids))
    task_parts = [p for p in (found.get("parts") or []) if isinstance(p, dict)]
    if task_parts:
        from core.request_parts import assign, derive_status, limit, open_parts, summary_lines
        nodes = _graph_nodes(case_dir)
        hosts = _known_hosts(case_dir)
        from core.request_parts import LIMITATION_BASES, _current, _needs_read_value, part_words
        by_id = {str(p.get("id")): p for p in task_parts}
        by_text = {str(p.get("text") or "").strip().casefold(): p for p in task_parts}
        notes: list[str] = []
        if part_gate_structural_on() and related_claim_ids and not parts and status == "answered":
            # A close naming beliefs for a task of one part names them for
            # that part: they answer it by the structural test below. Only
            # a close: 'partial' or 'blocked_missing_evidence' with links
            # says the question is not answered yet, so the links are
            # stored and the part is left to the typed test after the loop.
            sole = [p for p in task_parts if p.get("kind") != "umbrella"]
            if len(sole) == 1 and len(task_parts) == 1 and sole[0].get("status") == "open":
                parts = {str(sole[0].get("id")): {"claim_ids": [str(c) for c in related_claim_ids if c]}}
        # Each part is judged on its own, and its belief answers that part
        # only (assign's only=). A refused part is put back together with
        # what settled beside it (the umbrella), the notes it
        # wrote are dropped, and the loop goes on; the parts that held stay
        # applied. Kept for the reply: the refusal of each key, the keys
        # whose spec carried nothing, and the part each key named.
        refused: dict[str, dict] = {}
        empty: list[str] = []
        part_of: dict[str, str] = {}
        sent: set[str] = set()      # the beliefs this call named for a part
        def _part_for(key: Any) -> dict | None:
            """The part a call's key names: its id, its text, else the first part whose text holds it."""
            k = str(key).strip().casefold()
            return by_id.get(str(key)) or by_text.get(k) or next(
                (p for p in task_parts if k in str(p.get("text") or "").casefold()), None)

        # Part id -> its beliefs in this call, a key sent as a part's text resolved as _apply resolves it.
        linked_to: dict[str, set[str]] = {}
        for k, v in (parts or {}).items():
            if isinstance(v, dict) and isinstance(v.get("claim_ids"), list):
                linked_to.setdefault(str((_part_for(k) or {}).get("id", k)), set()).update(
                    str(c) for c in v["claim_ids"])
        host_also: dict[str, str] = {}     # part id -> why named beliefs off its host were not read for it
        looks: dict = {}                   # the hosts' looks (_host_looks), worked out once for the call's limits
        from core.request_parts import host_scope
        scope_hosts, one_host = host_scope(found, hosts)

        def _apply(pid: Any, spec: Any) -> dict | None:
            """Apply one part's spec: its refusal, or None when it held."""
            part = _part_for(pid)
            if part is None:
                # Bounded at any part count: the parts whose id or text is
                # nearest, each named by its id (what a call sends) and its
                # text quoted, the whole list standing once under the
                # reply's parts.
                import difflib
                named: dict[str, dict] = {}
                for p in task_parts:
                    for x in (p.get("id"), p.get("text")):
                        if x:
                            named.setdefault(str(x), p)
                near = list(dict.fromkeys(f"{named[x].get('id')} ({str(named[x].get('text'))!r})"
                                          for x in difflib.get_close_matches(str(pid), list(named), 3, 0.5)))
                return ({"success": False, "gate": "task_part_unknown", "error": (
                    f"unknown part {pid!r}: no part of this task has that id or text"
                    + (f"; closest: {', '.join(near)}" if near else "") + "; every part is listed under parts")})
            part_of[str(pid)] = str(part.get("id"))
            if not isinstance(spec, dict):
                return ({"success": False, "gate": "task_part_args", "error": (
                    f"part {pid!r} takes an object, not {type(spec).__name__}; {PARTS_HOW}. "
                    "A value written here is not evidence")})
            given = str(pid)
            pid = str(part.get("id"))
            flat = sorted(k for k in spec if k in ("part", "part_claim_ids", "limitation_basis",
                                                   "limitation_reason", "limitation_call_ids"))
            if flat:
                # The one-part parameters written inside the parts object: a
                # shape neither path reads, refused rather than half applied.
                return ({"success": False, "gate": "task_part_args", "error": (
                    f"part {pid!r} carries {', '.join(flat)}, the one-part parameters: pass them as "
                    "parameters of the call (part=, limitation_basis=, ...) or write the part as "
                    '{"claim_ids": [...]} or {"limitation": {"basis": ..., "reason": ..., "call_ids": [...]}}')})
            if "basis" in spec and "limitation" not in spec:
                # The limitation's fields given flat under the part.
                spec = {"limitation": {k: spec.get(k) for k in ("basis", "reason", "call_ids")}}
            if isinstance(spec.get("claim_ids"), str):
                spec = {**spec, "claim_ids": [spec["claim_ids"]]}
            lim_spec = spec.get("limitation") if isinstance(spec.get("limitation"), dict) else None
            if lim_spec and not spec.get("claim_ids") and not part.get("refuted"):
                # Belief ids where a limitation's basis belongs: the model
                # pointed at the belief that covers the part. Only live beliefs
                # of the graph count; anything else is refused as a basis. A
                # part an answer was withdrawn from reads no link out of a
                # limitation: "limit it, basis <the refuter>" is its natural
                # reply to the refused link, and is answered as a limitation
                # (the bases named), not by refusing that link once more.
                basis_text = str(lim_spec.get("basis") or "").strip()
                if basis_text not in LIMITATION_BASES:
                    live = [str(n.get("id")) for n in _current(nodes, [b for b in re.split(r"[\s,;]+", basis_text) if b])]
                    if live:
                        spec = {"claim_ids": live}
                        notes.append(f"{pid}: the limitation's basis named {', '.join(live)}, read as the part's link")
            if spec.get("claim_ids"):
                ids = [str(c) for c in spec["claim_ids"] if c]
                sent.update(ids)
                # An answered part named again: a belief that restates the
                # value it prints keeps that value (assign's stored); an open
                # part keeps the value its replaced belief printed
                # (anchor_stored), the test part_offers ran.
                from core.request_parts import anchor_stored
                kept = {str(pid): str(part.get("value") or "")} if part.get("status") == "answered" else None
                printed = (kept or {}).get(str(pid)) or ""
                holder = str(next(iter(part.get("claim_ids") or []), ""))
                source = str(part.get("value_from") or holder)
                part["status"] = "open"
                part.pop("closed_by", None)
                assign(found, nodes, ids, known_hosts=hosts, explicit={str(pid): ids}, lenient=True,
                       only={str(pid)}, stored=kept or anchor_stored(part))
                if part.get("status") == "answered":
                    # The analyst closed this part: the answer leads with it
                    # (bound_by, a different key, marks a link with no read value).
                    part["closed_by"] = "analyst"

                def _host_first() -> dict | None:
                    """The host before every typed refusal, in both gate
                    modes: a belief not on the part's host is told so,
                    never that it states several values or none, nor that
                    it lacks the value the part prints (whose ways on,
                    restate or withdraw, would set one host's belief
                    against another's). None on the host: the host
                    refusal, an answered part staying answered. Else the
                    ones on it go on to the typed read and the others'
                    reasons join its refusal (host_also)."""
                    nonlocal ids
                    why = _link_objections(found, part, ids, nodes, hosts, scope_hosts, one_host, structure=False)
                    if not why:
                        return None
                    on_host = [str(n.get("id")) for n in _current(nodes, ids) if str(n.get("id")) not in why]
                    if not on_host:
                        return _link_refusal(found, part, ids, why, scope_hosts, kept=holder if printed else "",
                                             linked_to=linked_to)
                    host_also[pid] = "; ".join(w["reason"] for w in why.values())
                    ids = on_host
                    return None

                if printed and not (part.get("status") == "answered" and part.get("value")):
                    off = _host_first()
                    if off:
                        return off
                one = ids[0] if len(ids) == 1 else "one of " + ", ".join(ids)
                if printed and not (part.get("status") == "answered" and part.get("value")):
                    # A part that prints a value, named again with beliefs
                    # the binder reads neither that value nor another in:
                    # whatever would close it now (a link with no value, the
                    # structural close) puts the link in the value's place,
                    # and a later withdrawal of the value's belief finds no
                    # part to reopen. Read on the outcome of the assignment,
                    # so every way a link closes a part is covered, with the
                    # structural gate off as on. Refused, the part is put
                    # back as it was. The text says what the check read and
                    # names both ways on, the confirming one first: a belief
                    # that confirms in words the check does not read is the
                    # common case beside the refuting one. Its record names
                    # the refused belief in supersedes=: without the name the
                    # record path returns that belief's own id for a record
                    # of the same finding, and the link is refused again; a
                    # record that says something else replaces nothing. The
                    # withdrawal names every belief the value rests on: the
                    # holder, and the value's source when the holder restates
                    # it and the source states it for the part, since the
                    # withdrawal of either alone leaves the part on the other
                    # (request_parts.note_withdrawn).
                    from core.request_parts import states_for_part
                    src = next(iter(_current(nodes, [source])), None) if source != holder else None
                    both = src is not None and states_for_part(part, str(found.get("text") or ""), src, printed,
                                                               hosts)
                    held = f"{holder} and {source}" if both else holder
                    return {"success": False, "gate": "task_part_unsupported", "error": (
                        f"part {pid} ({part.get('text')!r}) is not answered by {ids}: it prints {printed} from "
                        f"{held}, and the part's check reads no {part.get('type')} value for it in "
                        f"{', '.join(ids)}, so the link would leave the part without its value. When {one} "
                        f"shows {printed} is the answer, record a belief that states {printed} in a plain "
                        "clause with what the part asks about, with supersedes="
                        f"{ids[0] if len(ids) == 1 else '<the one it restates>'} (a record of the same finding "
                        "replaces it), and link the new id. When it shows "
                        f"{printed} is not the answer, withdraw {held}{', each' if both else ''} with "
                        f"{withdraw_exit('<its id>' if both else holder, ', '.join(ids))}: the part then "
                        "reopens, to be limited or "
                        "answered by a belief that states another value. Else the part stays as it is; "
                        f"{PARTS_HOW}")}
                if part.get("status") != "answered" and part_gate_structural_on() and not part.get("refuted"):
                    # The gate checks structure only (_link_objections): a
                    # linked current belief that states something, on the
                    # part's host. Whether it is the right belief is judged
                    # where it can be judged by meaning: the composer's part
                    # coverage and the reviewer.
                    from core.request_parts import _answer
                    why = _link_objections(found, part, ids, nodes, hosts, scope_hosts, one_host, structure=True)
                    stating = [n for n in _current(nodes, ids) if str(n.get("id")) not in why]
                    if not stating:
                        return _link_refusal(found, part, ids, why, scope_hosts, linked_to=linked_to)
                    _answer(part, stating[0], "")
                    part["bound_by"] = "analyst"
                    part["closed_by"] = "analyst"
                if part.get("status") != "answered":
                    off = _host_first()
                    if off:
                        return off
                    from core.answer_values import VALUE_TYPES, explicit_candidates, is_bare_clock
                    from core.request_parts import _INDICATOR_TYPES_FOR, _typed_values
                    typ = str(part.get("type") or "")
                    # A belief that states several values of the kind and
                    # ties the part's words to no single one (no clause
                    # carries them, or the clause that does labels none):
                    # which one is meant is the analyst's call, not the
                    # nearest one's. A standard part is read as a value part.
                    why: list[str] = []
                    stated = list(dict.fromkeys(
                        v for n in _current(nodes, ids)
                        for v in explicit_candidates(str(part.get("text") or ""), typ, str(n.get("statement") or ""),
                                                     question=str(found.get("text") or ""), known_hosts=hosts,
                                                     prefer=_typed_values(n, typ), why=why)
                    )) if (part.get("kind") in ("value", "standard") and typ in VALUE_TYPES
                           and part.get("typed_by") != "default") else []
                    if stated and "clock" in why and all(is_bare_clock(v) for v in stated):
                        # The clause that carries the part's words gives a
                        # clock with no day: the binder guesses no date.
                        return ({"success": False, "gate": "task_part_unsupported",
                                 "error": (f"part {pid} ({part.get('text')!r}) is not answered by {ids}: the clause "
                                           "that names the part's words gives only a time with no date "
                                           f"({', '.join(stated[:6])}), and no date is guessed for it. Record a "
                                           "belief whose clause states the dated time beside the part's words and "
                                           f"link it, or limit the part; {PARTS_HOW}")})
                    # A value withdrawn from the part is no candidate here:
                    # the list would offer it back by name.
                    from core.request_parts import refuted_reason, refuted_values
                    withdrawn = refuted_values(part)
                    stated = [v for v in stated if v.casefold() not in withdrawn]
                    if len(stated) > 1:
                        typed = {v.lower() for n in _current(nodes, ids) for v in _typed_values(n, typ)}
                        restate = ("record a belief whose clause states only the value meant beside the part's "
                                   "words and link it, or limit the part")
                        # Typing helps only for a kind an indicator types,
                        # and only while one of the values is untyped.
                        if not _INDICATOR_TYPES_FOR.get(typ):
                            how = restate
                        elif all(v.lower() in typed for v in stated):
                            how = f"each of them is already typed on the belief, so {restate}"
                        else:
                            how = ("type the one meant on its belief with claim.add_indicators(claim_id, "
                                   f"[{{type, value, side}}]) and link it again, {restate}")
                        cause = ("the clause that names the part's words ties them to no single one of them"
                                 if "untied" in why else "no clause names the part's words")
                        named = ", ".join(f"{v} (a time with no date)" if is_bare_clock(v) else v for v in stated[:6])
                        return ({"success": False, "gate": "task_part_unsupported",
                                         "error": (f"part {pid} ({part.get('text')!r}) is not answered by {ids}: "
                                                   f"{'it states' if len(ids) == 1 else 'they state'} "
                                                   f"{len(stated)} {typ} values ({named}) and {cause}, so which "
                                                   f"one it asks for is not stated: {how}; {PARTS_HOW}")})
                    if withdrawn:
                        # The part lost its answer to a withdrawal and the
                        # named beliefs give it no value by the strict read
                        # (assign): no link closes it (no structural close
                        # either, the refuter would hold the part it emptied).
                        # The fact first, as what the check read (a belief
                        # that corrects in a negated clause, "W, not V",
                        # states a value the check does not read), then the
                        # limitation, which is the right call when the
                        # evidence holds no answer, then the record that
                        # states another value in a clause the check reads;
                        # the withdrawn value comes back only on a row that
                        # ties it to the part's subject, said by evidence,
                        # with none of the part's words to copy.
                        entries = [e for e in part.get("refuted") or [] if isinstance(e, dict) and e.get("value")]
                        gone = list(dict.fromkeys(str(e.get("value")) for e in entries))
                        sources = list(dict.fromkeys(str(e.get("from")) for e in entries if e.get("from")))
                        head, many = refuted_reason(part), len(gone) > 1
                        return {"success": False, "gate": "task_part_refuted", "error": (
                            f"part {pid} ({part.get('text')!r}) is not answered by {ids}: its earlier "
                            f"answer{'s' if many else ''} {', '.join(gone)} came from {', '.join(sources)}, which "
                            f"{'were' if len(sources) > 1 else 'was'} withdrawn" + (f" ({head})" if head else "")
                            + f", and the part's check reads no other {typ} value for it in {', '.join(ids)}. "
                            + "When the rows read show no answer, limit the part: "
                            + f'parts={{"{pid}": {{"limitation": {{"basis": "examined", "reason": "<what was '
                            'read and what it held>", "call_ids": [<the calls that read it>]}}}. When they show '
                            "another value, record a belief that states it in a plain clause with what the "
                            "part asks about and link it. Only when a "
                            f"row you cite ties {gone[-1]} to what the part asks about itself (a row that ties "
                            "it only to another program, account or host does not), record a belief that "
                            f"states that and link it; {PARTS_HOW}")}
                    if part.get("kind") == "relation":
                        need = "a stated relation naming a term from each side"
                    elif _needs_read_value(part):
                        need = (f"a {part.get('type')} value, which a link answers only through "
                                "a belief that states it")
                    else:
                        words = ", ".join(sorted(part_words(str(part.get("text") or ""))))
                        what = (f"what the part asks about ({words})" if words else
                                "what the request asks about (the part has no words of its own)")
                        need = (f"{what} in a statement that is not a gap or an absence, nor a "
                                f"{part.get('type')} value")
                    return ({"success": False, "gate": "task_part_unsupported",
                                     "error": (f"part {pid} ({part.get('text')!r}) is not answered by {ids}: "
                                               f"none of them carries {need}. Link the belief that does, limit "
                                               f"the part, or record the belief that states it first; when that "
                                               f"belief sharpens one of {ids}, record it with supersedes=<that "
                                               f"id>, which replaces it when the record keeps its words (a "
                                               f"record in other words stands beside it); "
                                               f"{PARTS_HOW}")})
            elif spec.get("limitation"):
                lim = spec["limitation"] if isinstance(spec["limitation"], dict) else {}
                refuse = _limitation_refusal(case_dir, part, str(lim.get("basis") or ""),
                                             str(lim.get("reason") or ""), list(lim.get("call_ids") or []),
                                             looks=looks)
                if refuse:
                    return ({"success": False, "gate": "task_part_limitation", "error": refuse})
                limit(part, str(lim.get("basis")), str(lim.get("reason")), list(lim.get("call_ids") or []))
            else:
                empty.append(given)
                if "claim_ids" in spec and part.get("status") == "answered" and part.get("claim_ids"):
                    # An empty list for an answered part is an unbinding the
                    # store does not make: the belief would stand with its
                    # rows. The note names the two ways a part leaves it.
                    held = [str(c) for c in part["claim_ids"]]
                    notes.append(f"{pid} stays answered by {', '.join(held)}: an empty claim_ids unbinds nothing. "
                                 f"When the evidence shows {held[0]} wrong, withdraw it with "
                                 f"{withdraw_exit(held[0], '<the record or call that shows it>')}; when nothing "
                                 'settles it, limit the part: {"limitation": {"basis": ..., "reason": ...}}')
            return None

        awaiting: dict[str, list[dict]] = {}    # part id -> the refused beliefs whose record again answers it
        for key, spec in (parts or {}).items():
            before = _copy.deepcopy(task_parts)
            noted = len(notes)
            refusal = _apply(key, spec)
            also = host_also.pop(part_of.get(str(key), ""), "")
            if refusal and also and "error" in refusal:
                # One refusal names each belief with its own reason.
                text, tail = str(refusal["error"]), f"; {PARTS_HOW}"
                refusal["error"] = f"{text[:-len(tail)]}. {also}{tail}" if text.endswith(tail) else f"{text}. {also}"
            if refusal:
                for p, old in zip(task_parts, before, strict=True):
                    p.clear()
                    p.update(old)
                del notes[noted:]
                aw = refusal.pop("_awaits", None)
                if aw and part_of.get(str(key)):
                    awaiting[str(part_of[str(key)])] = aw
                refused[str(key)] = refusal
        # The linked beliefs answer what they can, by the typed test, when the
        # call names links or closes the task. A progress note (a status-only
        # or parts-only call) leaves the stored links alone: they may be
        # record-time links, and only the analyst's own close closes a part.
        # A host gate answered "not affected" (an analyst binding, by any
        # path) closes the host's other standard parts in the same call.
        from core.request_parts import close_unaffected_hosts
        if part_gate_structural_on():
            # Structure only: the beliefs this call names answer what they
            # carry by value, never by a lexical test, and a stored or
            # record-time link answers nothing on an update (a part the
            # analyst means is closed by naming its belief for it).
            if related_claim_ids:
                assign(found, nodes, [str(c) for c in related_claim_ids if c], known_hosts=hosts)
        elif related_claim_ids is not None or status in ("answered", "partial", "blocked_missing_evidence"):
            assign(found, nodes, found.get("related_claim_ids") or [], known_hosts=hosts, lenient=True)
        close_unaffected_hosts(found, nodes)
        # The umbrella follows its standard parts as they stand at the end
        # of this call (the host limits above may have settled the last).
        from core.request_parts import settle_umbrella
        settle_umbrella(found)
        if related_claim_ids is not None:
            # A part answered by the links this call named is the analyst's own
            # close. A close over stored links alone stamps nothing. An
            # umbrella follows its standard parts and is never stamped.
            named = {str(c) for c in related_claim_ids if c}
            for p in task_parts:
                if p.get("status") == "answered" and p.get("claim_ids") and p.get("kind") != "umbrella" \
                        and {str(c) for c in p["claim_ids"]} <= named:
                    p["closed_by"] = "analyst"
        derived = derive_status(found, keep_markers=False)
        held, depth = depth_hold(case_dir, found)
        from core.evidence_depth import DEPTH_LABEL
        # A status the parts do not give is refused, and the refusal is
        # recorded, not returned: the parts and links of a call do not
        # depend on the label it asked for, so they are saved under the
        # status the parts give: a refused 'answered' as the same call with
        # status="partial" stores them, a refused blocked label with its
        # limitations also where no belief supports 'partial' (a one-part
        # close by related ids: as the call that names them for the part,
        # with no status, stores them).
        status_refusal: dict | None = None
        if status in ("answered", "blocked_missing_evidence") and derived == "answered" and held:
            # A held close is refused whatever label asked for it: the parts
            # give the status and the hold keeps it partial. The status is
            # derived again on every load, so the question closes when its
            # hosts reach depth, with no second close. The way there is
            # named: the cheap and medium classes of the hosts in scope
            # that were not read, per host, and the one step that lifts the
            # hold, a read of every file of each, said once (a page, a cut
            # or some of its files leave a class partly read, and the hold
            # stands). No leave is offered (one on the model's judgement
            # carries no depth), and 'partial' is named as the close that
            # stands meanwhile. The listing gets the room the rest of the
            # text leaves in what a tool result shows whole.
            lead = "" if status == "answered" else f"The parts give 'answered', not {status!r} (no part is open). "
            head = (f"{lead}'answered' is held: the question is host-wide and hosts in its scope hold cheap or "
                    f"medium content classes that were not read. {DEPTH_LABEL}: {depth}. The links this call "
                    "names are stored and the question stays partial: status='partial' is its valid close, and "
                    "its answer carries this depth. ")
            tail = (" (coverage.ledger_status lists them under classes_not_read): depth needs every file of "
                    "a class read whole; a page, a cut or some of its files leave it partly read. Once each class "
                    "is read, the question closes by itself, no second close is needed. Leaving a class on your "
                    "own judgement does not lift the hold.")
            try:
                from core.evidence_depth import task_not_read
                listing = task_not_read(case_dir, found, len(head) + len(tail) + len("Not read: . Read these classes"))
            except Exception:  # noqa: BLE001 - the refusal stands without the listing
                listing = ""
            status_refusal = {"gate": "task_depth_hold", "error": (
                head + (f"Not read: {listing}. Read these classes" if listing else
                        "Read the cheap and medium content classes of those hosts") + tail)}
            derived = "partial"
        elif derived == "answered" and held:
            derived = "partial"
            notes.append("the question is host-wide and stays partial until the cheap and medium content classes "
                         f"of each host in its scope are read; 'partial' is its valid close. {DEPTH_LABEL}: {depth}")
        elif (status in ("answered", "blocked_missing_evidence") and derived != status) \
                or (status == "partial" and derived == "answered"):
            # The parts give the status. While a part is open the close is
            # refused and the open parts are named. With no part open the
            # parts have decided: 'answered' over limited parts alone claims
            # an answer no part holds and is refused with the limited parts
            # named; a blocked or partial request whose parts give
            # 'answered' (a link of the call answered the last open part by
            # its value) is stored under the parts' label, with a note.
            pending = open_parts(found)
            # The umbrella part follows its standard parts: it is neither
            # named nor counted beside them.
            own = [p for p in task_parts if p.get("kind") != "umbrella"] or task_parts
            limited = [p for p in own if p.get("status") == "limited"]
            if pending:
                if part_gate_structural_on():
                    # The structural gate cannot tell which belief answers
                    # which part: each open part's line under parts carries
                    # its type, and the way out is the mapping. The call's
                    # current beliefs that hold no part
                    # and were not sent for one are named: they are stored
                    # as links of the question, and recording them again in
                    # other words closes nothing. A part none of them
                    # answers keeps its own two ways: the belief that states
                    # it, recorded first, or a limitation.
                    holding = {str(c) for p in task_parts if p.get("status") == "answered"
                               for c in p.get("claim_ids") or []}
                    loose = [str(n.get("id")) for n in _current(nodes, dict.fromkeys(
                        str(c) for c in related_claim_ids or [] if c))
                        if str(n.get("id")) not in holding | sent]
                    how = ((f"The beliefs this call names that answer no part ({', '.join(loose[:6])}"
                            + (f", +{len(loose) - 6} more" if len(loose) > 6 else "")
                            + ") are linked to the question, not to a part: name in parts the belief that "
                            "answers each open part and record none of them again; for a part none of them "
                            "answers, record the belief that states it first, or limit it when the evidence "
                            "cannot answer it") if loose else
                           "Name in parts the belief that answers each open part, limit a part the evidence "
                           "cannot answer, or record the belief that states it first")
                else:
                    how = ("Link the belief that answers each open part (it is accepted when it carries what the "
                           "part asks about, even where no value can be read from it; an ip, mac, email, hash or "
                           "domain part needs a belief that states the value), limit a part the evidence cannot "
                           "answer, or record the belief that states it first")
                # The open parts are counted, not listed: their lines stand
                # once under the reply's parts and come first there (the
                # reply's sort), so the text stays whole at any part count
                # and names them by place, never by how a line ends (a
                # withdrawn answer's note follows the state). The umbrella,
                # which follows its standard parts, is not counted.
                settle = [p for p in pending if p.get("kind") != "umbrella"] or pending
                status_refusal = {"gate": "task_parts_open", "error": (
                    f"{status!r} needs every part answered or limited, and {len(settle)} "
                    f"{'is' if len(settle) == 1 else 'are'} open ("
                    + ("the first line under parts" if len(settle) == 1 else
                       f"the first {len(settle)} lines under parts")
                    + "; when parts is cut, parts_not_shown counts the lines left out and a later "
                    "reply lists them once those before them are answered or limited)"),
                    "how": f"{how}; {PARTS_HOW}",
                    "candidates": answer_candidates(case_dir, parts=pending)}
            elif status == "answered":
                status_refusal = {"gate": "task_no_part_answered", "error": (
                    f"'answered' needs a part answered, and none is: every part is limited ({len(limited)} "
                    f"{'part' if len(limited) == 1 else 'parts'}, each listed under parts with its basis)"
                    ". A limited part is answered only by naming its belief for it, "
                    "parts={\"<id>\": {\"claim_ids\": [...]}}; the limitations stand and give the request "
                    "'blocked_missing_evidence'"),
                    "candidates": answer_candidates(case_dir, parts=limited)}
            else:
                notes.append(f"the parts give 'answered', not {status!r}: no part is open "
                             f"({sum(p.get('status') == 'answered' for p in own)} answered, {len(limited)} limited), "
                             "and a request is answered when any part is answered, blocked_missing_evidence when "
                             "none is" + ("; the limited parts stay in the answer as not determined" if limited else ""))
        for p in task_parts:
            if p.get("status") != "open":
                p.pop("awaits", None)       # a settled part waits for no record
        found["status"] = derived
        if refused or status_refusal:
            # Verdicts, the saved list and the printed parts all read the
            # final state against the state at entry, so they cannot
            # disagree. The task is written only when a part or a link
            # changed: a refusal that set nothing leaves the file, and an
            # operator marker in it, as they are.
            was = {str(p.get("id")): p for p in (entry.get("parts") or []) if isinstance(p, dict)}
            moved = [p for p in task_parts if p != was.get(str(p.get("id")))]
            links = [str(c) for c in found.get("related_claim_ids") or []]
            relinked = links != [str(c) for c in entry.get("related_claim_ids") or []]
            changed = bool(moved) or relinked
            if changed:
                found["updated_at"] = _utcnow()
                save_tasks(case_dir, store)
            stored = found["status"] if changed else str(entry.get("status") or "open")

            def _state(p: dict) -> str:
                if p.get("status") == "answered":
                    return ("answered" + (f": {p['value']}" if p.get("value") else "")
                            + f" by {', '.join(p.get('claim_ids') or [])}")
                if p.get("status") == "limited":
                    return f"limited: {(p.get('limitation') or {}).get('basis')}"
                return "open"

            # The reply states each outcome once and keeps every text whole
            # at any part count: ``error`` holds no list that grows with
            # the task (up to 8 parts sent, one verdict per part, as before;
            # above, their counts), the part lines stand once under
            # ``parts``, and the reasons of refused parts are grouped by
            # their text under ``refused``. Lists are what the shared cut
            # of a tool result shortens (agent.toolbox._truncate); a string
            # it never cuts.
            verdicts: list[str] = []
            odd: list[str] = []         # the lines a count cannot carry
            tally = dict.fromkeys(("saved", "stand", "refused", "empty"), 0)
            for key in map(str, parts or {}):
                pid = part_of.get(key)
                p = by_id.get(pid) if pid else None
                if p is None:
                    verdicts.append(f"{key} refused")
                    tally["refused"] += 1
                elif key in refused or key in empty:
                    # A part whose own spec set nothing may still have moved
                    # through another link of the call: named with what
                    # holds it now, never as refused beside a printed answer.
                    what = "refused" if key in refused else "carries neither claim_ids nor a limitation"
                    same = p == was.get(pid)
                    verdicts.append(f"{pid} {what} (stays {p.get('status')})" if same else
                                    f"{pid} {what} as sent, and is {_state(p)} through another link of this call")
                    tally["refused" if key in refused else "empty"] += 1
                    if key in empty or not same:
                        odd.append(verdicts[-1])
                else:
                    same = p == was.get(pid)
                    verdicts.append(f"{pid} stands as stored" if same else f"{pid} saved")
                    tally["stand" if same else "saved"] += 1
            head = verdicts
            if len(verdicts) > 8:
                words = {"saved": ("saved", "saved"), "stand": ("stands as stored", "stand as stored"),
                         "refused": ("refused as sent", "refused as sent"),
                         "empty": ("carries neither claim_ids nor a limitation",
                                   "carry neither claim_ids nor a limitation")}
                head = [f"{len(verdicts)} parts sent: " + ", ".join(
                    f"{n} {words[k][n != 1]}" for k, n in tally.items() if n)]
            if status_refusal:
                head = [*head, f"status {status!r} refused, the task {'is' if changed else 'stays'} {stored!r}"]
            elif changed:
                head = [*head, f"the task is {stored!r}"]
            lines = [f"{p.get('id')} {_state(p)}" for p in moved]
            shown = lines[:8] + ([f"{len(lines) - 8} more (their lines follow the open ones under parts)"]
                                 if len(lines) > 8 else [])
            if relinked:
                shown.append(f"links {', '.join(links[:8]) or 'none'}"
                             + (f", +{len(links) - 8} more" if len(links) > 8 else ""))
            texts = [str(status_refusal["error"])] if status_refusal else []
            how_in = any(PARTS_HOW in str(r.get("error") or "") for r in refused.values())
            # Refused parts grouped by their reason: the text without the
            # shape line and without the part's own lead ("part s3 ('...') "),
            # the part ids in the order sent. A group of one part keeps the
            # text it was refused with, its lead included (the shape line
            # stands once, at the end of the error). Limit: a reason that
            # names its part's own values or beliefs is a group of its own.
            groups: dict[str, list[str]] = {}
            told: dict[str, str] = {}       # a group's reason as its first part was told it
            shown_as: dict[str, str] = {}   # a group's reason as ``refused`` lists it
            for key, r in refused.items():
                text = str(r.get("error") or "")
                bare = text.replace("; " + PARTS_HOW, "").replace(PARTS_HOW, "")
                pid = part_of.get(key, key)
                label = (by_id.get(pid) or {}).get("text")
                lead = next((x for x in (f"part {pid} ({label!r}) ", f"part {pid!r} ", f"part {key!r} ")
                             if bare.startswith(x)), "")
                reason = bare[len(lead):]
                groups.setdefault(reason, []).append(pid)
                told.setdefault(reason, text if key not in part_of or text.startswith("part ")
                                else f"{part_of[key]}: {text}")
                shown_as.setdefault(reason, f"the part {reason}" if lead else reason)
            if len(groups) == 1:
                reason, ids = next(iter(groups.items()))
                texts.append(told[reason] if len(ids) == 1 else f"{', '.join(ids)}: {shown_as[reason]}"
                             if len(ids) <= 8 else
                             f"the {len(ids)} parts refused alike (listed under refused, each stays as it was): "
                             f"{shown_as[reason]}")
            elif groups:
                # The way to a reason the cut left out (the cut's own
                # ``_not_shown`` keys give the count): a part sent alone is
                # one group of one, its text whole in the error (strings are
                # never cut).
                texts.append(f"{len(refused)} parts were refused as sent and stay as they were, for {len(groups)} "
                             "different reasons: each reason stands under refused with its parts, and a part sent "
                             "alone is told its reason in the error")
            if status_refusal and status_refusal.get("how"):
                texts.append(str(status_refusal["how"]))
                how_in = how_in or PARTS_HOW in texts[-1]
            # Each text ends its own sentence or none: the joint adds the
            # one period between two.
            text = ". ".join([*(x.rstrip(".") for x in texts[:-1]), *texts[-1:]])
            # The verdict line leads, then the status sentence, then what
            # the refused parts need, then the general way to settle a part;
            # the shape of parts is shown once, at the end.
            reply: dict[str, Any] = {"success": False}
            gate = next((r["gate"] for r in refused.values() if r.get("gate")), None) \
                or (status_refusal or {}).get("gate")
            if gate:
                reply["gate"] = gate
            reply["error"] = ("; ".join([*head, "saved by this call: " + (", ".join(shown) or "nothing new")])
                              + ". " + text.replace("; " + PARTS_HOW, "").replace(PARTS_HOW, "")
                              + (f"; {PARTS_HOW}" if how_in else ""))
            if len(verdicts) > 8 and odd:
                reply["verdicts"] = odd
            # One reason stands whole in the error, so its group carries only
            # the ids; several each carry their reason.
            if len(groups) == 1 and len(refused) > 8:
                reply["refused"] = [{"part_ids": ids} for ids in groups.values()]
            elif len(groups) > 1:
                reply["refused"] = [{"reason": (
                    told[reason].replace("; " + PARTS_HOW, "").replace(PARTS_HOW, "") if len(ids) == 1
                    else shown_as[reason]), "part_ids": ids} for reason, ids in groups.items()]
            # One list of parts: the open ones first (those a model settles;
            # the umbrella, which follows them, after the rest, except while
            # it is the only open line), then those this call changed, then
            # the rest. The status sentence names the open parts as the
            # first lines.
            changed_ids = {str(p.get("id")) for p in moved}
            standard = any(p.get("kind") != "umbrella" for p in task_parts)
            others_open = any(p.get("kind") != "umbrella" and p.get("status") == "open" for p in task_parts)
            reply["parts"] = summary_lines({"parts": sorted(task_parts, key=lambda p: (
                standard and p.get("kind") == "umbrella" and (others_open or p.get("status") != "open"),
                p.get("status") != "open", str(p.get("id")) not in changed_ids))})
            if notes:
                reply["notes"] = notes
            if status_refusal and "candidates" in status_refusal:
                reply["candidates"] = status_refusal["candidates"]
            if awaiting:
                _store_awaits(case_dir, str(found.get("id")), awaiting)
            return reply
    found["updated_at"] = _utcnow()
    save_tasks(case_dir, store)
    out: dict[str, Any] = {"success": True, "task": found}
    if task_parts:
        out["parts"] = summary_lines(found)
        if notes:
            out["notes"] = notes
    hint = _synthesis_hint(case_dir, found)
    if hint:
        out["synthesis_hint"] = hint
    shape = _answer_shape_hint(case_dir, found)
    if shape:
        out["answer_shape"] = shape
    return out


_SHAPE_HINTS = {
    "count": ("the question asks for a number and the linked beliefs state none: "
              "record the count (a finding, or claim.promote_conclusion naming it) "
              "and link it here"),
    "named": ("the question asks which items and the linked beliefs name none: "
              "state the file names, addresses or identifiers (a conclusion listing "
              "them) and link it here"),
}


def _answer_shape_hint(case_dir, task: dict[str, Any]) -> Optional[str]:
    """An answered question whose linked beliefs lack the shape it asks for
    (a count without a number, nameable items without a name) is told so.
    Advisory: the answer stands either way."""
    if task.get("status") not in ("answered", "partial"):
        return None
    ids = [str(c) for c in (task.get("related_claim_ids") or [])]
    if not ids:
        return None
    try:
        from core.claim_graph import load_graph
        nodes = load_graph(case_dir).get("nodes") or {}
    except Exception:  # noqa: BLE001
        return None
    statements = [str((nodes.get(c) or {}).get("statement") or "") for c in ids]
    try:
        from core.case_config import get_report_language
        language = get_report_language(case_dir)
    except Exception:  # noqa: BLE001
        language = "en"
    from core.answer_synthesis import answer_shape_gap
    return _SHAPE_HINTS.get(answer_shape_gap(str(task.get("text") or ""), statements, language))


def _synthesis_hint(case_dir, task: dict[str, Any]) -> Optional[str]:
    """An answer that rests on individual claims only, with no conclusion
    among them, is told how to become one statement. Advisory: the answer
    stands either way. Not emitted with ATLAS_ANSWER_COMPOSE on: the report
    composes the answer's wording from the linked beliefs, which is what
    the hint existed for."""
    if task.get("status") not in ("answered", "partial"):
        return None
    from core.answer_synthesis import compose_on
    if compose_on():
        return None
    ids = [str(c) for c in (task.get("related_claim_ids") or [])]
    if not ids:
        return None
    try:
        from core.claim_graph import load_graph
        nodes = load_graph(case_dir).get("nodes") or {}
    except Exception:  # noqa: BLE001
        return None
    if any((nodes.get(c) or {}).get("kind") == "conclusion" for c in ids):
        return None
    return (
        "The answer rests on individual claims. claim.promote_conclusion "
        "records the one statement that answers this question with these "
        "claims as its support, so the report's answer reads as a conclusion "
        "rather than a list of observations; then link the conclusion id here."
    )


def _unrelated_support(case_dir, task_text: str, claim_ids) -> Optional[list[str]]:
    """The ids given when none of them relates to the question; None when
    at least one does (or the question is general)."""
    ids = [str(c) for c in (claim_ids or []) if c]
    if not ids:
        return None
    try:
        from core.answer_synthesis import is_general_question
        if is_general_question(task_text):
            return None
    except Exception:  # noqa: BLE001
        pass
    try:
        from core.claim_graph import load_graph
        nodes = load_graph(case_dir).get("nodes") or {}
    except Exception:  # noqa: BLE001
        return None
    from core.answer_synthesis import speaks_to
    related = [cid for cid in ids if cid in nodes and speaks_to(
        task_text, str(nodes[cid].get("statement") or ""), str(nodes[cid].get("host") or ""))]
    return None if related or not any(c in nodes for c in ids) else ids


@_locked
def repair_unsupported_answers(case_dir: str | os.PathLike, claim_id: str = "") -> list[str]:
    """Reopen tasks marked answered/partial that no current belief supports.

    Runs at close-out over every task, and at a withdrawal over the tasks
    that cite the withdrawn belief (``claim_id``, core.claim_graph.supersede):
    a question shown answered by a belief the run took back would get no
    more work for the rest of the run. The contract in ``update_task``
    prevents new cases of this; the repair covers stores written before it
    existed and beliefs that were later withdrawn. Returns the ids it
    reopened.
    """
    if not tasks_path(case_dir).is_file():
        return []
    store = load_tasks(case_dir)
    reopened: list[str] = []
    nodes = _graph_nodes(case_dir)
    parts_changed = False
    touched: set[int] = set()                 # tasks whose parts this call changed
    if claim_id:
        # A part that waited for a record again of the withdrawn belief
        # waits no more: the supersession its step names is refused now.
        for t in store.get("tasks") or []:
            for p in (t.get("parts") or []) if isinstance(t, dict) else []:
                if isinstance(p, dict) and _drop_awaited(p, claim_id):
                    parts_changed = True
                    touched.add(id(t))
    # Read before clear_gone empties the parts that held it. A part whose
    # printed value was read from the withdrawn belief is in scope though
    # another belief holds it now and the task's links were replaced.
    scope = {id(t) for t in store.get("tasks") or []
             if isinstance(t, dict) and (not claim_id or claim_id in _support_ids(t) or any(
                 isinstance(p, dict) and str(p.get("value_from") or "") == claim_id for p in t.get("parts") or []))}
    hosts = _known_hosts(case_dir) if claim_id and scope else []
    for t in store.get("tasks") or []:
        if id(t) in scope and t.get("parts"):
            from core.request_parts import clear_gone, note_withdrawn
            if claim_id:
                # The withdrawal takes back the value the belief gave
                # (request_parts.note_withdrawn), before the part forgets it.
                was = json.dumps(t.get("parts"), sort_keys=True, default=str)
                note_withdrawn(t, claim_id, nodes, hosts)
                if was != json.dumps(t.get("parts"), sort_keys=True, default=str):
                    parts_changed = True
                    touched.add(id(t))
            if clear_gone(t, nodes):
                parts_changed = True
                touched.add(id(t))
            new_status = effective_status(case_dir, t,
                                          loaded="" if id(t) in touched else str(t.get("status") or ""))
            if new_status != t.get("status"):
                t["status"] = new_status
                t["updated_at"] = _utcnow()
                parts_changed = True
    for t in store.get("tasks") or []:
        if id(t) not in scope or t.get("status") not in ("answered", "partial"):
            continue
        # A part answered holds the belief that answers it (clear_gone above
        # reopened the parts whose belief is gone): it supports the answer
        # as a related id does, so a close made through parts alone stands.
        if active_support(case_dir, _support_ids(t)):
            continue
        was = t.get("status")
        t["status"] = "reopened"
        t["note"] = ((f"reopened when {claim_id} was withdrawn: marked " if claim_id
                      else "reopened at close-out: marked ")
                     + f"{was} without any current supporting belief")
        t["updated_at"] = _utcnow()
        reopened.append(str(t.get("id")))
    if reopened or parts_changed:
        save_tasks(case_dir, store)
    return reopened


@_locked
def supersede_task(
    case_dir: str | os.PathLike,
    old_task_id: str,
    new_task_id: str,
) -> dict[str, Any]:
    """Explicitly mark ``old_task_id`` as dropped in favor of ``new_task_id``.

    Never called by fuzzy/similarity logic — reconcile only drops inbox lines
    that disappeared from CASE.md without inventing ``superseded_by`` links.
    """
    if not old_task_id or not new_task_id:
        return {"success": False, "error": "old_task_id and new_task_id required"}
    if old_task_id == new_task_id:
        return {"success": False, "error": "cannot supersede a task with itself"}
    store = load_tasks(case_dir)
    by_id = {t.get("id"): t for t in (store.get("tasks") or []) if isinstance(t, dict)}
    old = by_id.get(old_task_id)
    new = by_id.get(new_task_id)
    if old is None:
        return {"success": False, "error": f"unknown task id: {old_task_id}"}
    if new is None:
        return {"success": False, "error": f"unknown task id: {new_task_id}"}
    old["status"] = "dropped"
    old["superseded_by"] = new_task_id
    old["updated_at"] = _utcnow()
    save_tasks(case_dir, store)
    return {"success": True, "task": old, "superseded_by": new_task_id}


@_locked
def add_derived_task(
    case_dir: str | os.PathLike,
    text: str,
    *,
    related_claim_ids: Optional[list[str]] = None,
) -> dict[str, Any]:
    """Create a system-derived revisit task (exact-text dedupe only).

    Applies DERIVED_PREFIX here rather than trusting each caller: the prefix is
    what stops reconcile_case_md from dropping the task.
    """
    text = (text or "").strip()
    if not text:
        return {"success": False, "error": "empty derived task text"}
    if not text.lstrip().lower().startswith(DERIVED_PREFIX):
        text = f"{DERIVED_PREFIX} {text}"
    store = load_tasks(case_dir)
    fp = fingerprint_text(text)
    for t in store.get("tasks") or []:
        if fingerprint_text(t.get("text") or "") == fp:
            return {"success": True, "task": t, "created": False}
    task = _make_task(store, text, status="open")
    if related_claim_ids:
        task["related_claim_ids"] = list(dict.fromkeys(related_claim_ids))
    store.setdefault("tasks", []).append(task)
    save_tasks(case_dir, store)
    return {"success": True, "task": task, "created": True}


@_locked
def reopen_tasks_for_claims(
    case_dir: str | os.PathLike,
    claim_ids: list[str],
) -> dict[str, Any]:
    """Set answered tasks linked to claim_ids → reopened."""
    if not claim_ids:
        return {"reopened": [], "skipped": []}
    want = set(claim_ids)
    store = load_tasks(case_dir)
    reopened: list[str] = []
    skipped: list[str] = []
    now = _utcnow()
    for t in store.get("tasks") or []:
        related = set(t.get("related_claim_ids") or [])
        if not related & want:
            continue
        if t.get("status") == "answered":
            t["status"] = "reopened"
            t["updated_at"] = now
            reopened.append(t["id"])
        else:
            skipped.append(t.get("id") or "")
    if reopened:
        save_tasks(case_dir, store)
    return {"reopened": reopened, "skipped": skipped}


@_locked
def recheck_limitations(case_dir: str | os.PathLike) -> tuple[dict[str, list[str]], list[str]]:
    """Judge every part limitation an analyst recorded again, by the gate
    that admitted it (_limitation_refusal) and against the case as it stands
    now: the contents index, the access plan, the brief and the case's own
    trace. A limitation is the gate's verdict at the time it was recorded;
    one the gate refuses today is none, so its part is open again and the
    task's status follows its parts.

    Left alone: the limitations code wrote (the umbrella's, a host closed
    as not affected), which follow their own rules, and an examined or
    unreadable limitation none of whose cited calls is in the trace (a
    trace that does not hold the calls says nothing about them, as for the
    recount), and a limitation the gate fails on (an error is no verdict:
    the part stays limited and is named, the others are judged). A function
    of those inputs alone, so a second pass changes nothing. Returns
    ({task id: [part ids reopened]}, ["task id/part id: error" of each
    part the gate could not judge])."""
    if not tasks_path(case_dir).is_file():
        return {}, []
    from core.request_parts import NOT_AFFECTED_PREFIX, derive_status, settle_umbrella
    store = load_tasks(case_dir)
    todo = [(t, p) for t in store.get("tasks") or [] if t.get("status") != "dropped"
            for p in t.get("parts") or []
            if isinstance(p, dict) and p.get("status") == "limited" and p.get("kind") != "umbrella"
            and isinstance(p.get("limitation"), dict)
            and not str(p["limitation"].get("reason") or "").startswith(NOT_AFFECTED_PREFIX)]
    if not todo:
        return {}, []
    # What the gate reads, loaded once for the pass.
    try:
        from core.artifact_value import known_artifacts
        known = known_artifacts(case_dir)
    except Exception:  # noqa: BLE001
        known = {}
    try:
        from core.execution_log import trace_entries
        entries = trace_entries(case_dir) or []
    except Exception:  # noqa: BLE001
        entries = []
    # Keyed as the live log's index is (LogIndex.by_call_id): the last
    # entry of a call id.
    by_call = {e.get("call_id"): e for e in entries if e.get("call_id") is not None}
    calls = [e for e in entries if e.get("type") == "tool_call"]
    try:
        from core.coverage_ledger import _read_attempts
        attempts = _read_attempts(Path(case_dir).resolve(), calls)
    except Exception:  # noqa: BLE001
        attempts = []
    try:
        from core.evidence_access import media_hosts
        media = media_hosts(case_dir)
    except Exception:  # noqa: BLE001
        media = None
    reopened: dict[str, list[str]] = {}
    unjudged: list[str] = []
    why: dict[str, str] = {}
    looks: dict = {}
    for t, p in todo:
        lim = p["limitation"]
        tid = str(t.get("id") or "")
        basis, ids = str(lim.get("basis") or ""), list(lim.get("call_ids") or [])
        if basis in ("examined", "unreadable") and not any(c in by_call or str(c) in by_call for c in ids):
            continue
        try:
            refuse = _limitation_refusal(case_dir, p, basis, str(lim.get("reason") or ""), ids, known=known,
                                         by_call=by_call, attempts=attempts, media=media, entries=calls,
                                         looks=looks)
        except Exception as exc:  # noqa: BLE001 - one part's error leaves the other parts their verdict
            unjudged.append(f"{tid}/{p.get('id')}: {str(exc)[:120]}")
            continue
        if not refuse:
            continue
        p["status"], p["limitation"] = "open", {}
        reopened.setdefault(tid, []).append(str(p.get("id")))
        why.setdefault(tid, f"{p.get('id')} was limited as {basis}: {refuse[:200]}")
    if not reopened:
        return {}, unjudged
    now = _utcnow()
    for t in store.get("tasks") or []:
        tid = str(t.get("id") or "")
        if tid in reopened:
            settle_umbrella(t)
            t["status"] = derive_status(t)
            t["note"] = f"limitation no longer holds, part open again: {why[tid]}"
            t["updated_at"] = now
    save_tasks(case_dir, store)
    return reopened, unjudged


@_locked
def restore_tasks_for_claims(
    case_dir: str | os.PathLike,
    claim_ids: list[str],
    current_ids: set[str] | frozenset[str],
    gone_ids: set[str] | frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """The mirror of ``reopen_tasks_for_claims``: a task reopened because a
    belief it rests on went under review is answered again once every
    belief it rests on is current. ``current_ids`` are the graph's current
    beliefs; ``gone_ids`` the superseded and withdrawn ones, which a task
    keeps in its links by design and which hold nothing open; a task
    linked to a belief still under review stays reopened."""
    if not claim_ids or not tasks_path(case_dir).is_file():
        return {"restored": [], "skipped": []}
    want = set(claim_ids)
    store = load_tasks(case_dir)
    restored: list[str] = []
    skipped: list[str] = []
    now = _utcnow()
    for t in store.get("tasks") or []:
        related = set(t.get("related_claim_ids") or [])
        if not related & want or t.get("status") != "reopened":
            continue
        live = related - set(gone_ids)
        if live and live <= set(current_ids):
            t["status"] = "answered"
            t["updated_at"] = now
            restored.append(t["id"])
        else:
            skipped.append(t.get("id") or "")
    if restored:
        save_tasks(case_dir, store)
    return {"restored": restored, "skipped": skipped}


@_locked
def carry_links_on_supersede(case_dir: str | os.PathLike, old_id: str,
                             new_id: str, refused: list[str] | None = None) -> list[str]:
    """A task answered by a belief stays answered by the belief that
    replaces it: every task linked to ``old_id`` gains ``new_id``. The old
    id stays for the record; the answer projection skips gone beliefs.

    An open part whose link of ``old_id`` was refused with a record again
    as the way on (``awaits``, set by update_task) is linked to ``new_id``
    as the analyst's own update links it, every gate included, in one
    update per task: the record the refusal asked for answers the part in
    the call that makes it. A refused link leaves the part open (and
    waiting again when its refusal names a record again of ``new_id``);
    each such task's parts and the update's refusal whole, one line per
    reason, are appended to ``refused``, for the reply of the call that
    superseded.
    Returns the ids of the tasks changed."""
    if not old_id or not new_id or old_id == new_id or not tasks_path(case_dir).is_file():
        return []
    store = load_tasks(case_dir)
    changed: list[str] = []
    waiting: dict[str, list[str]] = {}
    now = _utcnow()
    nodes = _graph_nodes(case_dir)
    hosts = _known_hosts(case_dir)
    for t in store.get("tasks") or []:
        if not isinstance(t, dict):
            continue
        related = [str(c) for c in (t.get("related_claim_ids") or [])]
        if old_id in related and new_id not in related:
            related.append(new_id)
            t["related_claim_ids"] = related
            t["updated_at"] = now
            changed.append(str(t.get("id")))
        if t.get("parts"):
            from core.request_parts import carry, derive_status
            if carry(t, old_id, new_id, nodes, known_hosts=hosts):
                t["status"] = derive_status(t)
                t["updated_at"] = now
                if str(t.get("id")) not in changed:
                    changed.append(str(t.get("id")))
            for p in t["parts"]:
                if isinstance(p, dict) and _drop_awaited(p, old_id):
                    if p.get("status") == "open":
                        waiting.setdefault(str(t.get("id")), []).append(str(p.get("id")))
                    if str(t.get("id")) not in changed:
                        changed.append(str(t.get("id")))
    if changed:
        save_tasks(case_dir, store)
    for tid, pids in waiting.items():
        r = update_task(case_dir, tid, parts={pid: {"claim_ids": [new_id]} for pid in pids})
        if refused is None or r.get("success"):
            continue
        t = next((x for x in load_tasks(case_dir).get("tasks") or [] if isinstance(x, dict)
                  and str(x.get("id")) == tid), {})
        still = [str(p.get("id")) for p in t.get("parts") or []
                 if isinstance(p, dict) and str(p.get("id")) in pids and p.get("status") == "open"]
        # Parts refused for different reasons carry them only in the
        # update's ``refused`` groups (its error then points there), and the
        # reply of the call that superseded has no such field: one line per
        # group, each with its reason whole and the shape line on the last.
        lead = f": not answered by {new_id}, its link was refused: "
        groups = [(ids, str(g["reason"])) for g in r.get("refused") or [] if isinstance(g, dict) and g.get("reason")
                  for ids in [[str(p) for p in g.get("part_ids") or [] if str(p) in still]] if ids]
        if not groups:
            if still:
                refused.append(f"{tid} {', '.join(still)}{lead}{r.get('error')}")
            continue
        lines = [f"{tid} {', '.join(ids)}{lead}{reason}" for ids, reason in groups]
        if PARTS_HOW in str(r.get("error") or ""):
            lines[-1] += "; " + PARTS_HOW
        refused.extend(lines)
    return changed


def parts_answered_by(case_dir: str | os.PathLike, claim_id: str) -> list[str]:
    """"<task id> <part id>" for each part ``claim_id`` answers: what a
    record that supersedes another says it answers now (the parts carried
    to it and those that waited for it, carry_links_on_supersede)."""
    if not claim_id or not tasks_path(case_dir).is_file():
        return []
    return [f"{t.get('id')} {p.get('id')}" for t in load_tasks(case_dir).get("tasks") or [] if isinstance(t, dict)
            for p in t.get("parts") or [] if isinstance(p, dict) and p.get("status") == "answered"
            and claim_id in (p.get("claim_ids") or [])]


# Token glue for finding→task auto-link (not task-text fuzzy merge).
_LINK_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "that", "this", "into", "onto",
    "was", "were", "are", "been", "being", "have", "has", "had", "not",
    "any", "all", "via", "per", "over", "under", "about", "after", "before",
    "investigate", "determine", "whether", "check", "find", "review",
    "analyze", "analyse", "confirm", "identify", "evidence", "activity",
    "event", "events", "host", "user", "system", "file", "files", "log",
    "logs", "case", "question", "request", "please", "what", "when", "where",
    "which", "who", "how", "did", "does", "there", "their", "them",
})


def link_tokens(text: str) -> set[str]:
    """Tokenize text for task<->finding / task<->path soft matching."""
    toks = set(re.findall(r"[a-z0-9][a-z0-9._-]{2,}", (text or "").casefold()))
    return {t.strip("._-") for t in toks if t.strip("._-") not in _LINK_STOPWORDS}


# Alias for call sites that import the private name.
_link_tokens = link_tokens


def _task_link_score(task_text: str, statement: str, host: str = "") -> float:
    """Overlap score between an inbox task and a recorded finding statement."""
    task_toks = link_tokens(task_text)
    stmt_toks = link_tokens(statement) | link_tokens(host)
    if not task_toks or not stmt_toks:
        return 0.0
    overlap = task_toks & stmt_toks
    if not overlap:
        return 0.0
    # Prefer distinctive tokens (hostnames, accounts, technique-ish ids).
    weight = sum(2.0 if len(t) >= 6 else 1.0 for t in overlap)
    return weight


@_locked
def link_claim_to_tasks(
    case_dir: str | os.PathLike,
    claim_id: str,
    *,
    statement: str = "",
    host: str = "",
    persist: bool = True,
) -> dict[str, Any]:
    """Attach a claim_id to matching actionable tasks (auto progress link).

    Matching is token-overlap on task text vs finding statement/host — not a
    fuzzy merge of inbox wording. The question of a single-question case
    always receives the claim while it is open. Does **not** mark tasks answered and does
    not touch the parts; bumps ``open`` → ``in_progress`` when a claim lands.
    """
    if not claim_id:
        return {"linked": [], "skipped": True, "reason": "empty_claim_id"}
    if not tasks_path(case_dir).is_file():
        return {"linked": [], "skipped": True, "reason": "no_task_store"}

    store = load_tasks(case_dir)
    actionable = [
        t for t in (store.get("tasks") or [])
        if isinstance(t, dict) and t.get("status") in _ACTIONABLE
    ]
    if not actionable:
        return {"linked": [], "skipped": True, "reason": "no_actionable_tasks"}

    # A link means "this belief helps answer that question": the same rule
    # the report's answers use. Word overlap alone links a note about a log's
    # format to an exfiltration question, or a bare count to "what type of
    # attack", and the report then answers with them.
    try:
        from core.answer_synthesis import _shares_act, lead_sentence, speaks_to
    except Exception:  # noqa: BLE001
        _shares_act = lambda q, s: False  # noqa: E731
        lead_sentence = lambda s: str(s or "")  # noqa: E731
        speaks_to = lambda q, s, h="", strict=False: True  # noqa: E731
    scored: list[tuple[float, dict[str, Any]]] = []
    lead = lead_sentence(statement)
    for t in actionable:
        text = str(t.get("text") or "")
        sc = _task_link_score(text, lead, host)      # overlap in the assertion, not in a caveat
        # the subject must agree (a VPN question is not answered by an RDP
        # logon just because both are authentications), and then either the
        # act or a distinctive shared word in the assertion itself
        if speaks_to(text, statement, host, strict=True) and (_shares_act(text, lead) or sc >= 2.0):
            scored.append((max(sc, 2.0), t))
    if not scored:
        # The fallback is for a case with one question: every belief of the
        # run is about it. With several questions the last one still open
        # would collect every claim that speaks to none of them. A derived
        # revisit is no question of the brief and does not count.
        questions = [t for t in (store.get("tasks") or []) if isinstance(t, dict)
                     and t.get("status") != "dropped"
                     and not str(t.get("text") or "").lstrip().lower().startswith(DERIVED_PREFIX)]
        if len(questions) == 1 and questions[0].get("status") in _ACTIONABLE:
            scored = [(1.0, questions[0])]

    linked: list[str] = []
    now = _utcnow()
    for _sc, t in scored:
        related = list(t.get("related_claim_ids") or [])
        if claim_id not in related:
            related.append(claim_id)
            t["related_claim_ids"] = related
            linked.append(str(t.get("id")))
        if t.get("status") == "open":
            t["status"] = "in_progress"
        # Record-time linking does not touch the parts: only the analyst's
        # own update closes one. A binding made here by the first belief that
        # carried a value of the part's kind closed questions with claims
        # about other things, at any tier, and later closes could not undo it.
        t["updated_at"] = now

    if linked and persist:
        save_tasks(case_dir, store)
    return {
        "linked": linked,
        "skipped": not linked,
        "candidates_scored": len(scored),
    }


@_locked
def reconcile_case_md(
    case_dir: str | os.PathLike,
    *,
    persist: bool = True,
    case_id: str = "",
    rescope_settled: bool = False,
) -> dict[str, Any]:
    """Reconcile CASE.md investigation requests with the task store.

    Deterministic exact-match only. Different wording → new task. The
    standard parts of an open task follow the linked hosts on every
    reconcile; those of an answered or partial task only with
    ``rescope_settled`` (the run's intake), so a read path (the dashboard's
    poll) never reopens a finished case.
    """
    root = Path(case_dir).resolve()
    md = read_case_markdown(root)
    items = brief_request_items(md)
    requests = [item["text"] for item in items]
    children_of = {item["text"]: list(item.get("children") or []) for item in items}
    whole = {item["text"] for item in items if item.get("whole")}
    # The request's first physical line is what an earlier reader stored:
    # a task written that way is the same request, cut short.
    first_line_of = {item["text"]: item["first_line"] for item in items
                     if item.get("first_line") and item["first_line"] != item["text"]}
    store = load_tasks(root)
    # Persist only when the store actually changes. Every dashboard read
    # reconciles, and rewriting an identical store on each read is not just
    # waste: with a change feed announcing writes to the pages that read,
    # it is a loop.
    changed = not tasks_path(root).is_file()
    if case_id:
        if store.get("case_id") != case_id:
            store["case_id"] = case_id
            changed = True
    elif not store.get("case_id"):
        store["case_id"] = root.name
        changed = True

    # Index existing non-dropped tasks by fingerprint (first wins).
    by_fp: dict[str, dict[str, Any]] = {}
    for t in store.get("tasks") or []:
        if t.get("status") == "dropped":
            continue
        fp = fingerprint_text(t.get("text") or "")
        if fp and fp not in by_fp:
            by_fp[fp] = t

    seen_fps: set[str] = set()
    added: list[str] = []
    matched: list[str] = []
    now = _utcnow()

    extended: list[str] = []
    for text in requests:
        fp = fingerprint_text(text)
        if not fp:
            continue
        seen_fps.add(fp)
        existing = by_fp.get(fp)
        if existing is None and text in first_line_of:
            short = by_fp.get(fingerprint_text(first_line_of[text]))
            if short is not None:
                # The stored task holds the request's first line only: it
                # takes the whole request. Its answer was earned against
                # the first line, so an answered or partial task reopens
                # with its beliefs kept as candidates.
                short["text"] = text
                if short.get("status") in ("answered", "partial"):
                    short["status"] = "reopened"
                    short["note"] = ("text extended; earlier answer covered its "
                                     "first line")
                short["updated_at"] = now
                by_fp[fp] = short
                extended.append(short["id"])
                changed = True
                existing = short
        if existing is not None:
            # Revive dropped-equivalent: if somehow matched a dropped task, reopen
            if existing.get("status") == "dropped":
                existing["status"] = "open"
                existing["updated_at"] = now
                changed = True
            matched.append(existing["id"])
        else:
            task = _make_task(store, text, status="open")
            store.setdefault("tasks", []).append(task)
            by_fp[fp] = task
            added.append(task["id"])
            changed = True

    # Every request has its parts (the deterministic split here; a writer
    # path may replace it with the model's), and its status follows them.
    from core.request_parts import assign, ensure_parts, ensure_standard_parts, retype_parts
    computer_hosts: list[str] | None = None
    nodes: dict[str, dict] | None = None
    for t in store.get("tasks") or []:
        if not isinstance(t, dict) or t.get("status") == "dropped":
            continue
        fresh = ensure_parts(t, children_of.get(str(t.get("text") or "")),
                             whole=str(t.get("text") or "") in whole)
        retyped = False
        if fresh:
            changed = True
        elif retype_parts(t, children_of.get(str(t.get("text") or "")),
                          whole=str(t.get("text") or "") in whole):
            # Parts typed under an older split version took the current
            # typing: saved, but not ``fresh``. The assignment below is for
            # parts newly written for a closed task; run over re-typed parts
            # it would let record-time links close their open ones.
            changed = True
            retyped = True
        if any(isinstance(p, dict) and p.get("kind") == "umbrella" for p in t.get("parts") or []):
            if computer_hosts is None:
                computer_hosts = _computer_hosts(root)
            if ensure_standard_parts(t, computer_hosts,
                                     rescope=rescope_settled or t.get("status") not in ("answered", "partial")):
                changed = True
                fresh = True
        if fresh and t.get("related_claim_ids") and t.get("status") in ("answered", "partial"):
            # Parts written for a task the analyst already closed are answered
            # by its beliefs where they can be: a store written before parts
            # existed keeps the answers its close carried. An open task's
            # links are record-time links and close nothing here.
            if nodes is None:
                nodes = _graph_nodes(root)
            assign(t, nodes, t.get("related_claim_ids") or [], known_hosts=_known_hosts(root),
                   lenient=True)
        # The load's status stands for parts this pass left as loaded; new,
        # re-typed or re-scoped parts (a task that just became host-wide)
        # are asked the hold again.
        new_status = effective_status(root, t, loaded="" if fresh or retyped else str(t.get("status") or ""))
        if new_status != t.get("status"):
            t["status"] = new_status
            changed = True

    # A line removed from CASE.md drops its task. But "nothing parsed" is not
    # "every line was removed": an empty, absent, renamed-heading or prose-only
    # CASE.md yields zero requests, and dropping on that wipes the entire
    # actionable queue — in_progress tasks and their related_claim_ids included
    # — on the hot path of every run, with nothing said. Five of the nine
    # shipped case briefs parse to zero or to prose. So reconciliation only
    # removes work when the brief actually produced work to compare against.
    dropped: list[str] = []
    # An unclosed fenced block hides every request after it: what parsed is
    # then not the brief, and dropping on it would remove the hidden requests'
    # tasks with their claim links. A request removed for real lingers until
    # the block is closed, the cheaper error.
    fence = unclosed_fence(md)
    drops_skipped = bool(requests and fence)
    if drops_skipped:
        import logging
        logging.getLogger(__name__).warning(
            "reconcile_case_md: CASE.md under %s opens a fenced block at line %s "
            "that never closes; no task dropped until it is closed.",
            root, fence["line"],
        )
    elif requests:
        for t in store.get("tasks") or []:
            fp = fingerprint_text(t.get("text") or "")
            if fp in seen_fps or t.get("status") not in _DROPPABLE:
                continue
            # Derived revisit texts are not CASE.md lines, so their absence from
            # the brief is not a removal. add_derived_task guarantees the marker.
            if (t.get("text") or "").lstrip().lower().startswith(DERIVED_PREFIX):
                continue
            t["status"] = "dropped"
            t["updated_at"] = now
            dropped.append(t["id"])
            changed = True
    elif any(t.get("status") in _DROPPABLE for t in store.get("tasks") or []):
        import logging
        logging.getLogger(__name__).warning(
            "reconcile_case_md: CASE.md under %s yielded no investigation "
            "requests; leaving the existing task queue untouched. Put bullets "
            "under '## Investigation Requests' if work should be reconciled.",
            root,
        )

    if persist and changed:
        save_tasks(root, store)

    # Access-stage repair: staged disk cannot remain blocked_missing_evidence.
    repaired: list[str] = []
    try:
        fix = repair_tasks_against_access(root, persist=persist)
        repaired = list(fix.get("repaired") or [])
        if repaired:
            store = load_tasks(root)
    except Exception:
        pass

    return {
        "success": True,
        "requests_parsed": len(requests),
        "added": added,
        "extended": extended,
        "matched": matched,
        "dropped": dropped,
        "withdrawn": dropped,  # deprecated alias (task status is "dropped")
        "unclosed_fence": fence,
        "drops_skipped": drops_skipped,
        "repaired_access": repaired,
        "tasks": list(store.get("tasks") or []),
        "counts": {
            "total": len(store.get("tasks") or []),
            "added": len(added),
            "matched": len(matched),
            "dropped": len(dropped),
            "withdrawn": len(dropped),
            "actionable": sum(
                1 for t in (store.get("tasks") or [])
                if t.get("status") in _ACTIONABLE
            ),
        },
    }
