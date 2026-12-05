"""CASE.md Evidence Links — investigator host/path map for Atlas.

CASE.md stays the work inbox. An optional ``## Evidence Links`` section
gives a *simple* host <-> path <-> kind map so Plane A / orchestrator / brief
do not invent layouts or confuse the host names a log export uses with
image folder names.

User-facing format (table preferred):

```markdown
## Evidence Links

| Label | Kind | Path | Notes |
|-------|------|------|-------|
| WS01 | disk | evidence/WS01/WS01.vmdk | VMware descriptor |
| ws01.example.local | alias | WS01 | the name the log exports use for WS01 |
| jane.doe | principal | | account under investigation |
| exports | tabular | evidence/ | case-root CSV/XLSX exports |
```

Bullet form also accepted:

```markdown
- WS01 | disk | evidence/WS01/WS01.vmdk | descriptor
- ws01 -> WS01 | alias | | name in the log exports
```

Kinds: ``disk``, ``memory``, ``pcap``, ``tabular``, ``evtx``, ``alias``,
``principal``, ``other`` (unknown kinds stored as ``other``).
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from core.evidence_profile import EVIDENCE_SUFFIXES

SCHEMA_VERSION = "1.0"
LINKS_NAME = "evidence_links.json"

_SECTION_HEADINGS = frozenset({
    "evidence links",
    "evidence map",
    "evidence",
    "evidence files",
    "evidence sources",
    "hosts and evidence",
    "hosts & evidence",
    "evidence inventory",  # legacy heading — table/rows still useful as links
})

# An angle-bracket token is a template placeholder, never a host or a path.
_PLACEHOLDER_RE = re.compile(r"<[^<>\s]+>")
_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*$")
_ALIAS_ARROW_RE = re.compile(
    r"^\s*(.+?)\s*(?:->|→|=)\s*(.+?)\s*$"
)
_VALID_KINDS = frozenset({
    "disk", "memory", "pcap", "tabular", "evtx", "alias",
    "principal", "other", "file", "email", "live",
})


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def links_path(case_dir: str | os.PathLike) -> Path:
    return Path(case_dir).resolve() / ".atlas" / LINKS_NAME


def empty_links(case_id: str = "") -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id or "",
        "updated_at": _utcnow(),
        "source": "empty",
        "entries": [],
        "aliases": {},
        "hosts": [],
        "paths": [],
        "principals": [],
    }


def load_evidence_links(case_dir: str | os.PathLike) -> dict[str, Any]:
    path = links_path(case_dir)
    if not path.is_file():
        return empty_links(Path(case_dir).name)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return empty_links(Path(case_dir).name)
    if not isinstance(data, dict):
        return empty_links()
    data.setdefault("entries", [])
    data.setdefault("aliases", {})
    data.setdefault("hosts", [])
    data.setdefault("paths", [])
    data.setdefault("principals", [])
    return data


def save_evidence_links(
    case_dir: str | os.PathLike, data: dict[str, Any],
) -> Path:
    root = Path(case_dir).resolve()
    path = links_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(data)
    payload["schema_version"] = SCHEMA_VERSION
    payload["case_id"] = payload.get("case_id") or root.name
    payload["updated_at"] = _utcnow()
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path


def _norm_kind(kind: str) -> str:
    k = (kind or "other").strip().casefold().replace(" ", "_")
    aliases = {
        "image": "disk",
        "vmdk": "disk",
        "e01": "disk",
        "hdd": "disk",
        "csv": "tabular",
        "xlsx": "tabular",
        "logs": "tabular",
        "eventlog": "evtx",
        "winevt": "evtx",
        "user": "principal",
        "account": "principal",
        "identity": "principal",
        "aka": "alias",
        "same_as": "alias",
    }
    k = aliases.get(k, k)
    return k if k in _VALID_KINDS else "other"


def _norm_path(path: str, case_dir: Optional[Path] = None) -> str:
    p = (path or "").strip().strip("`").replace("\\", "/")
    if not p or p in ("—", "-", "–", "n/a", "na", "."):
        return ""
    if p.startswith("./"):
        p = p[2:]
    # Absolute under case → make relative
    if case_dir and os.path.isabs(p):
        try:
            p = str(Path(p).resolve().relative_to(case_dir.resolve()))
        except Exception:
            pass
    if not p.startswith("evidence/") and not p.startswith("analysis/"):
        # A bare relative path (WS01/foo.vmdk) or a bare evidence file name
        # (any suffix the profile classes) lives under evidence/; a bare
        # name with another suffix (ws01.example.com) is an alias target.
        if "/" in p or Path(p).suffix.lower() in EVIDENCE_SUFFIXES:
            p = f"evidence/{p}" if not p.startswith("evidence") else p
    return p


def _split_row_cells(line: str) -> list[str]:
    s = line.strip()
    if not s.startswith("|"):
        return []
    parts = [c.strip() for c in s.strip("|").split("|")]
    return parts


def _is_separator_row(cells: list[str]) -> bool:
    if not cells:
        return False
    return all(re.fullmatch(r":?-{3,}:?", c or "") for c in cells)


def _parse_entry(
    label: str,
    kind: str,
    path: str,
    notes: str = "",
    *,
    case_dir: Optional[Path] = None,
) -> Optional[dict[str, Any]]:
    label = (label or "").strip().strip("`")
    if _PLACEHOLDER_RE.search(label) or _PLACEHOLDER_RE.search(path or ""):
        return None            # a template example row (<HOST>, <image>), not a link
    kind_n = _norm_kind(kind)
    notes = (notes or "").strip()
    path_n = _norm_path(path, case_dir)

    # Alias shorthand in label: "ws01 -> WS01"
    if kind_n == "alias" or "->" in label or "→" in label or (
            kind_n == "other" and _ALIAS_ARROW_RE.match(label)):
        m = _ALIAS_ARROW_RE.match(label)
        if m:
            return {
                "label": m.group(1).strip(),
                "kind": "alias",
                "path": "",
                "alias_of": m.group(2).strip(),
                "notes": notes,
            }
        if path_n and not path_n.startswith("evidence/"):
            # path column holds canonical host
            return {
                "label": label,
                "kind": "alias",
                "path": "",
                "alias_of": path.strip().strip("`"),
                "notes": notes,
            }

    if kind_n == "alias" and path_n and not path_n.startswith("evidence/"):
        return {
            "label": label,
            "kind": "alias",
            "path": "",
            "alias_of": path.strip().strip("`"),
            "notes": notes,
        }

    if not label:
        return None
    return {
        "label": label,
        "kind": kind_n,
        "path": path_n,
        "alias_of": "",
        "notes": notes,
    }


def parse_evidence_links(
    markdown: str,
    *,
    case_dir: Optional[str | os.PathLike] = None,
) -> dict[str, Any]:
    """Parse Evidence Links section from CASE.md markdown text."""
    root = Path(case_dir).resolve() if case_dir else None
    entries: list[dict[str, Any]] = []
    in_section = False
    saw_table_header = False

    # One bullet reader for the brief: a thematic break is no entry.
    from core.investigation_tasks import _BULLET_RE

    # Strip HTML comments / fenced examples (same rules as investigation requests)
    try:
        from core.investigation_tasks import _strip_noncontent_markdown
        body = _strip_noncontent_markdown(markdown or "")
    except Exception:
        body = markdown or ""

    for raw in body.splitlines():
        hm = _HEADING_RE.match(raw)
        if hm:
            title = hm.group(1).strip().casefold()
            # strip trailing punctuation / emphasis
            title = title.rstrip(":").strip().strip("*_ ")
            if title in _SECTION_HEADINGS:
                in_section = True
                saw_table_header = False
                continue
            if in_section:
                # next heading ends the section
                break
            continue
        if not in_section:
            continue
        if not raw.strip():
            continue

        cells = _split_row_cells(raw)
        if cells:
            if _is_separator_row(cells):
                continue
            # header row
            low = [c.casefold() for c in cells]
            if any(h in low for h in ("label", "host", "kind", "path")) and (
                    "kind" in low or "path" in low or "type" in low):
                saw_table_header = True
                continue
            # data row: Label | Kind | Path | Notes
            while len(cells) < 4:
                cells.append("")
            label, kind, path, notes = cells[0], cells[1], cells[2], cells[3]
            # Allow Host | Path | Notes (kind inferred)
            if not kind and path:
                kind = "other"
            if saw_table_header or label:
                ent = _parse_entry(label, kind, path, notes, case_dir=root)
                if ent:
                    entries.append(ent)
            continue

        bm = _BULLET_RE.match(raw)
        if bm:
            body = bm.group(1).strip()
            # alias arrow form first
            if "|" not in body and _ALIAS_ARROW_RE.match(body):
                m = _ALIAS_ARROW_RE.match(body)
                assert m
                entries.append({
                    "label": m.group(1).strip(),
                    "kind": "alias",
                    "path": "",
                    "alias_of": m.group(2).strip(),
                    "notes": "",
                })
                continue
            parts = [p.strip() for p in body.split("|")]
            while len(parts) < 4:
                parts.append("")
            ent = _parse_entry(
                parts[0], parts[1], parts[2], parts[3], case_dir=root,
            )
            if ent:
                entries.append(ent)

    aliases: dict[str, str] = {}
    hosts: list[str] = []
    paths: list[str] = []
    principals: list[str] = []
    for e in entries:
        lab = e.get("label") or ""
        if e.get("kind") == "alias":
            dest = e.get("alias_of") or ""
            if lab and dest:
                aliases[lab] = dest
            continue
        if e.get("kind") == "principal":
            if lab and lab not in principals:
                principals.append(lab)
            continue
        if lab and e.get("kind") in (
                "disk", "memory", "pcap", "evtx", "tabular", "file", "other"):
            if lab not in hosts and e.get("kind") != "principal":
                # label may be a bundle name (a set of exports) — still useful as host/focus
                if re.search(r"[A-Za-z]", lab) and len(lab) <= 64:
                    if lab not in hosts:
                        hosts.append(lab)
        p = e.get("path") or ""
        if p and p not in paths:
            paths.append(p)

    # Canonical hosts: alias targets first, then labels with disk/memory paths
    canonical: list[str] = []
    for e in entries:
        if e.get("kind") == "disk" and e.get("label"):
            if e["label"] not in canonical:
                canonical.append(e["label"])
    for dest in aliases.values():
        if dest not in canonical:
            canonical.append(dest)

    return {
        "schema_version": SCHEMA_VERSION,
        "case_id": root.name if root else "",
        "updated_at": _utcnow(),
        "source": "CASE.md",
        "entries": entries,
        "aliases": aliases,
        "hosts": canonical or hosts,
        "paths": paths,
        "principals": principals,
    }


def read_case_md(case_dir: str | os.PathLike) -> str:
    root = Path(case_dir).resolve()
    for name in ("CASE.md", "CLAUDE.md"):
        p = root / name
        if p.is_file():
            try:
                return p.read_text(encoding="utf-8")
            except OSError:
                continue
    return ""


def sync_evidence_links(
    case_dir: str | os.PathLike,
    *,
    persist: bool = True,
    derive: bool = True,
) -> dict[str, Any]:
    """Parse CASE.md Evidence Links and optionally persist to .atlas/. With
    ``derive`` and a table that names no host, the hosts the evidence layout
    gives (derive_hosts) are kept under ``derived``, never among the
    operator's ``entries``."""
    root = Path(case_dir).resolve()
    md = read_case_md(root)
    data = parse_evidence_links(md, case_dir=root)
    data["case_id"] = root.name
    named = any(str(e.get("kind") or "") not in ("alias", "principal") and e.get("label")
                for e in data.get("entries") or [])
    data["derived"] = derive_hosts(root) if derive and not named else []
    if persist:
        save_evidence_links(root, data)
    return data


def label_for(rel_path: str) -> str:
    """The host label the evidence layout gives a file: the first folder
    under evidence/ (the template's evidence/<HOST>/<image> convention),
    else the file's own stem."""
    parts = Path(rel_path).parts
    if len(parts) >= 3:
        return parts[1]
    return Path(rel_path).stem


def derive_hosts(case_dir: str | os.PathLike) -> list[dict[str, Any]]:
    """The hosts the evidence layout gives a case whose brief names none,
    one row each: every top-level folder of evidence/ that holds a machine
    (a disk or memory image at any depth, or a collected Windows
    installation: _holds_machine) is a host (label = the folder, path = the
    folder, so every file below it is that host's), and every disk image
    lying directly in evidence/ is one (label = its stem). A folder that
    holds no file of its own and two or more folders holding files groups
    items (evidence/hosts/<HOST>/...): each of those folders is judged by
    the same rule. A folder of other evidence (captures, exports, tables)
    and a loose file that is no disk image are no machine: they join the one
    host when the layout gives exactly one, else they stay hostless. Rows
    carry ``derived``: a label of the layout, not the operator's word.
    Walks the evidence tree on each call: an intake derives once and writes
    the rows to the links file, which every reader takes."""
    root = Path(case_dir)
    ev = root / "evidence"
    if not ev.is_dir():
        return []
    return _derive(root, ev)


def _derive(root: Path, ev: Path) -> list[dict[str, Any]]:
    """derive_hosts' rows, computed."""
    from core.evidence_profile import classify_path
    rows: list[dict[str, Any]] = []
    loose: list[tuple[str, str]] = []                  # (kind, case path) of evidence that is no machine
    for child in sorted(ev.iterdir(), key=lambda p: p.name.casefold()):
        if child.name.startswith("."):
            continue
        rel = f"evidence/{child.name}"
        if child.is_dir():
            for label, path in _host_folders(child, rel):
                if _holds_machine(root / path):
                    rows.append({"label": label, "kind": "folder", "path": path, "derived": True})
                else:
                    loose.append(("folder", path))
        elif child.is_file():
            try:
                disk = classify_path(child) == "disk"
            except Exception:  # noqa: BLE001 - unreadable: no machine of its own
                disk = False
            if disk:
                rows.append({"label": label_for(rel), "kind": "disk", "path": rel, "derived": True})
            else:
                loose.append(("file", rel))
    labels = {r["label"] for r in rows}
    if len(labels) == 1:
        (one,) = labels
        rows += [{"label": one, "kind": kind, "path": rel, "derived": True} for kind, rel in loose]
    return rows


def _holds_machine(folder: Path) -> bool:
    """Whether a folder holds a machine's evidence: a disk or a memory
    image at any depth (core.evidence_profile.classify_path, by the file's
    name and head), or a collected Windows installation (a
    Windows/System32/config holding a SYSTEM hive: core.baseline's finder).
    A folder of captures, exports or tables holds none. The installation
    is looked for first: its finder visits folders only, to a bounded
    depth, so a collected tree is never read file by file."""
    try:
        from core.baseline import _find_config_dirs
        if _find_config_dirs(folder, max_depth=6):
            return True
    except Exception:  # noqa: BLE001 - no installation found: look for an image
        pass
    from core.evidence_profile import classify_path
    for dirpath, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for name in files:
            if name.startswith("."):
                continue
            try:
                if classify_path(Path(dirpath) / name) in ("disk", "memory"):
                    return True
            except Exception:  # noqa: BLE001 - an unreadable file says nothing
                continue
    return False


def linked_paths(case_dir: str | os.PathLike) -> list[str]:
    return list(load_evidence_links(case_dir).get("paths") or [])


def linked_hosts(case_dir: str | os.PathLike, *, links: dict[str, Any] | None = None) -> list[str]:
    """The labels the links know: the operator's hosts, alias sources and
    the layout's rows. ``links`` is a load_evidence_links result a caller
    already holds, so a loop over many paths reads the file once."""
    data = links if links is not None else load_evidence_links(case_dir)
    hosts = list(data.get("hosts") or [])
    # Include alias sources so affinity on the host names logs use still works
    for src in (data.get("aliases") or {}):
        if src not in hosts:
            hosts.append(src)
    for row in data.get("derived") or []:
        if row.get("label") and row["label"] not in hosts:
            hosts.append(row["label"])
    return hosts


def _host_folders(folder: Path, rel: str) -> list[tuple[str, str]]:
    """(label, case path) of the item folders at or below ``folder``: the
    folder itself when it holds a file, or one folder of files; the folders
    below it, each by this rule, when it holds none of its own and two or
    more folders holding files (a folder grouping the items)."""
    def has_files(d: Path) -> bool:
        return any(p.is_file() and not p.name.startswith(".") for p in d.rglob("*"))
    try:
        kids = sorted((p for p in folder.iterdir() if not p.name.startswith(".")), key=lambda p: p.name.casefold())
    except OSError:
        return []
    own = any(p.is_file() for p in kids)
    subs = [d for d in kids if d.is_dir() and has_files(d)]
    if not own and len(subs) >= 2:
        return [x for d in subs for x in _host_folders(d, f"{rel}/{d.name}")]
    return [(folder.name, rel)] if own or subs else []


def case_host_labels(case_dir: str | os.PathLike | None) -> list[str]:
    """The case's host labels: the operator's (entries) or, when the brief
    names none, the evidence layout's (derived), in order, each once."""
    if not case_dir:
        return []
    data = load_evidence_links(case_dir)
    out: list[str] = []
    for e in list(data.get("links") or data.get("entries") or []) + list(data.get("derived") or []):
        label = str((e or {}).get("label") or (e or {}).get("host") or "")
        if label and str(e.get("kind") or "") not in ("alias", "principal") and label not in out:
            out.append(label)
    return out


def _fold(name: str) -> str:
    """A host name as an argument may spell it: case-folded, "_" read as a
    space (a mount folder's form of a spaced name), spaces collapsed."""
    return " ".join(str(name or "").replace("_", " ").split()).casefold()


_ARG_TABLE: dict[str, tuple[tuple, dict[str, str]]] = {}


def _argument_names(case_dir: str | os.PathLike) -> dict[str, str]:
    """{folded name: host label} for the names a call may give a host as an
    argument: each label, the operator's aliases, and per image of the
    access plan whose host is known its file name, its stem, its case path
    and its mount folder, and the computer name and host name the baseline
    read from it. For arguments only (a tool's host parameter, a planned
    read's host, a disposition's hosts): never part of the labels free text
    is matched against (linked_hosts, known_case_hosts). A name two hosts
    claim is left out (contents_index._match_image's rule), except a label
    or an alias source."""
    root = Path(case_dir)
    stamps = []
    for p in (links_path(root), root / ".atlas" / "mount_plan.json", root / "analysis" / "baseline"):
        try:
            stamps.append(p.stat().st_mtime_ns)
        except OSError:
            stamps.append(0)
    key = str(root.resolve())
    hit = _ARG_TABLE.get(key)
    if hit is not None and hit[0] == tuple(stamps):
        return hit[1]
    table: dict[str, str] = {}
    shared: set[str] = set()

    def put(name: str, label: str) -> None:
        # The first label a name gets holds; a name a second host also
        # claims (one image name in two host folders, one computer name on
        # two images) is marked shared and names no host, unless it is a
        # label or an alias the operator wrote: the operator's word wins.
        n = _fold(name)
        if not n or not label:
            return
        held = table.get(n)
        if held is None:
            table[n] = label
        elif held.casefold() != label.casefold():
            shared.add(n)
    labels = case_host_labels(root)
    for label in labels:
        put(label, label)
    data = load_evidence_links(root)
    for src, dest in (data.get("aliases") or {}).items():
        put(src, dest)
    # A row naming one file: that file's path, name and stem.
    for e in list(data.get("links") or data.get("entries") or []) + list(data.get("derived") or []):
        path, label = str(e.get("path") or ""), str(e.get("label") or e.get("host") or "")
        if label and path and Path(path).suffix and str(e.get("kind") or "") not in ("alias", "principal"):
            base = Path(path).name
            for name in (path, base, base.split(".", 1)[0], Path(base).stem):
                put(name, label)
    images: list[str] = []
    try:
        from core.mount_plan import load_mount_plan, mount_dir_for
        for img in load_mount_plan(root).get("images") or []:
            if not isinstance(img, dict) or not img.get("path"):
                continue
            path = str(img["path"])
            label = host_for_image(path, root)
            if not label:
                continue
            rel = os.path.relpath(path, root) if os.path.isabs(path) else path
            images.append(rel)
            base = Path(rel).name
            for name in (rel, base, base.split(".", 1)[0], Path(base).stem,
                         Path(mount_dir_for(root, path, img)).name):
                put(name, label)
    except Exception:  # noqa: BLE001 - no plan: labels and aliases alone
        pass
    try:
        from core.baseline import profiles
        for prof in profiles(root):
            label = host_for_image(str(prof.get("image") or ""), root)
            ident = prof.get("identity") or {}
            for name in (ident.get("computer_name"), ident.get("hostname")):
                if label and name:
                    put(str(name), label)
    except Exception:  # noqa: BLE001 - no baseline: the names above
        pass
    keep = {_fold(x) for x in labels} | {_fold(x) for x in (data.get("aliases") or {})}
    for n in shared - keep:
        table.pop(n, None)
    if len(_ARG_TABLE) > 64:
        _ARG_TABLE.clear()
    _ARG_TABLE[key] = (tuple(stamps), table)
    return table


def case_host_for(case_dir: str | os.PathLike | None, name: str) -> str:
    """The case host label a host argument names (_argument_names: a label,
    an alias, an image's file name, stem, path or mount folder, a computer
    name the baseline read), "" when it names none."""
    if not case_dir or not str(name or "").strip():
        return ""
    try:
        return _argument_names(case_dir).get(_fold(name), "")
    except Exception:  # noqa: BLE001
        return ""


def host_argument(case_dir: str | os.PathLike | None, name: str,
                  hosts: list[str] | None = None) -> tuple[str, str]:
    """``(the case host a host argument names, refusal)``: the one rule for
    a host a model wrote (a planned read's host, a ruling's host). ``hosts``
    are the case's (core.forensic_citation.known_case_hosts when None); a
    case naming none takes no host argument: ("", ""). The name is a label
    (casefold) or any name an argument may give a host (case_host_for)
    that maps onto one of ``hosts``; else the refusal names the hosts, so
    the model can correct instead of guessing. The refusal is sized for its
    widest consumer cut (300 characters after a 93-character prefix): the
    name echoed to 40, the hosts in case order as many as fit 100
    characters, at least one, whole, then "(+k more)"."""
    if hosts is None:
        from core.forensic_citation import known_case_hosts
        hosts = known_case_hosts(case_dir)
    if not hosts:
        return "", ""
    want = str(name or "").strip()
    match = next((h for h in hosts if h.casefold() == want.casefold()), None) if want else None
    if match is None and want:
        label = case_host_for(case_dir, want)
        match = next((h for h in hosts if label and h.casefold() == label.casefold()), None)
    if match is not None:
        return match, ""
    shown: list[str] = []
    for h in hosts:
        if shown and len(", ".join(shown + [h])) > 100:
            break
        shown.append(h)
    more = len(hosts) - len(shown)
    return "", (f"host {want[:40] or '(none)'} is not a host of this case; its hosts: {', '.join(shown)}"
                + (f" (+{more} more)" if more else ""))


def resolve_host_label(
    case_dir: str | os.PathLike, name: str,
) -> str:
    """Map alias → canonical host label (identity if unknown)."""
    if not name:
        return ""
    aliases = load_evidence_links(case_dir).get("aliases") or {}
    # case-insensitive lookup
    for src, dest in aliases.items():
        if src.casefold() == name.casefold():
            return dest
    return name


def _case_rel(image_path: str, case_dir: str | os.PathLike) -> str:
    """``image_path`` as written inside the case, case-folded: an absolute
    path under the case loses the case directory (its own name is not
    evidence; stripped before folding case)."""
    raw = str(image_path or "").replace("\\", "/").rstrip("/")
    if raw.startswith("/"):
        try:
            raw = Path(raw).resolve().relative_to(Path(case_dir).resolve()).as_posix()
        except (ValueError, OSError):
            pass
    return raw.casefold()


def path_label(image_path: str, case_dir: str | os.PathLike, *,
               links: dict[str, Any] | None = None) -> str:
    """The label of the Evidence Links row whose path names ``image_path``
    or a directory above it: the operator's rows, then the layout's when the
    brief names no host (derive_hosts); "" when no row's path does. A label
    spelled inside the path is not read here (host_for_image's second rule).
    ``links`` as in linked_hosts."""
    low = _case_rel(image_path, case_dir)
    if not low:
        return ""
    data = links if links is not None else load_evidence_links(case_dir)
    for e in list(data.get("entries") or []) + list(data.get("derived") or []):
        label = str(e.get("label") or "")
        p = str(e.get("path") or "").replace("\\", "/").casefold().rstrip("/")
        if not label or not p or e.get("kind") in ("alias", "principal"):
            continue
        if low == p or low.endswith("/" + p) or low.startswith(p + "/") or ("/" + p + "/") in low:
            return label
    return ""


def host_for_image(image_path: str, case_dir: str | os.PathLike, *,
                   links: dict[str, Any] | None = None) -> str:
    """The host label an image belongs to, from the Evidence Links: the
    label of a linked path that names the image or a directory above it
    (path_label), else a linked host label spelled inside the image's path;
    empty when the links say nothing (an image's stem is not a host name).
    ``links`` as in linked_hosts."""
    low = _case_rel(image_path, case_dir)
    if not low:
        return ""
    data = links if links is not None else load_evidence_links(case_dir)
    label = path_label(image_path, case_dir, links=data)
    if label:
        return label
    # A label as a whole token of the path, longest label first, so WS10's
    # image is not WS1's.
    for h in sorted(linked_hosts(case_dir, links=data), key=len, reverse=True):
        if h and len(h) >= 3 and re.search(
                r"(?<![a-z0-9])" + re.escape(h.casefold()) + r"(?![a-z0-9])", low):
            return str(h)
    return ""

def host_of_path(case_dir: str | os.PathLike | None, path: str,
                 hosts: list[str] | None = None, *, links: dict[str, Any] | None = None) -> str:
    """The case host a file path belongs to (ATLAS_HOST_OF_PATH): the
    Evidence Links first (host_for_image), then the host label the path
    carries as a token delimited by any character that is not a letter or
    a digit (a hyphen, an underscore, a dot, a slash), so corp-ws01-triage.raw
    is CORP-WS01's. A label inside a longer matched label does not count
    (SRV-WS01 over WS01); "" when no label or two unrelated labels match.
    ``hosts`` defaults to the case's known hosts, ``links`` as in
    linked_hosts. File names only: free
    text keeps core.forensic_citation.host_mentioned, where a hyphenated
    host name must not split."""
    raw = str(path or "").replace("\\", "/")
    if not raw:
        return ""
    if case_dir:
        try:
            linked = host_for_image(raw, case_dir, links=links)
        except Exception:  # noqa: BLE001
            linked = ""
        if linked:
            return linked
    if hosts is None:
        try:
            from core.forensic_citation import known_case_hosts
            hosts = known_case_hosts(case_dir) if case_dir else []
        except Exception:  # noqa: BLE001
            hosts = []
    from core.forensic_citation import host_name_forms
    low = raw.casefold()
    # (start, end, written as the whole label) per host, over its name forms.
    spans: dict[str, list[tuple[int, int, bool]]] = {}
    for h in hosts:
        for form in host_name_forms(h) if h else ():
            for m in re.finditer(r"(?<![a-z0-9])" + re.escape(form.casefold()) + r"(?![a-z0-9])", low):
                spans.setdefault(h, []).append((*m.span(), form.casefold() == h.casefold()))

    # A host matched only inside a longer match of another host is that
    # one's; on the same span, the host whose whole label it is wins over
    # one matched by a shortened form.
    def beaten(a: tuple[int, int, bool], h: str) -> bool:
        return any(o != h and any(b[0] <= a[0] and a[1] <= b[1]
                                  and (b[1] - b[0] > a[1] - a[0] or (b[2] and not a[2])) for b in bs)
                   for o, bs in spans.items())
    top = {h.casefold(): h for h, ss in spans.items() if not all(beaten(a, h) for a in ss)}
    return next(iter(top.values())) if len(top) == 1 else ""


def host_of_path_on() -> bool:
    from core.envfile import env_flag
    return env_flag("ATLAS_HOST_OF_PATH", True)


def path_link_boost(path: str, case_dir: str | os.PathLike) -> float:
    """Score boost when a candidate path is declared in Evidence Links."""
    if not path:
        return 0.0
    low = path.replace("\\", "/").casefold()
    boost = 0.0
    for lp in linked_paths(case_dir):
        ll = lp.replace("\\", "/").casefold()
        if not ll:
            continue
        if low == ll or low.endswith("/" + ll) or ll.endswith("/" + Path(low).name):
            boost = max(boost, 8.0)
        elif ll.rstrip("/") in low or low in ll:
            boost = max(boost, 5.0)
    # host folder affinity from labels
    for h in linked_hosts(case_dir):
        if h and len(h) >= 3 and h.casefold() in low:
            boost = max(boost, 3.0)
    return boost


def format_links_for_brief(data: dict[str, Any] | None) -> list[str]:
    """Markdown bullets for the Rerun Brief."""
    data = data or {}
    entries = data.get("entries") or []
    derived = data.get("derived") or []
    if not entries and derived:
        # No table: the hosts the evidence layout gives (derive_hosts).
        lines = ["CASE.md names no host: these hosts are derived from the evidence folders (a file below a "
                 "folder is that folder's host). A host argument takes the label, or an image's file name or "
                 "computer name."]
        for row in derived:
            lines.append(f"- **{row.get('label') or '?'}** `{row.get('path') or '-'}`")
        return lines
    if not entries:
        return [
            "(none — add a `## Evidence Links` table in CASE.md to bind "
            "hosts/paths for the investigator)",
        ]
    lines: list[str] = []
    for e in entries:
        lab = e.get("label") or "?"
        kind = e.get("kind") or "other"
        if kind == "alias":
            lines.append(
                f"- **{lab}** → `{e.get('alias_of')}` (alias)"
                + (f" — {e['notes']}" if e.get("notes") else "")
            )
        elif kind == "principal":
            lines.append(
                f"- **{lab}** (principal)"
                + (f" — {e['notes']}" if e.get("notes") else "")
            )
        else:
            path = e.get("path") or "—"
            lines.append(
                f"- **{lab}** [{kind}] `{path}`"
                + (f" — {e['notes']}" if e.get("notes") else "")
            )
    aliases = data.get("aliases") or {}
    if aliases:
        lines.append("")
        lines.append(
            "Use canonical host labels from this map when recording "
            "`host=` on findings. Do not invent paths outside these links "
            "without discovery."
        )
    return lines
