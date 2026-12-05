"""Evidence Access Stage — sole query authority for accessibility questions.

Durable writers remain in ``mount_plan`` (media) and ``evidence_catalog``
(presence). This module never persists its own SoT JSON.

Stages for access-gated media (disk images / exports)::

    absent | planned | staged | opened | access_failed

Direct on-disk evidence (CSV, EVTX already under evidence/) is ``direct``.

Presence ≠ access ≠ probe coverage ≠ artifact_ready ≠ claim completeness —
callers must not treat those stores as interchangeable.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Optional

# Normalised access stages exposed to all consumers.
STAGES = frozenset({
    "direct",
    "absent",
    "planned",
    "staged",
    "opened",
    "access_failed",
})

# Media that still needs an open attempt before filesystem analysis is honest.
_PENDING_OPEN = frozenset({"absent", "planned", "staged"})

_DISK_EXT_RE = re.compile(
    r"\.(?:raw|dd|img|iso|vhd|vhdx|vmdk|e01|ex01)$", re.I
)


def _is_access_gated_media_entry(img: dict[str, Any]) -> bool:
    """False for non-disk artifacts that must not block Access Stage / READY."""
    if img.get("access_gated") is False or img.get("action") == "skip":
        return False
    if str(img.get("image_type") or "") == "non_disk_artifact":
        return False
    path = str(img.get("path") or "")
    if not path:
        return True
    try:
        from core.artifact_kind import is_non_disk_container
        if is_non_disk_container(path):
            return False
    except Exception:
        pass
    return True
# The calls that open an image's filesystem, by listed name. A partition
# table read (tsk.mmls) opens nothing: the image is opened once its
# filesystem opens at a volume. Access asks whether the filesystem opens;
# coverage (core.coverage_ledger.NON_PROBE_TOOLS) asks whether a file inside
# it was reached, which is why fsstat opens the media but examines nothing.
# "7z" is the contents index's lister of a UDF volume (core.contents_index),
# which The Sleuth Kit does not read; no analyst tool has that name.
_TSK_OPEN_TOOLS = frozenset({"tsk_fls", "tsk_fsstat", "7z"})
# Calls that read a file inside an image open its filesystem too, but only
# their success says so: "path not found" inside an image is not a failed
# open of the image, so these never record access_failed
# (ATLAS_ABSENCE_GATE_V2).
_TSK_READ_OPENERS = frozenset({"tsk_resolve_path", "tsk_icat"})

# The tool that writes a disk container's raw copy (tools.img), named by
# the text that asks for a missing export to be written again.
_EXPORT_TOOL = "img.vmdk_export_raw"


def _case_root(case_dir: str | os.PathLike | None) -> Optional[Path]:
    if not case_dir:
        return None
    try:
        return Path(case_dir).resolve()
    except Exception:
        return None


def _path_exists(root: Path, path_s: str) -> bool:
    if not path_s:
        return False
    p = Path(path_s)
    if p.is_file() and p.stat().st_size >= 0:
        return True
    cand = root / path_s
    return cand.is_file()


def normalize_media_status(raw_status: str | None, *, file_exists: bool) -> str:
    """Map mount_plan status strings onto Access Stage vocabulary."""
    st = (raw_status or "").strip().lower()
    if not file_exists:
        # Exported/mounted records whose backing file was wiped → absent.
        if st in ("exported", "mounted", "opened", "staged", ""):
            return "absent"
        if st in ("mount_failed", "access_failed", "open_failed"):
            return "access_failed"
        return "absent"
    if st in ("opened", "mounted"):
        return "opened"
    if st in ("exported", "staged"):
        return "staged"
    if st in ("mount_failed", "access_failed", "open_failed"):
        return "access_failed"
    # plan_only / unset / unknown with file present
    return "planned"


def media_entries(case_dir: str | os.PathLike | None) -> list[dict[str, Any]]:
    """Return mount_plan images annotated with ``access_stage`` + existence."""
    root = _case_root(case_dir)
    if root is None:
        return []
    try:
        from core.mount_plan import load_mount_plan
        plan = load_mount_plan(root)
    except Exception:
        return []
    out: list[dict[str, Any]] = []
    for img in plan.get("images") or []:
        if not isinstance(img, dict):
            continue
        if not _is_access_gated_media_entry(img):
            continue
        path = str(img.get("path") or "")
        exists = _path_exists(root, path)
        stage = normalize_media_status(img.get("status"), file_exists=exists)
        entry = dict(img)
        entry["access_stage"] = stage
        entry["file_exists"] = exists
        out.append(entry)
    return out


def stage_for_path(
    case_dir: str | os.PathLike | None,
    path: str,
) -> str:
    """Access stage for one path (media via mount_plan, else direct/absent)."""
    root = _case_root(case_dir)
    if root is None or not path:
        return "absent"
    path_s = str(path)
    # Prefer mount_plan media match (absolute or basename).
    try:
        abs_p = str(Path(path_s).resolve()) if Path(path_s).exists() else path_s
    except Exception:
        abs_p = path_s
    base = os.path.basename(path_s)
    for img in media_entries(root):
        ip = str(img.get("path") or "")
        if ip == path_s or ip == abs_p or os.path.basename(ip) == base:
            return str(img.get("access_stage") or "planned")
        src = str(img.get("source") or "")
        if src and (src == path_s or os.path.basename(src) == base):
            return str(img.get("access_stage") or "planned")

    # Direct evidence: present on disk (and optionally catalogued).
    if _path_exists(root, path_s):
        try:
            from core.artifact_kind import is_non_disk_container
            if is_non_disk_container(path_s):
                return "direct"
        except Exception:
            pass
        if _DISK_EXT_RE.search(path_s):
            # Disk-like file not yet on mount_plan — treat as planned.
            return "planned"
        return "direct"
    # Catalog current?
    try:
        from core.evidence_catalog import load_catalog
        cat = load_catalog(root)
        for u in (cat.get("units") or {}).values():
            if not isinstance(u, dict):
                continue
            up = str(u.get("path") or "")
            if up == path_s or os.path.basename(up) == base:
                if u.get("status") == "current" and _path_exists(root, up):
                    return "direct" if not _DISK_EXT_RE.search(up) else "planned"
                return "absent"
    except Exception:
        pass
    return "absent"


def profile_has_disk(case_dir: str | os.PathLike | None) -> bool:
    root = _case_root(case_dir)
    if root is None:
        return False
    try:
        from core.evidence_profile import ensure_evidence_profile
        profile = ensure_evidence_profile(root, refresh=False)
        present = set(profile.get("present_classes") or [])
        if "disk" in present:
            return True
    except Exception:
        pass
    return bool(media_entries(root))


def _vmdk_chain_tokens(path: str) -> set[str]:
    """Descriptor + flat extent tokens for a VMDK path (or its basename).

    qemu-img flatten of ``VM01.vmdk`` leaves both the descriptor and
    ``VM01-flat.vmdk`` as mount_plan rows. Settling only the descriptor
    would leave the flat extent ``planned`` forever.
    """
    out: set[str] = set()
    if not path:
        return out
    try:
        abs_p = os.path.abspath(os.path.expanduser(path))
    except Exception:
        abs_p = path
    base = os.path.basename(abs_p)
    out.add(abs_p)
    out.add(base)
    lower = base.lower()
    if not lower.endswith(".vmdk"):
        return out
    stem = base[:-5]
    if stem.lower().endswith("-flat"):
        stem = stem[: -len("-flat")]
    parent = os.path.dirname(abs_p)
    for name in (f"{stem}.vmdk", f"{stem}-flat.vmdk"):
        out.add(name)
        if parent:
            out.add(os.path.join(parent, name))
    return out


def _terminal_export_sources(root: Path, entries: list[dict[str, Any]]) -> set[int]:
    """Indexes of the entries an open attempt on another entry settled: the
    source of an export that is opened OR access_failed, with the other file
    of the source's VMDK pair (descriptor + ``*-flat.vmdk`` extent), and the
    other file of a VMDK entry's own pair. Success and honest failure both
    end the "must still open it" loop.

    By path (mount_plan.image_row): a file name alone finds the source, as
    a tool spelled it, only when one entry has that name, and the other
    file of a pair is the one beside it. So one host's image settles no
    other host's image of the same name.
    """
    from core.mount_plan import image_row
    out: set[int] = set()
    for e in entries:
        if e.get("access_stage") not in ("opened", "access_failed"):
            continue
        path, src = str(e.get("path") or ""), str(e.get("source") or "")
        pairs = [path] if path.lower().endswith(".vmdk") else []
        if src:
            i = image_row(root, entries, src)
            pairs.append(str(entries[i]["path"]) if i is not None else src)
        for p in pairs:
            for t in _vmdk_chain_tokens(os.path.join(root, os.path.expanduser(p))):
                i = image_row(root, entries, t, by_name=False) if os.path.isabs(t) else None
                if i is not None:
                    out.add(i)
    return out


def pending_media_open(
    case_dir: str | os.PathLike | None,
) -> list[dict[str, Any]]:
    """Media entries still awaiting a successful open (or whose file vanished).

    A source VMDK is not pending when its exported raw is opened or
    access_failed (durable open attempt recorded).
    """
    root = _case_root(case_dir)
    if root is None:
        return []
    entries = media_entries(root)
    settled = _terminal_export_sources(root, entries)
    return [e for i, e in enumerate(entries)
            if e.get("access_stage") in _PENDING_OPEN and i not in settled]


def media_blocks_degraded_exit(case_dir: str | os.PathLike | None) -> bool:
    """True when access-gated disk media still needs open before exit floor."""
    if not profile_has_disk(case_dir):
        return False
    entries = media_entries(case_dir)
    if not entries:
        # Profile says disk but no mount_plan rows — still block until planned.
        return True
    # Opened or access_failed on the export settles linked source VMDKs.
    if any(e.get("access_stage") in ("opened", "access_failed") for e in entries):
        return bool(pending_media_open(case_dir))
    # All entries already access_failed → do not block (attempt recorded).
    if all(e.get("access_stage") == "access_failed" for e in entries):
        return False
    return bool(pending_media_open(case_dir))


def media_access_summary(
    case_dir: str | os.PathLike | None,
) -> dict[str, Any]:
    entries = media_entries(case_dir)
    by_stage: dict[str, int] = {}
    for e in entries:
        st = str(e.get("access_stage") or "planned")
        by_stage[st] = by_stage.get(st, 0) + 1
    pending = pending_media_open(case_dir)
    return {
        "has_disk": profile_has_disk(case_dir),
        "by_stage": by_stage,
        "pending_open": [
            {
                "path": e.get("path"),
                "access_stage": e.get("access_stage"),
                "recommended_tool": e.get("recommended_tool"),
                "status": e.get("status"),
            }
            for e in pending
        ],
        "blocks_exit": media_blocks_degraded_exit(case_dir),
    }


def _rel(root: Path | None, path: str) -> str:
    """The path as a call names it: relative under the case root, else as
    the plan holds it (a case-relative spelling of a path outside the case
    names a file that does not exist, and a call on it fails)."""
    if root is None or not path:
        return path
    from core.mount_plan import _case_rel
    return _case_rel(root, path)


def _stored_offset(root: Path, entry: dict[str, Any]) -> int | None:
    """The volume offset a filesystem call succeeded at on this medium, as
    the Sleuth Kit stored it (tools.sleuthkit._note_volume): keyed by the
    path it read, a disk container's raw view or an Expert Witness image's
    raw device before the image file itself (mount_plan.volume_offset)."""
    from core.mount_plan import ewf_device_for, is_ewf_image, volume_offset
    path = os.path.join(root, os.path.expanduser(str(entry.get("path") or "")))
    keys = [path]
    if (entry.get("container") or {}).get("chain"):
        from core.raw_views import view_path
        keys.insert(0, view_path(root, entry))
    elif is_ewf_image(path):
        dev = ewf_device_for(root, path)
        if dev:
            keys.insert(0, dev)
    for key in keys:
        try:
            offset = volume_offset(root, key)
        except Exception:  # noqa: BLE001 - no plan to read: no offset stored
            offset = None
        if offset:
            return offset
    return None


def _listed(tool: str) -> str:
    """A tool's name as the tool list spells it (agent.toolbox: the
    playbook's dotted alias with its dot replaced), the one a function
    call carries; the plan's recommended_tool is the dotted alias."""
    from core.coverage_ledger import listed_tool_name
    return listed_tool_name(tool)


def _export_of(root: Path, entry: dict[str, Any]) -> dict[str, Any] | None:
    """The raw export row written from ``entry`` (mount_plan: origin
    export_raw, source this path, by path identity), None when none."""
    from core.mount_plan import image_row
    if entry.get("origin") == "export_raw":
        return None
    for e in media_entries(root):
        src = str(e.get("source") or "")
        if e.get("origin") == "export_raw" and src and image_row(root, [entry], src, by_name=False) is not None:
            return e
    return None


def _tsk_reads_ewf(root: Path, path: str) -> bool:
    """Whether a Sleuth Kit call reads this Expert Witness image as it is:
    through the raw device a mount exposed, or natively when the build
    lists ewf (tools.sleuthkit._tsk_readable's own test). False for any
    other image."""
    from core.mount_plan import ewf_device_for, is_ewf_image
    if not is_ewf_image(path):
        return False
    if ewf_device_for(root, path):
        return True
    try:
        from tools.sleuthkit import tsk_image_types
        return "ewf" in tsk_image_types()
    except Exception:  # noqa: BLE001 - no Sleuth Kit on this host: nothing reads it natively
        return False


_MMLS_FORM = ("tsk_mmls({image}) names its volumes; tsk_fsstat at a filesystem volume's start sector "
              "then records the open")
_TSK_NAMESPACE = " (load the tsk namespace if it is not loaded)"
# The close of a step that leaves no call: the part is limited on the failed
# reads it cites (the refusal's own way on is then a full stop).
_LIMIT_UNREADABLE = "limit the part as unreadable, naming the image and citing "


def _open_step(case_dir: str | os.PathLike | None, entry: dict[str, Any]) -> tuple[str, bool]:
    """``(text, call)``: the step that opens a pending medium (a
    media_entries row), rendered from the case's state, never a recipe,
    and whether the text is a call the analyst makes (else it says what
    stands in the way and what to do). A gone file: named, an export with
    its source and the export step. A source whose raw export is written:
    the export's step. The plan's first step when it is no Sleuth Kit call
    (a mount, a chain check) and the Sleuth Kit cannot read the image as
    it is (_tsk_reads_ewf). Else tsk_fsstat at the volume offset a
    filesystem call succeeded at; at the one listed start left (a start is
    done with, so a model is not sent back to it, when a filesystem open
    failed there, is_tsk_open_tool or the listing program, since a
    whole-image read that opens nothing, a scan or a hash, names no offset
    and would stand at the first sector, and no call that went through a
    filesystem succeeded there, reads_filesystem: a file read inside the
    image opens it whatever the switch lets the plan record);
    with several left, fsstat at a listed start, citing
    the analyst's own table answer and the failed starts, never the starts
    as calls (a failed fsstat at a named offset records access_failed for
    the image); a table the intake alone read (no call id, output the
    analyst never saw): tsk_mmls first. A table answer that found no
    volume system: fsstat on the image, no offset (the filesystem is at
    the first sector); a listing cut before its rows: the cite form; a
    volume-system name alone (mmstat): tsk_mmls first. A table whose rows
    list no filesystem volume (meta and unallocated rows alone): fsstat on
    the image, no offset, as with no volume system. Every listed start (or,
    with none listed or no volume system, the first sector) failed: no call, the part is
    limited citing the failed calls. No table read: tsk_mmls first, then
    fsstat at a start."""
    root = _case_root(case_dir)
    path = str(entry.get("path") or "")
    rel = _rel(root, path)
    if entry.get("access_stage") == "absent":
        src = str(entry.get("source") or "")
        if entry.get("origin") == "export_raw" or src:
            gone = (f"{rel} is gone from disk (no call opens it); it was the raw export of "
                    f"{_rel(root, src) or 'its source'}: {_listed(_EXPORT_TOOL)} on the source writes it again")
            return gone, False
        return f"{rel} is gone from disk (no call opens it): restore the file before any open", False
    export = _export_of(root, entry) if root is not None else None
    if export is not None:
        text, call = _open_step(root, export)
        return f"read through its raw export {_rel(root, str(export.get('path') or ''))}: {text}", call
    tool = str(entry.get("recommended_tool") or "")
    if tool and not tool.startswith("tsk.") and not (root is not None and _tsk_reads_ewf(root, path)):
        return f"{_listed(tool)} on {rel}", True
    image = f'image="{rel}"'
    mmls = _MMLS_FORM.format(image=image)
    if root is None:
        return mmls, True
    offset = _stored_offset(root, entry)
    if offset:
        return f"tsk_fsstat({image}, offset_sectors={offset})", True
    try:
        from core.coverage_ledger import (
            _LISTING_PROGRAMS,
            _calls_reaching,
            _entry_tool,
            _offset_of,
            _program,
            _table_answers,
            _trace_or_log,
            _volume_starts,
            failed_read_attempt,
        )
        entries = _trace_or_log(None, root)
        answers = _table_answers(root, [path], entries)
        table, starts = _volume_starts(root, [path], entries)
        reached = _calls_reaching(root, path, entries)
        calls = [e for e in reached
                 if is_tsk_open_tool(_entry_tool(e)) or _program(str(e.get("cmd") or "")) in _LISTING_PROGRAMS]
        opened = {_offset_of(e) for e in reached if e.get("success") is True
                  and (reads_filesystem(_entry_tool(e)) or reads_filesystem(_program(str(e.get("cmd") or ""))))}
    except Exception:  # noqa: BLE001 - no trace to read: the table is still to be read
        return mmls, True
    if not table or not answers:
        return mmls, True
    cited = [a for a in answers if a.get("call_id")]
    from tools.sleuthkit import NO_VOLUME_SYSTEM
    nvs = starts is None and NO_VOLUME_SYSTEM in str(answers[-1].get("stdout_excerpt") or "")
    if nvs:
        # No volume system: the filesystem is at the first sector, the
        # one start (set below, as for a table that lists no volume).
        starts = set()
    if starts is None:
        last = answers[-1]
        if last.get("call_id") and (_entry_tool(last) == "tsk_mmls" or _program(str(last.get("cmd") or "")) == "mmls"):
            return (f"tsk_fsstat({image}, offset_sectors=<start of a filesystem volume listed by the partition "
                    f"table read of call {last['call_id']}>)"), True
        return mmls, True
    listed = bool(starts)
    if not listed:
        # The table lists no filesystem volume: the image's first sector is
        # the one place left, and a failed read there is the failed read an
        # unreadable limit cites (the table read itself succeeded, so it is
        # none, and a listing is no examination either).
        starts = {0}
    failed = [e for e in calls if failed_read_attempt(e)]
    failed_at = {_offset_of(e) for e in failed} - opened
    left = starts - failed_at
    if not left:
        ids = list(dict.fromkeys(str(e["call_id"]) for e in failed if e.get("call_id") and _offset_of(e) in starts))
        where = ("a filesystem read failed at every start its partition table lists" if listed else
                 "no volume system is found on it and a filesystem read at its first sector failed" if nvs else
                 "its partition table lists no filesystem volume and a filesystem read at its first sector failed")
        none = (f"no volume of {rel} is left to open: {where} ({'call' if len(ids) == 1 else 'calls'} "
                f"{', '.join(ids)}); {_LIMIT_UNREADABLE}{'that call' if len(ids) == 1 else 'those calls'}")
        return none, False
    if len(left) == 1:
        start = next(iter(left))
        return f"tsk_fsstat({image}" + (f", offset_sectors={start})" if start else ")"), True
    if not cited:
        return mmls, True
    skip = sorted(starts & failed_at)
    not_at = f", not {', '.join(map(str, skip))} (a read there failed)" if skip else ""
    return (f"tsk_fsstat({image}, offset_sectors=<start of a filesystem volume listed by the partition table "
            f"read of call {cited[-1]['call_id']}{not_at}>)"), True


def open_call(case_dir: str | os.PathLike | None, entry: dict[str, Any]) -> str:
    """The step that opens a pending medium, as text (_open_step)."""
    return _open_step(case_dir, entry)[0]


def open_it(case_dir: str | os.PathLike | None, entry: dict[str, Any]) -> str:
    """The step as a refusal asks for it: "Open it: <call>", with the
    namespace to load behind a Sleuth Kit call; the text alone when no
    call opens the medium (it then says what to do)."""
    text, call = _open_step(case_dir, entry)
    if not call:
        return text
    return f"Open it: {text}" + (_TSK_NAMESPACE if text.startswith("tsk_") else "")


def pending_open_line(case_dir: str | os.PathLike | None, limit: int = 5) -> str:
    """The pending media with the step that opens each, ``limit`` of them:
    "<path> (<stage>): <step>; ... (and N more)". "" with none."""
    pending = pending_media_open(case_dir)
    root = _case_root(case_dir)
    bits = [f"{_rel(root, str(e.get('path') or ''))} ({e.get('access_stage')}): {open_call(root, e)}"
            for e in pending[:limit]]
    more = f" (and {len(pending) - limit} more)" if len(pending) > limit else ""
    return "; ".join(bits) + more


def open_first(case_dir: str | os.PathLike | None, image: str = "", about: str = "") -> str:
    """Why a Sleuth Kit call is no work item: the medium it reads is not
    opened yet, and the step that opens it is the analyst's. The medium is
    ``image`` (a case path, as the read's resolution found it) when the
    plan holds it pending; an image the plan holds opened or settled gets
    "" (the read is a plain one), whatever other medium shares its file
    name (image_row over every entry: a shared name names none). Only a
    read that resolved to no image falls back to the pending medium
    ``about`` (the read's host and source text) names by a label. "" when
    the read names no pending medium."""
    root = _case_root(case_dir)
    pending = pending_media_open(root) if root is not None else []
    if not pending:
        return ""
    hit = None
    if image:
        from core.mount_plan import image_row
        entries = media_entries(root)
        i = image_row(root, entries, image)
        if i is not None:
            waiting = {str(e.get("path") or "") for e in pending}
            if str(entries[i].get("path") or "") not in waiting:
                return ""
            hit = entries[i]
    if hit is None and about:
        shared = shared_media_dirs(media_entries(root))
        hit = next((e for e in pending if media_named_in(e, about, shared)), None)
    if hit is None:
        return ""
    rel = _rel(root, str(hit.get("path") or ""))
    text, call = _open_step(root, hit)
    if call:
        return f"{rel} is not opened yet; the open is the analyst's call, not a work item: {text}"
    return f"{rel} is not opened yet: {text}"


def disk_media_staged_or_better(case_dir: str | os.PathLike | None) -> bool:
    """True when any disk media is staged/opened (intake exists for task gate)."""
    for e in media_entries(case_dir):
        if e.get("access_stage") in ("staged", "opened", "planned"):
            if e.get("file_exists") or e.get("access_stage") == "planned":
                # planned with file OR staged/opened
                if e.get("access_stage") == "planned" and not e.get("file_exists"):
                    continue
                return True
        if e.get("access_stage") == "staged" and e.get("file_exists"):
            return True
    # evidence_links disk entries
    root = _case_root(case_dir)
    if root is None:
        return False
    try:
        links_path = root / ".atlas" / "evidence_links.json"
        if links_path.is_file():
            import json
            data = json.loads(links_path.read_text(encoding="utf-8"))
            for ent in data.get("entries") or []:
                if isinstance(ent, dict) and str(ent.get("kind") or "").lower() == "disk":
                    return True
    except Exception:
        pass
    return False


def _task_text_is_diskish(task_text: str) -> bool:
    text = (task_text or "").casefold()
    return any(
        tok in text
        for tok in (
            "vmdk", "disk image", "raw image", "tsk.", "fileserver",
            "filesystem", "mmls", "fls", "mount",
        )
    )


def disk_access_terminal(case_dir: str | os.PathLike | None) -> bool:
    """True when every pending disk open is settled (opened or access_failed)."""
    if not profile_has_disk(case_dir):
        return True
    return not pending_media_open(case_dir) and bool(media_entries(case_dir))


def refuse_blocked_missing_evidence(
    case_dir: str | os.PathLike | None,
    task_text: str,
) -> Optional[str]:
    """Return refusal text when disk intake is staged — not 'missing evidence'."""
    if not _task_text_is_diskish(task_text):
        return None
    if not disk_media_staged_or_better(case_dir):
        return None
    pending = pending_media_open(case_dir)
    sample = pending[0] if pending else (media_entries(case_dir) or [{}])[0]
    path = _rel(_case_root(case_dir), str(sample.get("path") or "")) or "mount_plan entry"
    stage = sample.get("access_stage") or "n/a"
    return (
        "refusing blocked_missing_evidence: disk media is present "
        f"({path}; access_stage={stage}). {open_it(case_dir, sample)} — do "
        "not mark the task missing-evidence while the image is staged."
    )


def refuse_diskish_answered(
    case_dir: str | os.PathLike | None,
    task_text: str,
) -> Optional[str]:
    """Refuse answered while disk media is still pending open.

    A disk task answered from tabular output alone while the image's raw
    export stays staged is dishonest completion. Allow ``partial`` (honest
    incomplete) or answered after opened/access_failed.
    """
    if not _task_text_is_diskish(task_text):
        return None
    if not profile_has_disk(case_dir):
        return None
    pending = pending_media_open(case_dir)
    if not pending:
        return None
    sample = pending[0]
    return (
        "refusing answered: disk media is still pending open "
        f"({_rel(_case_root(case_dir), str(sample.get('path') or ''))}; "
        f"access_stage={sample.get('access_stage')}). "
        f"{open_it(case_dir, sample)}; or use status=partial after a durable "
        "access_failed is recorded on mount_plan — do not close the disk "
        "reconstruction task from tabular evidence alone."
    )


_ACCESS_LIMITATION_RE = re.compile(
    r"(?:access[_ -]?failed|disk[- ]level|tsk\.?mmls|non-interactive sudo|"
    r"sudo.*(?:required|password)|parsing.*(?:blocked|unresolvable)|"
    r"evtx.*(?:not (?:present|parsed)|absent)|"
    r"documented limitation|investigation limitation)",
    re.I,
)


def refuse_duplicate_access_limitation(
    case_dir: str | os.PathLike | None,
    description: str,
    *,
    existing_finding_texts: list[str] | None = None,
) -> Optional[str]:
    """Refuse another UNCONFIRMED finding that only restates Access Stage."""
    desc = description or ""
    if not _ACCESS_LIMITATION_RE.search(desc):
        return None
    # Once stage is terminal, one structural note is enough — block piles.
    terminal = disk_access_terminal(case_dir) or any(
        e.get("access_stage") == "access_failed" for e in media_entries(case_dir)
    )
    pending = pending_media_open(case_dir)
    if not terminal and not pending:
        return None
    prior = existing_finding_texts or []
    prior_hits = sum(1 for t in prior if _ACCESS_LIMITATION_RE.search(t or ""))
    if prior_hits >= 1 and (terminal or pending):
        return (
            "refusing duplicate access/limitation finding: Access Stage already "
            f"recorded ({'terminal' if terminal else 'pending open'}). "
            "Cite mount_plan / evidence_access once in Limitations — do not "
            "spawn additional UNCONFIRMED clones."
        )
    return None


# Directory names that say where a case keeps things, not which medium a
# path belongs to.
_MEDIA_LABEL_STOP = frozenset({
    "evidence", "analysis", "exports", "reports", "cases", "case", "home",
    "mnt", "media", "tmp", "var", "opt", "image", "images", "disk", "raw",
    "export", "exported", "mount", "mounted", "data",
})


def shared_media_dirs(entries: list[dict[str, Any]]) -> frozenset[str]:
    """Collection directories (lower case) that hold two or more media of
    the case: such a directory is the operator's folder, not one host's
    label, and names none of the media in it (ATLAS_ABSENCE_GATE_V2)."""
    from core.envfile import env_flag
    if not env_flag("ATLAS_ABSENCE_GATE_V2"):
        return frozenset()
    seen: dict[str, set[str]] = {}
    for e in entries or []:
        raw = str(e.get("path") or e.get("source") or "").replace("\\", "/").rstrip("/")
        parts = raw.split("/")
        if len(parts) >= 2 and parts[-2]:
            seen.setdefault(parts[-2].strip().lower(), set()).add(raw)
    return frozenset(d for d, media in seen.items() if len(media) >= 2)


def media_labels(entry: dict[str, Any], shared_dirs: frozenset[str] = frozenset()) -> set[str]:
    """The names by which a claim or a tool call refers to this medium: the
    image's file name and stem, the directory it was collected under (the
    operator's label for the host, unless it is in ``shared_dirs``), the
    segments of its stem that carry a digit or a mark, and the mount point
    it was opened at."""
    labels: set[str] = set()

    def _add(tok: str, min_len: int = 3) -> None:
        tok = (tok or "").strip().lower()
        if len(tok) >= min_len and not tok.isdigit() and tok not in _MEDIA_LABEL_STOP:
            labels.add(tok)

    for key in ("path", "source"):
        raw = str(entry.get(key) or "").replace("\\", "/").rstrip("/")
        if not raw:
            continue
        parts = raw.split("/")
        base = parts[-1]
        stem = base.rsplit(".", 1)[0] if "." in base else base
        _add(base)
        _add(stem)
        own_dir = parts[-2] if len(parts) >= 2 and parts[-2].strip().lower() not in shared_dirs else ""
        if own_dir:
            _add(own_dir, 2)          # the collection directory: a deliberate label
        # Segments of the stem and of the directory that carry a digit or a
        # mark name a host or a medium ("rm#3", "dc01"); plain words ("data",
        # "cdrive") and image extensions written as words ("e01") do not.
        for seg in re.split(r"[_\-\s]+", stem + " " + own_dir):
            if re.search(r"[\d#]", seg) and not _DISK_EXT_RE.search("." + seg):
                _add(seg)
    mount = ((entry.get("mount_result") or {}).get("mount_point")
             or entry.get("mount_point") or "")
    for seg in str(mount).replace("\\", "/").strip("/").split("/")[-2:]:
        _add(seg)
    return labels


def media_named_in(entry: dict[str, Any], text: str,
                   shared_dirs: frozenset[str] = frozenset()) -> bool:
    """Whether ``text`` (a claim, its evidence, the calls it cites) refers to
    this medium by one of its labels, as a whole word."""
    low = (text or "").lower()
    if not low:
        return False
    return any(re.search(rf"(?<![\w]){re.escape(label)}(?![\w])", low)
               for label in media_labels(entry, shared_dirs))


def absence_escape_blocked_by_access(
    case_dir: str | os.PathLike | None,
    about_text: str = "",
) -> Optional[str]:
    """Refuse prose 'absent from evidence' when disk media was never opened.

    Distinguishes never-opened (staged/planned) from inspected-absent.
    ``access_failed`` does not block the escape (collection genuinely failed).

    ``about_text`` - the claim, its supporting evidence and the calls it
    cites - scopes the check to the media the claim is about: an absence
    asserted of an opened image is not blocked because some other image in
    the case is still waiting to be opened (media_named_in). A claim that
    names no medium at all is judged against every pending one.
    """
    root = _case_root(case_dir)
    if root is None:
        return None
    if not profile_has_disk(root):
        return None
    entries = media_entries(root)
    pending = pending_media_open(root)
    if entries and not pending:
        return None
    first: dict[str, Any] = {}
    if not entries:
        # Disk class present but nothing planned yet — still block escape.
        sample, stage = "disk image", "planned"
    else:
        if about_text:
            shared = shared_media_dirs(entries)
            named = [e for e in entries if media_named_in(e, about_text, shared)]
            named_pending = [e for e in pending if media_named_in(e, about_text, shared)]
            if named and not named_pending:
                return None
            if named_pending:
                pending = named_pending
        first = pending[0] if pending else {}
        sample = _rel(root, str(first.get("path") or "")) or "disk image"
        stage = first.get("access_stage") or "planned"
    opened = f"opened ({open_call(root, first)})" if first else "opened"
    return (
        f"access_not_opened: disk media is {stage} ({sample}) — cannot treat "
        "event-log / filesystem sources as 'absent from evidence' until the "
        f"image is {opened} or access_failed is recorded."
    )


def media_hosts(case_dir: str | os.PathLike | None) -> list[dict[str, Any]]:
    """Every media entry (media_entries) with the host the Evidence Links
    give it (``link_host``: by its path, else by its source; an alias as
    its host label; "" when the links name none) and whether it still
    awaits an open that can be made (``awaits_open``: pending_media_open,
    less a row whose file and source are both gone, which nothing can
    open), or whether its open failed and nothing opened it since
    (``failed_open``: access_failed, with the same exception, and less a
    source whose export opened: the image is read through the export).
    Worked out once by a pass that asks about many hosts."""
    root = _case_root(case_dir)
    if root is None:
        return []
    entries = media_entries(root)
    waiting = {str(e.get("path") or "") for e in pending_media_open(root)}
    # By path, never by name: two hosts' images are often named alike.
    exported = {t for e in entries if e.get("access_stage") == "opened" and e.get("source")
                for t in _vmdk_chain_tokens(str(e["source"])) if os.path.isabs(t)}
    try:
        from core.evidence_links import host_for_image, resolve_host_label
    except Exception:  # noqa: BLE001 - without links every image is host-less
        host_for_image = None  # type: ignore[assignment]
    for e in entries:
        path, src = str(e.get("path") or ""), str(e.get("source") or "")
        host = ""
        if host_for_image is not None:
            try:
                host = host_for_image(path, root) or host_for_image(src, root)
                host = resolve_host_label(root, host) if host else ""
            except Exception:  # noqa: BLE001
                host = ""
        e["link_host"] = host
        there = bool(e.get("file_exists")) or _path_exists(root, src)
        e["awaits_open"] = path in waiting and there
        e["failed_open"] = (e.get("access_stage") == "access_failed" and there
                            and not _vmdk_chain_tokens(path) & exported)
    return entries


def pending_media_for_hosts(
    case_dir: str | os.PathLike | None,
    hosts: Any = (),
    about_text: str = "",
    *,
    media: Optional[list[dict[str, Any]]] = None,
    failed: bool = False,
) -> list[dict[str, Any]]:
    """The media no call opened yet that a statement about ``hosts`` rests
    on: the images the Evidence Links give to one of them (aliases
    resolved) and every image the links give to no host, which stands for
    any host (the contents index's rule for a host-less image).
    ``about_text`` adds the media it names by label (media_named_in), so a
    statement that names only opened media is judged on them; with neither
    a host nor a named medium every pending medium is in scope. ``media``
    is media_hosts' list when the caller already has it. ``failed``: the
    media of the same scope whose open failed (``failed_open``) instead;
    an image the links give to no host then stands only for a host with no
    image of its own: nothing can open it, and a host whose own image
    opened is judged on that one."""
    media = media_hosts(case_dir) if media is None else media
    waiting = [e for e in media if e.get("failed_open" if failed else "awaits_open")]
    if not waiting:
        return []
    want: set[str] = set()
    for h in hosts or ():
        h = str(h or "").strip()
        if not h:
            continue
        try:
            from core.evidence_links import resolve_host_label
            h = resolve_host_label(case_dir, h) or h
        except Exception:  # noqa: BLE001
            pass
        want.add(h.casefold())
    named: set[int] = set()
    if about_text:
        shared = shared_media_dirs(media)
        named = {id(e) for e in media if media_named_in(e, about_text, shared)}
    if not want and not named:
        return waiting
    own = failed and any(str(e.get("link_host") or "").casefold() in want for e in media)
    return [e for e in waiting
            if id(e) in named
            or (want and (str(e.get("link_host") or "").casefold() in want
                          or (not e.get("link_host") and not own)))]


def refuse_absent_from_unopened(
    case_dir: str | os.PathLike | None,
    hosts: Any = (),
    about_text: str = "",
    *,
    media: Optional[list[dict[str, Any]]] = None,
) -> Optional[str]:
    """Why no source can be called absent for ``hosts`` yet: what an image
    in scope (pending_media_for_hosts) holds is unknown, because no call
    opened it, or because its open failed and nothing opened it since. The
    refusal names the image, its access stage, the plan's next tool (or the
    failed open's error), the intake listing's failure when the index
    recorded one, and the way on: open it and look; when it does not open,
    limit the part as unreadable. A limitation has that basis, so a failed
    open holds the absence here. An absence finding has none, which is why
    its guard (absence_escape_blocked_by_access) lets a recorded failed
    open pass. None once every image in scope opened."""
    media = media_hosts(case_dir) if media is None else media
    held = pending_media_for_hosts(case_dir, hosts, about_text, media=media)
    never = bool(held)
    if not held:
        held = pending_media_for_hosts(case_dir, hosts, about_text, media=media, failed=True)
    if not held:
        return None
    clause = held_image_clause(case_dir, held, never=never)
    first = held[0]
    one_host = (" A part about one host is limited there by naming the host in the reason."
                if len(held) > 1 and not any(str(h or "").strip() for h in hosts or ()) else "")
    step, call = _open_step(case_dir, first)
    if call:
        step = "Open it: " + step + (_TSK_NAMESPACE if step.startswith("tsk_") else "")
    if never:
        way = (". Then look for the source in it (tsk_fls over its directory) and limit the part as "
               "source_absent if it is not there; if the open fails, limit the part as unreadable: name the "
               "image in the reason and cite the failed call." if call
               else "." if _LIMIT_UNREADABLE in step
               else "; until it is opened, limit the part as unreadable: name the image in the reason.")
        return (f"{clause}, so what it holds is unknown and no source can be called absent from it. "
                f"{step}{way}" + one_host)
    way = ("; then look for the source in it (tsk_fls over its directory) and limit the part as "
           "source_absent if it is not there. If no volume opens, limit the part as unreadable: name the "
           "image in the reason and cite the failed open." if call else ".")
    return (f"{clause}, so what it holds is unknown and no source can be called absent from it. "
            f"{step}{way}" + one_host)


def held_image_clause(case_dir: str | os.PathLike | None, held: list[dict[str, Any]], *, never: bool) -> str:
    """What is known of the media ``held`` (a pending_media_for_hosts list,
    the one to name first): "'<image>' was never opened (access_stage=<stage>
    [; the intake listing failed: <why>])", or with ``never`` false "'<image>'
    did not open (access_stage=access_failed: <error>[; ...])", then " and N
    more (<images>)" for the rest. The listing's reason is the contents
    index's record of the failed intake listing, cut at 200 characters."""
    root = _case_root(case_dir)
    try:
        from core.contents_index import _rel, failed_images
        names = [_rel(root, str(e.get("path") or "")) for e in held]
        why = " ".join(str(dict(failed_images(root)).get(names[0]) or "").split())
    except Exception:  # noqa: BLE001 - the refusal stands without the listing's reason
        names, why = [str(e.get("path") or "") for e in held], ""
    first = held[0]
    detail = f"access_stage={first.get('access_stage') or 'planned'}"
    error = " ".join(str(first.get("access_error") or "").split())
    if not never and error:
        detail += f": {error[:200]}"
    if why:
        detail += f"; the intake listing failed: {why[:200]}"
    more = ""
    if len(names) > 1:
        more = (f" and {len(names) - 1} more ({', '.join(names[1:4])}"
                + (", ..." if len(names) > 4 else "") + ")")
    return f"'{names[0]}' {'was never opened' if never else 'did not open'} ({detail}){more}"


def winevt_search_attempted_in_cmds(cmds: list) -> bool:
    """True when the trace shows a search of a Windows event log, in
    whichever layout the media uses (core.eventlog_layout). A search of the
    extracted $MFT for the log directory, a path resolution to it and a
    parse of a log are all real attempts, so the check reads the command,
    the tool name and the arguments, not the bare command line alone."""
    from core.eventlog_layout import search_attempted
    return search_attempted(cmds or [])


def absence_escape_blocked_for_winevt(
    case_dir: str | os.PathLike | None,
    cmds: list | None = None,
    claim_text: str = "",
) -> Optional[str]:
    """Block 'the event log is absent' when disk is opened but the log of
    the layout this media uses was never searched.

    Complements :func:`absence_escape_blocked_by_access` (never-opened case).
    The layout is derived from the evidence (core.eventlog_layout): a trace
    that listed the legacy .Evt logs is asked for a legacy search, one that
    listed winevt/Logs for an EVTX search, and the claim's own words decide
    when the trace shows neither. When nothing establishes a layout there
    is no requirement to state, and the escape is not blocked: a demand for
    artifacts the media cannot hold would never be satisfied.
    """
    from core.eventlog_layout import demand, layouts_in_evidence, search_attempted
    root = _case_root(case_dir)
    if root is None:
        return None
    if not profile_has_disk(root):
        return None
    entries = media_entries(root)
    if not entries:
        return None
    pending = pending_media_open(root)
    if pending:
        # Never-opened path is handled by absence_escape_blocked_by_access.
        return None
    opened = any(e.get("access_stage") == "opened" for e in entries)
    if not opened:
        return None
    layouts = layouts_in_evidence(cmds or [], claim_text)
    if not layouts:
        return None
    if search_attempted(cmds or [], layouts):
        return None
    return (
        "eventlog_not_searched: disk media is opened but the trace never "
        f"searched the Windows event log this media uses. Search {demand(layouts)} "
        "before claiming it is absent from evidence."
    )


def staged_media_basenames(case_dir: str | os.PathLike | None) -> list[str]:
    """Basenames of staged/opened/planned media for DAIR evidence grounding."""
    names: list[str] = []
    for e in media_entries(case_dir):
        if e.get("access_stage") in ("planned", "staged", "opened"):
            p = str(e.get("path") or "")
            if p:
                names.append(os.path.basename(p).lower())
            src = str(e.get("source") or "")
            if src:
                names.append(os.path.basename(src).lower())
    return names


def export_raw_registered(case_dir: str | os.PathLike | None) -> bool:
    """True when a staged/exported raw still exists on disk."""
    for e in media_entries(case_dir):
        if e.get("origin") == "export_raw" and e.get("file_exists"):
            if e.get("access_stage") in ("staged", "opened", "planned"):
                return True
    return False


def any_media_opened(case_dir: str | os.PathLike | None) -> bool:
    return any(e.get("access_stage") == "opened" for e in media_entries(case_dir))


def is_tsk_open_tool(tool_name: str) -> bool:
    """Whether ``tool_name`` (any spelling: listed, dotted, the server's or
    the bare stem) opens an image's filesystem."""
    from core.coverage_ledger import listed_tool_name
    name = listed_tool_name(tool_name)
    return bool(name) and (name in _TSK_OPEN_TOOLS or f"tsk_{name}" in _TSK_OPEN_TOOLS)


def _already_opened(root: Path, image_path: str) -> bool:
    """Whether the plan holds the image the path names (the entry a failed
    open would be written on, mount_plan.image_row) as open: a call opened
    it, or the intake mounted it (ATLAS_ABSENCE_GATE_V2; off: never)."""
    from core.envfile import env_flag
    if not env_flag("ATLAS_ABSENCE_GATE_V2"):
        return False
    from core.mount_plan import image_row, load_mount_plan
    images = load_mount_plan(root).get("images") or []
    i = image_row(root, images, image_path)
    return i is not None and images[i].get("status") in ("opened", "mounted")


def is_tsk_read_opener(tool_name: str) -> bool:
    """Whether ``tool_name`` reads a file inside an image, which opens the
    image when it succeeds (ATLAS_ABSENCE_GATE_V2; off: never)."""
    from core.coverage_ledger import listed_tool_name
    from core.envfile import env_flag
    if not env_flag("ATLAS_ABSENCE_GATE_V2"):
        return False
    name = listed_tool_name(tool_name)
    return bool(name) and (name in _TSK_READ_OPENERS or f"tsk_{name}" in _TSK_READ_OPENERS)


def reads_filesystem(tool_name: str) -> bool:
    """Whether a successful call of ``tool_name`` (any spelling, or the bare
    program) went through an image's filesystem: it opened one or read a
    file inside one. By the two name sets alone: the switch decides what
    the access plan records, not what a call did."""
    from core.coverage_ledger import listed_tool_name
    name = listed_tool_name(tool_name)
    both = _TSK_OPEN_TOOLS | _TSK_READ_OPENERS
    return bool(name) and (name in both or f"tsk_{name}" in both)


def parse_tool_result_success(result_text: str) -> tuple[bool, str]:
    """Interpret agent-facing tool result text into (success, error_snippet).

    JSON bodies with ``success: false`` (incl. failure_class=sudo_auth) must
    not be treated as success merely because they lack a TOOL ERROR prefix.
    """
    text = (result_text or "").strip()
    if not text:
        return False, "empty tool result"
    if text.startswith(("TOOL ERROR", "ERROR")):
        return False, text[:300]
    try:
        import json
        # Toolbox may wrap JSON; find first object.
        start = text.find("{")
        if start >= 0:
            data = json.loads(text[start:])
            if isinstance(data, dict) and "success" in data:
                ok = bool(data.get("success"))
                err = str(
                    data.get("stderr")
                    or data.get("error")
                    or data.get("failure_class")
                    or ""
                )[:300]
                return ok, err
    except Exception:
        pass
    # Non-JSON success path (rare for MCP tools).
    if '"success": false' in text.lower() or '"success":false' in text.lower():
        return False, text[:300]
    return True, ""


def record_open_from_tool(
    case_dir: str | os.PathLike | None,
    *,
    tool_name: str,
    cmd_or_args: str,
    success: bool,
    error: str = "",
) -> Optional[dict[str, Any]]:
    """Persist opened / access_failed on mount_plan after TSK (or similar) tools."""
    root = _case_root(case_dir)
    read_opener = not is_tsk_open_tool(tool_name) and is_tsk_read_opener(tool_name)
    if root is None or not (is_tsk_open_tool(tool_name) or read_opener):
        return None
    if read_opener and not success:
        return None
    # Extract a path-like token from args/cmd.
    blob = cmd_or_args or ""
    candidates: list[str] = []
    for m in re.finditer(
        r'["\']([^"\']+\.(?:raw|dd|img|vmdk|e01|ex01|vhd|vhdx|iso))["\']',
        blob,
        re.I,
    ):
        candidates.append(m.group(1))
    if not candidates:
        for m in re.finditer(
            r'(/[^\s"\']+\.(?:raw|dd|img|vmdk|e01|ex01|vhd|vhdx|iso))',
            blob,
            re.I,
        ):
            candidates.append(m.group(1))
    if not candidates:
        # The raw device ewfmount exposes (mnt/<stem>/ewf/ewf1) is what the
        # mount helpers tell the analyst to run TSK against when a volume
        # does not mount, and a disk container's raw view (mnt/<stem>/disk)
        # what a tool result names; reading either opens its image.
        stems = {m.group(1) for m in re.finditer(r'mnt/([^/\s"\']+)/(?:ewf/ewf\d+|disk(?![\w.-]))', blob)}
        if stems:
            try:
                from core.mount_plan import _mount_stem, load_mount_plan
                for img in load_mount_plan(root).get("images") or []:
                    if _mount_stem(img) in stems and img.get("path"):
                        candidates.append(str(img["path"]))
            except Exception:  # noqa: BLE001 - an unreadable plan leaves the fallback below
                pass
    # A path the call itself named (its arguments or the device of a mount
    # the plan maps) may settle the file's kind; the one-pending fallback
    # below is a guess, and a guess seals no kind.
    named = bool(candidates)
    if not candidates:
        # Fall back: mark first staged/planned export if only one exists.
        pending = [
            e for e in media_entries(root)
            if e.get("access_stage") in ("staged", "planned") and e.get("file_exists")
        ]
        if len(pending) == 1:
            candidates = [str(pending[0].get("path"))]
    if not candidates:
        return None
    image_path = candidates[0]
    try:
        from core.mount_plan import mark_image_opened, mark_image_access_failed
        if success:
            plan = mark_image_opened(root, image_path, tool=tool_name)
            if named:
                # The filesystem opened: a file both tool families could
                # have read is disk media (core.evidence_profile). After the
                # plan writer returned, outside its lock.
                try:
                    from core.evidence_profile import settle_kind
                    settle_kind(root, image_path, "disk", tool=tool_name)
                except Exception:  # noqa: BLE001 - the open stands recorded
                    pass
            return plan
        if _already_opened(root, image_path):
            # One failed call (a wrong offset, a bad inode) does not undo an
            # open another call recorded (ATLAS_ABSENCE_GATE_V2).
            return None
        return mark_image_access_failed(
            root, image_path, error=error or f"{tool_name} failed", tool=tool_name,
        )
    except Exception:
        return None
