"""Input Scale — cost sensor + hard safety floors for bulk forensic tools.

Feeds the Context Budget Manager with size/shard estimates. Middleware uses
``check()`` to soft-refuse calls that cannot fit the remaining tool-output
budget (or absolute floors). Investigation affinity re-orders shards when
task/plan text is available; otherwise size + name heuristics apply.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from core.envfile import env_int
from core.paths import path_args

# The per-file inputs of the bulk parsers, the inputs this budget counts. A
# folder hunt (chainsaw's evtx_dir) and a tool's rules folder are no bulk
# input; tests/core/test_input_path_registry.py keeps these evidence names.
BULK_INPUT_PARAM_NAMES = (
    "file_path", "file1", "file2", "directory", "path", "image_path", "evtx_path", "hive_path",
    "evidence_path", "input_path", "target_path",
)

MAX_DIR_FILES = env_int("ATLAS_INPUT_MAX_DIR_FILES", 1)
MAX_FILE_BYTES = env_int("ATLAS_INPUT_MAX_FILE_BYTES", 64 * 1024 * 1024)
SHARD_LIST_CAP = env_int("ATLAS_INPUT_SHARD_LIST_CAP", 25)

_BULK_PARSE_RE = re.compile(
    r"(?:ez_ez_evtxecmd|ez_evtxecmd|ez_ez_mftecmd|ez_mftecmd|"
    r"misc_evtx_|misc_chainsaw|hayabusa_|"
    r"plaso_|yara_yara_scan|yara_scan|carve_|"
    r"job_job_start_hayabusa)",
    re.IGNORECASE,
)

_NARROWING_ARGS = frozenset({
    "event_ids", "inc", "pattern", "where", "query", "regex",
    "start", "end", "time_start", "time_end", "since", "until",
    "limit", "max_events", "plugin",
})

_EVTX_EXT = {".evtx"}
_BULK_EXTS = {
    ".evtx", ".pcap", ".pcapng", ".e01", ".vmdk", ".raw", ".dd",
    ".mem", ".dmp", ".vmem", ".mft",
}

_AFFINITY_RULES: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (("rdp", "terminal services", "remote desktop", "nla"),
     ("terminalservices", "remotcon", "rdpclient", "rdpcore")),
    (("bitlocker", "tpm", "fve"),
     ("bitlocker", "fve", "tpm")),
    (("usb", "removable", "thumb drive", "pnp"),
     ("kernel-pnp", "driverframeworks", "usbstor", "wpd-mtp")),
    (("lateral", "psexec", "wmi", "smb", "pass-the-hash", "pth", "auth"),
     ("security", "sysmon", "microsoft-windows-smb", "powershell")),
    (("firewall", "vpn"),
     ("firewall", "ras", "security")),
    (("powershell", "scriptblock"),
     ("powershell", "scriptblock")),
    (("defender", "malware", "amsi"),
     ("windows defender", "amsi", "security")),
)


def is_bulk_parse_tool(tool_name: str) -> bool:
    return bool(_BULK_PARSE_RE.search(tool_name or ""))


# The repeat gate's key (ATLAS_REPEAT_KEY_PATHS): every argument except
# those that cannot change a finished result: a time budget always, and how
# many rows a call shows when it writes its whole output to a file.
_BUDGET_ARGS = frozenset({"timeout", "timeout_per_file", "wall_clock_budget_s"})
_SIZE_ARGS = frozenset({"max_records", "max_results", "max_hits", "top_n"})
_OUTPUT_ARGS = ("output_path", "output_dir", "output_csv", "output_file", "output_json")


# The tools the new key applies to (a staged rollout): the event-log
# dump and filter, the calls the per-call deadline cuts and resumes. Every
# other bulk tool keeps the full-argument key until a run shows the new one
# works; extend this set then.
REPEAT_KEY_TOOLS = ("evtx_dump", "evtx_filter")


def _uses_repeat_key(tool: str) -> bool:
    name = str(tool or "").replace(".", "_")
    return any(name == t or name.endswith("_" + t) for t in REPEAT_KEY_TOOLS)


def repeat_key_on() -> bool:
    from core.envfile import env_flag
    return env_flag("ATLAS_REPEAT_KEY_PATHS", True)


def repeat_fingerprint(tool: str, args: dict | None, case_dir: str | None = None) -> str:
    """The bulk repeat gate's key for a call: for the tools of
    REPEAT_KEY_TOOLS what it reads, narrows to and writes, not its time
    budget or (for a call writing a file) its display size; for every other
    tool, and with the switch off, core.deferred_intents.args_fingerprint."""
    from core.deferred_intents import args_fingerprint
    if not repeat_key_on() or not _uses_repeat_key(tool):
        return args_fingerprint(tool, args, case_dir)
    import hashlib
    import json
    if case_dir is None:
        try:
            from core.execution_log import log as _elog
            case_dir = _elog.case_dir()
        except Exception:  # noqa: BLE001
            case_dir = None
    args = dict(args or {})
    writes = any(args.get(o) for o in _OUTPUT_ARGS)
    subset = {k: v for k, v in args.items()
              if not k.startswith("_") and v is not None and v != "" and k not in _BUDGET_ARGS
              and not (writes and k in _SIZE_ARGS)}
    from core.call_memo import canonical_args
    canon, _paths = canonical_args(subset, case_dir)
    blob = json.dumps({"tool": tool, "args": canon}, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def _has_narrowing(args: dict) -> bool:
    for k in _NARROWING_ARGS:
        v = args.get(k)
        if v is None or v == "":
            continue
        if isinstance(v, (list, tuple, dict)) and not v:
            continue
        return True
    return False


def writes_to_disk(tool_name: str, args: dict | None) -> bool:
    """Whether a call's output goes to a file rather than into the
    conversation: its arguments name an output (core.paths.output_paths), or
    the tool's registration declares ``writes_output`` (its output folder
    defaults to the case's own). Such a parse adds no text per input file to
    the context; its result is the artifact summary."""
    from core.paths import output_paths
    if output_paths(dict(args or {})):
        return True
    try:
        from tools.tool_capabilities import tool_declares
        return tool_declares(tool_name, "writes_output")
    except Exception:  # noqa: BLE001 - no registry: the call's own arguments decide
        return False


def _input_paths(tool_name: str, args: dict) -> list[tuple[str, str]]:
    """The bulk inputs a call names; none of a live tool (its paths are the
    endpoint's, core.paths.remote_paths)."""
    return [(k, os.path.expanduser(v)) for k, v in path_args(tool_name, args, BULK_INPUT_PARAM_NAMES)]


def _dir_children(path: str, exts: set[str] | None = None) -> list[Path]:
    root = Path(path)
    if not root.is_dir():
        return []
    kids: list[Path] = []
    try:
        for p in root.iterdir():
            if not p.is_file():
                continue
            if exts and p.suffix.lower() not in exts:
                continue
            kids.append(p)
    except OSError:
        return []
    return kids


def estimate_path_cost_tokens(path: str) -> int:
    try:
        st = os.stat(path)
    except OSError:
        return 0
    if os.path.isdir(path):
        total = 0
        for child in _dir_children(path, _BULK_EXTS)[:500]:
            try:
                total += child.stat().st_size
            except OSError:
                continue
        return max(50_000, total // 50)
    return max(500, st.st_size // 100)


def affinity_score(path: str, focus_text: str) -> float:
    """Public alias for investigation-driven path scoring."""
    return _affinity_score(path, focus_text)


def shard_order_neutral_on() -> bool:
    """ATLAS_SHARD_ORDER_NEUTRAL: a path ranks by the words of the
    model's own focus text it holds, then by name; no word list maps a
    question to a log, and no log is preferred or penalised by its name."""
    from core.envfile import env_flag
    return env_flag("ATLAS_SHARD_ORDER_NEUTRAL", True)


def _affinity_score(path: str, focus_text: str) -> float:
    text = (focus_text or "").casefold()
    name = path.replace("\\", "/").casefold()
    score = 0.0
    if shard_order_neutral_on():
        base = Path(path).stem.casefold()
        # Every occurrence counts, as the focus text repeats what it is about.
        for tok in re.findall(r"[a-z0-9]{4,}", text):
            if tok in base or tok in name:
                score += 1.5
        return score
    if not text:
        base = Path(path).name.casefold()
        if base == "security.evtx":
            score += 5.0
        elif base in ("system.evtx", "application.evtx"):
            score += 3.0
        elif "diagnostic" in base or "operational" in base:
            score -= 1.0
        return score
    for keywords, needles in _AFFINITY_RULES:
        if any(k in text for k in keywords):
            if any(n in name for n in needles):
                score += 8.0
    base = Path(path).stem.casefold()
    # Prefer the canonical Security.evtx over similarly named channels when
    # authentication / lateral-movement vocabulary is in focus.
    if base == "security" and any(
            k in text for k in (
                "auth", "logon", "lateral", "admin", "vpn",
                "credential", "bruteforce", "spray")):
        score += 6.0
    for tok in re.findall(r"[a-z0-9]{4,}", text):
        if tok in base or tok in name:
            score += 1.5
    if "diagnostic" in name and "diagnostic" not in text:
        score -= 2.0
    if "adminless" in name and "adminless" not in text:
        score -= 1.5
    return score


def _focus_text_from_case(case_dir: str | None) -> str:
    if not case_dir:
        return ""
    parts: list[str] = []
    root = Path(case_dir)
    for rel in (
        ".atlas/investigation_tasks.json",
        ".atlas/investigation_plan.json",
        "CASE.md",
    ):
        path = root / rel
        if not path.is_file():
            continue
        try:
            parts.append(
                path.read_text(encoding="utf-8", errors="replace")[:80_000])
        except OSError:
            continue
    return "\n".join(parts)


def rank_shards(
    paths: list[Path],
    *,
    focus_text: str = "",
    cap: int = SHARD_LIST_CAP,
) -> list[dict[str, Any]]:
    scored: list[tuple[float, Path, int]] = []
    for p in paths:
        try:
            size = p.stat().st_size
        except OSError:
            size = 0
        scored.append((_affinity_score(str(p), focus_text), p, size))
    if shard_order_neutral_on():
        scored.sort(key=lambda t: (-t[0], t[1].name.lower()))
    else:
        scored.sort(key=lambda t: (-t[0], t[2], t[1].name.lower()))
    out: list[dict[str, Any]] = []
    for aff, p, size in scored[:cap]:
        out.append({
            "path": str(p),
            "bytes": size,
            "affinity": round(aff, 2),
            "est_tokens": estimate_path_cost_tokens(str(p)),
        })
    return out


def _shards_more(path: str, total: int, shown: int) -> dict[str, Any]:
    """The total of a directory's files a ranked slice comes from and, past
    the slice, the listing that pages through the rest, so the cut hides
    nothing (ATLAS_SHARD_ORDER_NEUTRAL)."""
    if not shard_order_neutral_on():
        return {}
    out: dict[str, Any] = {"shards_total": total}
    if total > shown:
        out["shards_more"] = (f"+{total - shown} more files: misc.list_evidence_dir(path={path!r}, "
                              f"offset=0) lists every one by name")
    return out


def should_force_artifact_only(
    tool_name: str,
    args: dict,
    *,
    available_tool_tokens: int | None = None,
) -> bool:
    """True when a bulk parse may run but must not dump into the LLM.

    Disk-first bootstrap: large single files without narrowing filters are
    allowed to execute (write CSV/JSON on disk) while agent-facing output is
    forced through artifact_ready + profile compaction.
    """
    if not is_bulk_parse_tool(tool_name):
        return False
    # A folder parsed to disk: its result is compacted as a large file's is,
    # filtered or not (the per-file text never enters the context).
    if any(os.path.isdir(p) for _k, p in _input_paths(tool_name, args)) and writes_to_disk(tool_name, args):
        return True
    try:
        from core.llm_check import session_limits
        lim = session_limits()
        if lim is not None and lim.disk_first:
            return True
    except Exception:
        pass
    if _has_narrowing(args):
        return False
    tool_budget = (
        available_tool_tokens if available_tool_tokens is not None else 8_000)
    for _key, path in _input_paths(tool_name, args):
        if not path or not os.path.exists(path) or os.path.isdir(path):
            continue
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        est = estimate_path_cost_tokens(path)
        if size > MAX_FILE_BYTES or est > tool_budget:
            return True
    return False


def _prior_identical_refusals(tool_name: str, path: str) -> int:
    """Count earlier input_scale abandons of the same tool + directory.

    Read from the live execution trace (fail-open): the middleware records
    each refusal as call_abandoned with reason
    "input_scale: <tool> refused: directory '<path>' …".
    """
    try:
        from core.execution_log import log
        needle_tool = str(tool_name)
        needle_path = repr(str(path))
        n = 0
        for e in log._entries:
            if e.get("type") != "call_abandoned":
                continue
            reason = str(e.get("reason") or "")
            if (reason.startswith("input_scale")
                    and needle_tool in reason and needle_path in reason):
                n += 1
        return n
    except Exception:
        return 0


def check(
    tool_name: str,
    args: dict,
    *,
    case_dir: str | None = None,
    available_tool_tokens: int | None = None,
    max_dir_files: int | None = None,
) -> dict[str, Any] | None:
    """Return a refusal dict if the call is over scale/budget, else None.

    Large **single files** without filters are not refused — they run
    disk-first (see ``should_force_artifact_only``), and so does a directory
    parse written to disk (writes_to_disk). A multi-file directory whose
    output would enter the conversation, and an over-budget aggregate of
    one, still refuse with a shard plan.
    """
    if not is_bulk_parse_tool(tool_name):
        return None

    dir_limit = max_dir_files if max_dir_files is not None else MAX_DIR_FILES
    dir_limit = max(1, min(int(dir_limit), 8))
    tool_budget = (
        available_tool_tokens if available_tool_tokens is not None else 8_000)
    focus = _focus_text_from_case(case_dir)
    narrowing = _has_narrowing(args)
    to_disk = None

    for key, path in _input_paths(tool_name, args):
        if not path or not os.path.exists(path):
            continue

        if os.path.isdir(path):
            # The file count stands for context only when each file's output
            # enters the conversation; a parse written to disk runs whole and
            # its result is compacted (should_force_artifact_only).
            if to_disk is None:
                to_disk = writes_to_disk(tool_name, args)
            if to_disk:
                continue
            kids = (_dir_children(path, _EVTX_EXT)
                    or _dir_children(path, _BULK_EXTS))
            if not kids:
                try:
                    kids = [p for p in Path(path).iterdir() if p.is_file()][:500]
                except OSError:
                    kids = []
            if len(kids) > dir_limit:
                shards = rank_shards(kids, focus_text=focus)
                example = dict(args)
                if shards:
                    example[key] = shards[0]["path"]
                # Escalate identical repeats: the same directory refusal can be
                # issued again and again when the ranked shards sit in a side
                # field the model skips. From the second repeat on, put the concrete file
                # paths INSIDE the error text and bar the directory call.
                repeats = _prior_identical_refusals(tool_name, path)
                top_paths = [s["path"] for s in shards[:3]]
                if repeats >= 1 and top_paths:
                    err = (
                        f"REPEATED REFUSAL (#{repeats + 1}) — {tool_name} on "
                        f"directory {path!r} was already refused with this "
                        f"exact reason. STOP passing this directory. Call "
                        f"{tool_name} with exactly ONE of these files next: "
                        + " | ".join(top_paths)
                    )
                else:
                    err = (
                        f"{tool_name} refused: directory {path!r} has "
                        f"{len(kids)} files; context budget allows at most "
                        f"{dir_limit} per call. Pass one file (or a filtered "
                        f"subset) — do not re-pass the whole directory."
                        + (f" Highest-value files: {' | '.join(top_paths)}"
                           if top_paths else "")
                    )
                more = _shards_more(path, len(kids), len(shards))
                return {
                    "success": False,
                    "gate": "input_scale",
                    "error": err,
                    **more,
                    "hint": (
                        "Disk-first: parse the highest-affinity single file "
                        "(stdout will be compacted to artifact_ready + "
                        "profile). Then query the CSV with table.*. "
                        "Full coverage = table windows later, not a dir dump."
                    ),
                    "shards": shards,
                    "next_call_example": {
                        "tool": tool_name,
                        "arguments": example,
                    },
                    "available_for_tool_output_tokens": tool_budget,
                }
            est = estimate_path_cost_tokens(path)
            if est > tool_budget and not narrowing and len(kids) > 1:
                shards = rank_shards(kids or [Path(path)], focus_text=focus)
                example = dict(args)
                if shards:
                    example[key] = shards[0]["path"]
                more = _shards_more(path, len(kids), len(shards))
                return {
                    "success": False,
                    "gate": "context_budget",
                    **more,
                    "error": (
                        f"{tool_name} refused: estimated dump "
                        f"~{est} tokens exceeds remaining tool-output budget "
                        f"~{tool_budget}. Narrow to one file."
                    ),
                    "hint": (
                        "Pick a single high-affinity file from shards for a "
                        "disk-first parse."
                    ),
                    "shards": shards,
                    "next_call_example": {
                        "tool": tool_name,
                        "arguments": example,
                    },
                    "available_for_tool_output_tokens": tool_budget,
                }
            continue

        # Single files: never refuse for size alone — disk-first + compact.
        # (should_force_artifact_only handles agent-facing compaction.)
        _ = narrowing
    return None
