"""Explorer's thumbnail caches: thumbcache_*.db (CMMM entries, Vista and
later, in each profile's AppData/Local/Microsoft/Windows/Explorer) and the
older Thumbs.db (an OLE file beside the pictures). A cache keeps the
picture of a file Explorer showed, also after the file is deleted or moved.

extract runs Vinetto (github.com/AtesComp/Vinetto, GPLv3, a separate
program) once per cache file and lists the pictures it wrote. A cache entry
names its file only by a thumbnail id; the Windows search index holds that
id beside the file's path (System.ThumbnailCacheId), so with edb_path the
tool maps each entry itself (tools.winsearch.thumbnail_id_map, both stores).
"""
from __future__ import annotations

import binascii
import csv
import os
import re
import shutil
import warnings

from core import DEFAULT_TIMEOUT, output_safe, run_with_output_file
from core.input_kind import (
    _ESE_MAGIC,
    _head8,
    _with_gate,
    is_search_index,
    refuse_non_thumbcache,
)
from core.paths import (
    allowed_input_roots,
    assert_output_safe,
    missing_program_result,
    program_argv,
    tool_program,
    unique_output_stem,
    within_roots,
)
from core.tool_server import ToolServer
from tools.winsearch import thumbnail_id_map

mcp = ToolServer("thumbcache")

_INSTALL = "re-run ./install.sh (Vinetto, pinned in install-versions.env)"
_LOG = "vinetto.txt"
_COLUMNS = ("cache_file", "entry_id", "ext", "picture_path", "width", "height",
            "mapped_path", "mapped_modified", "id_byte_order")
# Pictures named in artifact_paths and rows shown in the result: what a
# reply can use; the TSV and the folders hold all of them.
_PICTURES_LISTED = 8
_ROWS_SHOWN = 10
_INDEX_DIR = "ProgramData/Microsoft/Search/Data/Applications/Windows"
# The store Windows 11 writes first: where a volume keeps both, a text
# names the one in use before the one an upgrade left behind.
_INDEX_NAMES = ("Windows.db", "Windows.edb")
_INDEX_LOCATION = f"{_INDEX_DIR}/Windows.edb, or Windows.db on Windows 11"
# Vinetto names a picture by its entry id, a later picture of the same id
# in the same cache <id>_<n> (tdb_streams.getFileName).
_REPEAT_RE = re.compile(r"^(.*)_\d+$")


def _beside(path: str, held, root: str = "") -> list[str]:
    """The index files at the format's place under the nearest parent
    folder of ``path`` that holds one (the volume's root, whatever folders
    lie above it); [] when no parent does. ``held``: whether a path is such
    a file. ``root``: a folder on disk the search never climbs above."""
    folder = os.path.dirname(path)
    while True:
        hits = [p for p in (os.path.join(folder, _INDEX_DIR, n) for n in _INDEX_NAMES) if held(p)]
        parent = os.path.dirname(folder)
        if hits or parent == folder or (root and not within_roots(parent, [root])):
            return hits
        folder = parent


def _volume_indexes(cache: str) -> list[str]:
    """The search index files of the volume a cache lies on, each in a form
    a call passes as edb_path. A registered copy of an image entry is
    answered from that entry alone, by the image handle of the index the
    contents index lists on the entry's own image and volume: the
    extraction folder is keyed by the image's stem, so the files beside a
    copy can be another image's or another volume's. Any other cache (a
    mounted volume, a copied host folder) by the files on disk under its
    own tree, searched no higher than the deepest allowed input root it
    lies in (the case's evidence folder, an attached root, the case folder:
    what lies above is not that root's evidence), else by the handle as for
    a copy. [] when neither knows one: a copy with image handles off, an
    index kept on another volume. Limits: the nearest tree with an index
    wins, so a cache filed below another host's folder would be offered
    that host's index; its ids then match nothing and the result says so.
    Outside a run no copy is known as one and it is searched on disk."""
    cache = os.path.abspath(cache)
    try:
        from core import contents_index as ci
        from core.evidence_identity import Resolver
        from core.paths import active_case_dir
        case = active_case_dir()
        if not (case and ci.copy_source(case, cache)):
            # The cache's folder, not the file: a cache linked into the
            # evidence folder lies in that folder's root, wherever it resolves.
            folder = os.path.realpath(os.path.dirname(cache)) + "/"
            roots = (r.rstrip("/") for r in allowed_input_roots(case))
            hits = _beside(cache, os.path.isfile,
                           max((r for r in roots if folder.startswith(r + "/")), key=len, default=""))
            if hits:
                return hits
        if not case or not ci.image_handles_on():
            return []
        with Resolver(case) as r:
            here = r.where(i for kind, i in r.name(cache, "thumbcache.extract").ids if kind == "entry")
            multi = ci._multi_volume(r.con) if here else set()
            for _host, image, volume, inner in dict.fromkeys(here.values()):
                found = _beside(inner, lambda p, image=image, volume=volume: bool(
                    r.at(image, p, volume, live_only=True)))
                if found:
                    return [ci.handle_for(image, int(volume or 0), p, image in multi) for p in found]
    except Exception:  # noqa: BLE001 - a hint: the read stands without it
        return []
    return []


def _quoted(paths: list[str]) -> str:
    return ", ".join(f'"{p}"' for p in paths)


def _size(path: str) -> tuple:
    """(width, height) from the picture's header alone; ("", "") for any
    file Pillow cannot open, a decompression-bomb refusal included."""
    try:
        from PIL import Image
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Image.open(path) as im:
                return im.size
    except Exception:  # noqa: BLE001 - a picture that does not open has no size
        return "", ""


def _rows(cache_file: str, folder: str, id_map: dict) -> list[dict]:
    pictures = sorted(f for f in os.listdir(folder)
                      if f != _LOG and os.path.isfile(os.path.join(folder, f)))
    stems = {os.path.splitext(f)[0] for f in pictures}
    rows = []
    for name in pictures:
        stem, ext = os.path.splitext(name)
        repeat = _REPEAT_RE.match(stem)
        entry = repeat.group(1) if repeat and repeat.group(1) in stems else stem
        path = os.path.join(folder, name)
        width, height = _size(path)
        mapped, modified, order = "", "", ""
        if id_map:
            try:
                key = binascii.unhexlify(entry if len(entry) % 2 == 0 else "0" + entry)
            except (binascii.Error, ValueError):
                key = b""
            # Which byte order Windows.db stores the id in is not settled
            # by public data: both are tried, and the row says which held.
            for order_name, candidate in (("stored", key), ("reversed", key[::-1])):
                if len(candidate) == 8 and candidate in id_map:
                    (mapped, modified), order = id_map[candidate], order_name
                    break
        rows.append({"cache_file": cache_file, "entry_id": entry, "ext": ext.lstrip("."),
                     "picture_path": path, "width": width, "height": height,
                     "mapped_path": mapped, "mapped_modified": modified, "id_byte_order": order})
    return rows


@mcp.tool(meta={"input_shape": "either", "input_names": ["thumbcache_*.db", "Thumbs.db"]})
@output_safe
def extract(thumbcache_path: str, output_dir: str, edb_path: str = "") -> dict:
    """
    Write out the pictures of Explorer thumbnail caches (thumbcache_*.db,
    Vista and later; Thumbs.db, XP) with Vinetto and list them, one
    tab-separated row per picture in
    output_dir/thumbnails_<source name>_<8 hex of the path>.tsv (tsv in the
    result; each cache's pictures in <cache name>_<8 hex>.thumbs/, so two
    profiles or hosts never share a file): cache file, entry id, picture
    file, width, height. A cache keeps pictures of files
    deleted or moved since. thumbcache_path: one cache file, or the Explorer
    folder (each cache in it). edb_path: the Windows search index
    (ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb, or
    Windows.db on Windows 11); with it each row also carries the file path
    and modification time the index holds for that entry.
    """
    bad = refuse_non_thumbcache(thumbcache_path)
    if bad:
        return bad
    if edb_path:
        if not os.path.isfile(edb_path):
            return _with_gate({"success": False, "failure_class": "missing_input",
                               "error": f"edb_path {edb_path!r} is no file; the index lives at {_INDEX_LOCATION}",
                               "use_instead": "the real path of the index, or no edb_path"})
        if _head8(edb_path)[4:8] != _ESE_MAGIC and not is_search_index(edb_path):
            return _with_gate({"success": False,
                               "error": (f"edb_path {edb_path!r} is not a Windows search index (an ESE "
                                         "Windows.edb or the SQLite Windows.db with "
                                         "SystemIndex_<n>_PropertyStore); leave it empty to list the pictures "
                                         "without file paths"),
                               "use_instead": "the search index as edb_path, or no edb_path"})
    if os.path.isdir(thumbcache_path):
        caches, skipped = [], []
        for name in sorted(os.listdir(thumbcache_path)):
            member = os.path.join(thumbcache_path, name)
            if not os.path.isfile(member):
                continue
            refusal = refuse_non_thumbcache(member)
            if refusal:
                skipped.append({"path": member, "reason": str(refusal.get("error") or "")[:200]})
            else:
                caches.append(member)
        if not caches:
            return {"success": False, "error": f"no thumbnail cache in {thumbcache_path!r}",
                    "skipped": skipped[:20]}
    else:
        caches, skipped = [thumbcache_path], []
    program = tool_program("vinetto")
    if not program:
        return missing_program_result("thumbcache.extract", "vinetto", _INSTALL)
    assert_output_safe(output_dir)
    os.makedirs(output_dir, exist_ok=True)
    id_map, map_error = (thumbnail_id_map(edb_path, copy_dir=output_dir) if edb_path else ({}, ""))
    rows, per_cache, logs = [], [], []
    for cache in caches:
        # The folder is named by the cache's full path: a rerun of the same
        # cache replaces its own pictures, a cache of another profile or host
        # under the same name keeps its own folder.
        folder = os.path.join(output_dir, unique_output_stem(cache, "thumbcache") + ".thumbs")
        if os.path.isdir(folder):
            shutil.rmtree(folder)
        log = os.path.join(folder, _LOG)
        # No -q: it silences every entry line, the log's whole content.
        result = run_with_output_file([*program_argv(program), "-m", "f", "-o", folder, "-U", cache],
                                      output_path=log, timeout=DEFAULT_TIMEOUT)
        if result.get("stderr"):
            with open(log, "a", encoding="utf-8") as fh:
                fh.write("\n--- stderr ---\n" + str(result["stderr"]))
        logs.append(log)
        found = _rows(cache, folder, id_map) if os.path.isdir(folder) else []
        rows += found
        entry = {"cache_file": cache, "pictures": len(found), "exit_code": result.get("exit_code")}
        if not result.get("success"):
            entry["error"] = (str(result.get("stderr") or result.get("error") or "")[-300:]
                              or f"vinetto exited {result.get('exit_code')}")
        per_cache.append(entry)
    tsv = os.path.join(output_dir, f"thumbnails_{unique_output_stem(thumbcache_path, 'thumbcache')}.tsv")
    with open(tsv, "w", encoding="utf-8", newline="") as fh:
        out = csv.DictWriter(fh, fieldnames=_COLUMNS, delimiter="\t", lineterminator="\n")
        out.writeheader()
        out.writerows(rows)
    mapped = [r for r in rows if r["mapped_path"]]
    orders = {o: sum(1 for r in mapped if r["id_byte_order"] == o) for o in ("stored", "reversed")}
    pictures = [r["picture_path"] for r in rows]
    shown = (mapped + [r for r in rows if not r["mapped_path"]])[:_ROWS_SHOWN]
    out = {
        "success": any("error" not in c for c in per_cache),
        "output_dir": output_dir,
        "tsv": tsv,
        "rows": len(rows),
        "caches": per_cache,
        "pictures": f"{min(len(pictures), _PICTURES_LISTED)} of {len(pictures)} listed in artifact_paths, "
                    f"all under {output_dir}",
        "rows_shown": [{k: r[k] for k in ("entry_id", "picture_path", "width", "height", "mapped_path",
                                          "mapped_modified")} for r in shown],
        "artifact_paths": [tsv, *logs, *pictures[:_PICTURES_LISTED]],
        "note": ("the tsv has one row per picture written; a cache entry without picture data has no "
                 "row (the entry lines of each cache are in its vinetto.txt, where a Thumbs.db also lists "
                 "its own catalog of original names and times as CATALOG lines)."),
    }
    if skipped:
        out["skipped"] = skipped[:20]
    if not out["success"]:
        out["error"] = "vinetto failed on every cache: " + str(per_cache[0].get("error"))[:300]
    if edb_path:
        out["mapped"] = len(mapped)
        out["id_byte_order"] = orders
        if map_error:
            out["map_error"] = map_error
    if rows and not mapped:
        if not edb_path:
            # The index is named by its own path wherever the tool can know
            # it: offered two file names and no path, a reader first has to
            # look which one the host holds.
            known = _volume_indexes(caches[0])
            named = (f"{_quoted(known)} (the search index on the cache's volume)" if len(known) == 1
                     else f"one of {_quoted(known)} (the search indexes on the cache's volume, a call each)"
                     if known else f"the same host's search index ({_INDEX_LOCATION})")
            out["next_step"] = ("no row is mapped to a file path: call thumbcache.extract again with edb_path "
                                f"set to {named} to map each entry to "
                                "the file path and modification time the index holds")
        elif map_error and not id_map:
            out["next_step"] = f"the index gave no map ({map_error}); the pictures stand without file paths"
        else:
            out["next_step"] = ("no entry id is in that index (an index of another host or profile, or "
                                "pictures of files the index never held); the pictures stand without paths")
    return out
