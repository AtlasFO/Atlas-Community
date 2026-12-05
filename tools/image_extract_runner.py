"""Worker of the batch image extract job (tools/jobs.py
job_start_image_extract).

Run by tools/jobs_runner.py as `python tools/image_extract_runner.py
<manifest>`. The manifest lists one item per file or folder to copy out of a
disk image: the image (or the raw device it is read through), the volume
offset in sectors, the inode, the destination and whether it is a folder.
Each file is copied with `icat`, each folder with `tsk_recover -d`, an
entry with no inode (one 7-Zip listed, a UDF volume's) with `7z x` by its
path below the item's ``base``, each under its own per-call deadline; an
item whose destination is not below its ``base`` is failed untouched. The
result file the manifest names records per item its size and SHA-256 (a
file) or its file count and bytes (a folder), or the error; job_collect
reads it and ties the copies to the index entries they came from.

Stdlib-only and import-light like tools/jobs_runner.py: it never imports
the server's modules, so it starts instantly and writes no trace.
Standard output carries the failures and one summary line, not the
copies' paths: the job's log goes into the trace and the search index, where
a copy's path could be taken for a read of the copy.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _offset(item: dict) -> list[str]:
    return ["-o", str(item["offset"])] if int(item.get("offset") or 0) else []


def _copy_file(item: dict) -> dict:
    dest = item["dest"]
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    part = dest + ".part"
    reuse = item.get("reuse") or ""
    if reuse and os.path.isfile(reuse) and os.path.abspath(reuse) != os.path.abspath(dest):
        try:
            shutil.copyfile(reuse, part)
            os.replace(part, dest)
            return {"ok": True, "size": os.path.getsize(dest), "sha256": _sha256(dest), "reused": reuse}
        except OSError:
            _remove(part)          # the image is read instead
    elif reuse and os.path.abspath(reuse) == os.path.abspath(dest) and os.path.isfile(dest):
        return {"ok": True, "size": os.path.getsize(dest), "sha256": _sha256(dest), "reused": reuse}
    if not item.get("inode"):
        return _copy_7z(item)
    cmd = ["icat", *_offset(item), item["device"], str(item["inode"])]
    try:
        with open(part, "wb") as out:
            proc = subprocess.run(cmd, stdout=out, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                  timeout=item.get("timeout") or None)
    except subprocess.TimeoutExpired:
        _remove(part)
        return {"ok": False, "error": f"icat did not finish within {item.get('timeout')} s"}
    except OSError as e:
        _remove(part)
        return {"ok": False, "error": f"icat could not run: {e}"}
    if proc.returncode != 0:
        _remove(part)
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        return {"ok": False, "error": f"icat exit {proc.returncode}: {err[:300]}"}
    os.replace(part, dest)
    return {"ok": True, "size": os.path.getsize(dest), "sha256": _sha256(dest)}


def seven_zip_said(stderr: str, out_lines) -> tuple[list[str], list[str], list[str]]:
    """7-Zip's own words on a call, as (errors, warnings, item). errors and
    warnings: the lines under ``ERRORS:`` and ``WARNINGS:`` of the archive's
    block, its verdict on the volume as a whole (a volume without its end
    anchor is "Headers Error", exit 2, and each item still reads whole).
    item: the lines that say an item or the call itself failed ("ERROR:
    ...", "Open ERROR: ...", a bare "ERROR:" with its next line, "Sub items
    Errors: n"). Read from the error stream, then from the output up to a
    listing's first item (the dashed line). core.contents_index reads its
    7-Zip calls with this same function."""
    said: dict[str, list[str]] = {"ERRORS:": [], "WARNINGS:": [], "item": []}
    for lines in (stderr.splitlines(), out_lines):
        under = ""
        bare = False
        for raw in lines:
            line = raw.strip()
            if line == "----------":
                break
            if bare and line:
                said["item"][-1] += " " + line
                bare = False
            elif line in ("ERRORS:", "WARNINGS:"):
                under = line
            elif re.match(r"(?:(?:Open|System) )?ERROR:|Sub items Errors:", line):
                under = ""
                said["item"].append(line)
                bare = line.endswith("ERROR:")
            elif under and line and line != "--" and not re.match(r"[A-Za-z][A-Za-z ]*? =", line):
                said[under].append(line)
            else:
                under = ""
    return (list(dict.fromkeys(said["ERRORS:"])), list(dict.fromkeys(said["WARNINGS:"])),
            list(dict.fromkeys(said["item"])))


def _copy_7z(item: dict) -> dict:
    """7-Zip extracts the entry's path (a file, or a folder with what it
    holds) below ``base``, where it lands at ``dest``: the argv and the
    environment of core.contents_index.udf_extract_cmd and utc_env. A file
    already at dest is no copy of this call and is removed first (main
    refused a dest outside base); the copy stands on 7-Zip's
    exit 0 or 1 (a warning), and on exit 2 when 7-Zip names an error of the
    volume and none of an item and a file has its listed size (``note``
    carries the volume's error). Anything else 7-Zip left of a file is
    removed."""
    dest, is_dir = item["dest"], bool(item.get("is_dir"))

    def fail(error: str) -> dict:
        if not is_dir:
            _remove(dest)
        return {"ok": False, "error": error}
    os.makedirs(item["base"], exist_ok=True)
    if not is_dir:
        _remove(dest)
    cmd = ["7z", "x", "-y", "-bd", "-spd", "-tUdf", f"-o{item['base']}", "--", item["device"], item["path"]]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                              timeout=item.get("timeout") or None,
                              env={**os.environ, "TZ": "UTC", "LC_ALL": "C.utf8"})
    except subprocess.TimeoutExpired:
        return fail(f"7z did not finish within {item.get('timeout')} s")
    except OSError as e:
        return fail(f"7z could not run: {e}")
    err = proc.stderr.decode("utf-8", errors="replace")
    errors, _warnings, said = seven_zip_said(err, proc.stdout.decode("utf-8", errors="replace").splitlines())
    there = os.path.isdir(dest) if is_dir else os.path.isfile(dest)
    note = {}
    if there and proc.returncode == 2 and errors and not said and (
            is_dir or (item.get("size") is not None and os.path.getsize(dest) == item["size"])):
        note = {"note": "7-Zip reported on the volume: " + "; ".join(errors)}
    elif proc.returncode not in (0, 1) or not there:     # 7-Zip's exit 1 is a warning
        why = "; ".join(errors + said) or err.strip() or f"nothing extracted at {item['path']}"
        return fail(f"7z exit {proc.returncode}: {why[:300]}")
    if is_dir:
        return {**_folder_result(dest), **note}
    return {"ok": True, "size": os.path.getsize(dest), "sha256": _sha256(dest), **note}


def _folder_result(dest: str) -> dict:
    files = size = 0
    for root, _dirs, names in os.walk(dest):
        for n in names:
            files += 1
            size += os.path.getsize(os.path.join(root, n))
    return {"ok": True, "files": files, "size": size, "sha256": ""}


def _copy_folder(item: dict) -> dict:
    if not item.get("inode"):
        return _copy_7z(item)
    dest = item["dest"]
    os.makedirs(dest, exist_ok=True)
    cmd = ["tsk_recover", "-a", *_offset(item), "-d", str(item["inode"]).split("-")[0], item["device"], dest]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                              timeout=item.get("timeout") or None)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"tsk_recover did not finish within {item.get('timeout')} s"}
    except OSError as e:
        return {"ok": False, "error": f"tsk_recover could not run: {e}"}
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        return {"ok": False, "error": f"tsk_recover exit {proc.returncode}: {err[:300]}"}
    return _folder_result(dest)


def _outside(item: dict) -> bool:
    """The item's dest is not below its ``base`` (the image's folder of the
    job's output): a path inside the image with ".." parts would name such
    a place. tools/jobs.py builds no such item; the worker writes, renames
    and removes nothing for one."""
    if not item.get("base"):
        return False
    base, dest = os.path.realpath(item["base"]), os.path.realpath(item["dest"])
    return dest == base or os.path.commonpath([base, dest]) != base


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def main(manifest_path: str) -> int:
    with open(manifest_path, encoding="utf-8") as f:
        manifest = json.load(f)
    results = []
    for item in manifest["items"]:
        if _outside(item):
            res = {"ok": False, "error": "its destination is outside the image's folder of the job's output"}
        else:
            res = _copy_folder(item) if item.get("is_dir") else _copy_file(item)
        results.append({"entry_id": item["entry_id"], "dest": item["dest"], **res})
        if not res["ok"]:
            print(f"failed: {item['image']}::{item['path']}: {res['error']}", flush=True)
    ok = [r for r in results if r["ok"]]
    print(f"{len(ok)} of {len(results)} item(s) copied, {sum(r.get('size') or 0 for r in ok)} bytes, "
          f"{len(results) - len(ok)} failed", flush=True)
    tmp = manifest["result"] + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"items": results}, f, indent=1)
    os.replace(tmp, manifest["result"])
    return 0 if len(ok) == len(results) else 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python tools/image_extract_runner.py <manifest>", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
