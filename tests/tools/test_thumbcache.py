"""tools.thumbcache: Vinetto run once per cache file, the pictures it wrote
listed, each entry mapped to its file through the search index, and the
header gates. Every cache and index here is written from scratch (CASE-A,
CORP-WS01, jane.doe, 2031)."""
from __future__ import annotations

import csv
import io
import json
import os
import shutil
import sqlite3
import struct

import pytest

import tools.thumbcache as TC
from core.input_kind import refuse_non_ese, refuse_non_thumbcache
from core.paths import unique_output_stem
from tests.tools.test_winsearch import ITEMS, PROPS, _live_copy, ft, u8, write_index

OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ESE = b"\x00" * 4 + b"\xef\xcd\xab\x89"
STORED, REVERSED = "a1b2c3d4e5f60718", "0f0e0d0c0b0a0908"


def png(width: int, height: int) -> bytes:
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (width, height), (10, 20, 30)).save(buf, "PNG")
    return buf.getvalue()


def cmmm(entries: list[tuple[str, bytes]]) -> bytes:
    """A Windows 10/11 thumbcache file (format 0x20): the header, then one
    CMMM entry per (id text, picture) with the id as UTF-16 text."""
    out = struct.pack("<4sIIIII", b"CMMM", 0x20, 4, 0, 24, 0)
    for ident, data in entries:
        raw = ident.encode("utf-16-le")
        entry = struct.pack("<4sIQIIIIIIQQ", b"CMMM", 0, 0x1122334455667788, len(raw), 0, len(data), 0, 0, 0, 0, 0)
        entry += raw + data
        out += entry[:4] + struct.pack("<I", len(entry)) + entry[8:]
    return out


def write(path, data: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return str(path)


# -- the gates -----------------------------------------------------------------

def test_a_cache_is_told_by_its_header_and_an_ole_file_by_its_name_too(tmp_path):
    assert refuse_non_thumbcache(write(tmp_path / "cache.bin", b"CMMM" + b"\x00" * 64)) is None
    assert refuse_non_thumbcache(write(tmp_path / "thumbcache_idx.db", b"IMMM" + b"\x00" * 64)) is None
    # the Windows 11 index: IMMM after a 4-byte prefix (Vinetto's processor reads both layouts)
    assert refuse_non_thumbcache(write(tmp_path / "w11" / "thumbcache_idx.db", b"\x0c\x00\x30\x20IMMM" + b"\x00" * 64)) \
        is None
    assert refuse_non_thumbcache(write(tmp_path / "Thumbs.db", OLE + b"\x00" * 64)) is None
    assert refuse_non_thumbcache(write(tmp_path / "ehthumbs_vista.db", OLE + b"\x00" * 64)) is None
    office = refuse_non_thumbcache(write(tmp_path / "report.doc", OLE + b"\x00" * 64))
    assert office["success"] is False and "OLE" in office["error"]
    sqlite_db = tmp_path / "app.db"
    sqlite3.connect(sqlite_db).execute("CREATE TABLE t (a)").connection.commit()
    assert refuse_non_thumbcache(str(sqlite_db))["use_instead"] == "table.table_schema"
    index = write_index(tmp_path / "Windows.db", ITEMS)
    assert refuse_non_thumbcache(index)["use_instead"] == "winsearch.index_export"
    assert refuse_non_thumbcache(write(tmp_path / "Windows.edb", ESE + b"\x00" * 64))["use_instead"] == \
        "ese.esedb_export"
    assert "not a thumbnail cache" in refuse_non_thumbcache(write(tmp_path / "x.db", b"\x00" * 64))["error"]
    assert refuse_non_thumbcache(str(tmp_path / "gone.db"))["failure_class"] == "missing_input"
    assert refuse_non_thumbcache(str(tmp_path)) is None                       # a folder: the tool lists it


def test_the_ese_reader_sends_a_thumbnail_cache_to_this_tool(tmp_path):
    for name, data in (("thumbcache_256.db", b"CMMM"), ("thumbcache_idx.db", b"IMMM"), ("Thumbs.db", OLE)):
        refusal = refuse_non_ese(write(tmp_path / name, data + b"\x00" * 64))
        assert refusal["use_instead"] == "thumbcache.extract", name
        assert "thumbcache.extract" in refusal["error"] and "edb_path" in refusal["error"]
    office = refuse_non_ese(write(tmp_path / "report.doc", OLE + b"\x00" * 64))
    assert "thumbcache" not in office["error"]


# -- runs, with Vinetto stood in for ---------------------------------------------

class FakeVinetto:
    """Stands in for run_with_output_file: records each argv and writes what
    Vinetto would (the pictures of the cache, named by entry id)."""

    def __init__(self, pictures: dict[str, list[tuple[str, bytes]]], fail: tuple = ()):
        self.pictures, self.fail, self.calls = pictures, fail, []

    def __call__(self, argv, *, output_path, timeout):
        self.calls.append(argv)
        folder, cache = argv[argv.index("-o") + 1], argv[-1]
        os.makedirs(folder, exist_ok=True)
        with open(output_path, "w") as fh:
            fh.write("Vinetto: Version 0.9.17\n")
        name = os.path.basename(cache)
        if name in self.fail:
            return {"success": False, "exit_code": 4, "stderr": " Error (Process): Cannot open file\n"}
        for file_name, data in self.pictures.get(name, []):
            with open(os.path.join(folder, file_name), "wb") as fh:
                fh.write(data)
        return {"success": True, "exit_code": 0, "stderr": ""}


@pytest.fixture
def vinetto(monkeypatch):
    def install(pictures=None, fail=()):
        fake = FakeVinetto(pictures or {}, fail)
        monkeypatch.setattr(TC, "run_with_output_file", fake)
        monkeypatch.setattr(TC, "tool_program", lambda name: "/opt/vinetto/bin/vinetto" if name == "vinetto" else None)
        return fake
    return install


def _folder(out_dir, cache) -> str:
    return os.path.join(str(out_dir), unique_output_stem(str(cache), "thumbcache") + ".thumbs")


def _tsv(out: dict) -> list[dict]:
    with open(out["tsv"], encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def test_each_cache_file_is_one_run_without_quiet_and_a_foreign_member_is_skipped(tmp_path, vinetto):
    explorer = tmp_path / "evidence" / "Explorer"
    write(explorer / "thumbcache_256.db", b"CMMM" + b"\x00" * 64)
    write(explorer / "thumbcache_idx.db", b"IMMM" + b"\x00" * 64)
    write(explorer / "notes.db", b"\x00" * 64)
    fake = vinetto({"thumbcache_256.db": [(f"{STORED}.png", png(32, 24))]})
    out = TC.extract(str(explorer), str(tmp_path / "out"))
    assert out["success"] and len(fake.calls) == 2
    for argv, name in zip(fake.calls, ("thumbcache_256.db", "thumbcache_idx.db")):
        assert argv == ["/opt/vinetto/bin/vinetto", "-m", "f", "-o", _folder(tmp_path / "out", explorer / name), "-U",
                        str(explorer / name)]
        assert "-q" not in argv and "-e" not in argv
    assert [s["path"] for s in out["skipped"]] == [str(explorer / "notes.db")]
    assert [c["pictures"] for c in out["caches"]] == [1, 0]


def test_a_failed_cache_does_not_end_the_folder_run(tmp_path, vinetto):
    explorer = tmp_path / "Explorer"
    for name in ("thumbcache_16.db", "thumbcache_32.db"):
        write(explorer / name, b"CMMM" + b"\x00" * 64)
    vinetto({"thumbcache_32.db": [(f"{STORED}.png", png(4, 4))]}, fail=("thumbcache_16.db",))
    out = TC.extract(str(explorer), str(tmp_path / "out"))
    assert out["success"] and out["rows"] == 1
    first, second = out["caches"]
    assert "Cannot open file" in first["error"] and "error" not in second
    with open(os.path.join(_folder(tmp_path / "out", explorer / "thumbcache_16.db"), "vinetto.txt")) as fh:
        log = fh.read()
    assert "--- stderr ---" in log and "Cannot open file" in log


def test_vinetto_missing_is_the_missing_program_result(tmp_path, monkeypatch):
    monkeypatch.setattr(TC, "tool_program", lambda name: None)
    out = TC.extract(write(tmp_path / "thumbcache_256.db", b"CMMM" + b"\x00" * 64), str(tmp_path / "out"))
    assert out["gate"] == "program_missing" and out["program"] == "vinetto"


def test_the_rows_follow_vinettos_names_and_carry_the_picture_size(tmp_path, vinetto):
    cache = write(tmp_path / "thumbcache_256.db", b"CMMM" + b"\x00" * 64)
    vinetto({"thumbcache_256.db": [(f"{STORED}.png", png(32, 24)), (f"{STORED}_1.png", png(16, 16)),
                                   ("deadbeef_7.jpg", b"\xff\xd8\xff\xe0" + b"\x00" * 6),     # truncated JPEG
                                   (f"{REVERSED}.bmp", b"\x89PNG\r\n\x1a\n\x00\x00")]})       # no IHDR
    out = TC.extract(cache, str(tmp_path / "out"))
    rows = _tsv(out)
    assert [(r["entry_id"], r["ext"], r["width"], r["height"]) for r in rows] == [
        (REVERSED, "bmp", "", ""), (STORED, "png", "32", "24"), (STORED, "png", "16", "16"),
        ("deadbeef_7", "jpg", "", "")]        # _N is a repeat only beside its plain name
    assert all(r["cache_file"] == cache and r["mapped_path"] == "" for r in rows)
    assert out["artifact_paths"][:2] == [out["tsv"], os.path.join(_folder(tmp_path / "out", cache), "vinetto.txt")]
    assert out["pictures"].startswith("4 of 4")
    # without an index: the next call names edb_path and where the index lives
    assert "edb_path" in out["next_step"] and "ProgramData/Microsoft/Search/Data/Applications/Windows" in \
        out["next_step"] and "Windows.db" in out["next_step"]


def test_a_rerun_lists_this_runs_pictures_only(tmp_path, vinetto):
    cache = write(tmp_path / "thumbcache_256.db", b"CMMM" + b"\x00" * 64)
    vinetto({"thumbcache_256.db": [(f"{STORED}.png", png(4, 4)), (f"{REVERSED}.png", png(4, 4))]})
    TC.extract(cache, str(tmp_path / "out"))
    vinetto({"thumbcache_256.db": [(f"{STORED}.png", png(4, 4))]})
    assert TC.extract(cache, str(tmp_path / "out"))["rows"] == 1


def test_two_profiles_into_one_output_dir_keep_their_own_pictures_and_rows(tmp_path, vinetto):
    profiles = [tmp_path / "Users" / user / "AppData/Local/Microsoft/Windows/Explorer" for user in ("jane.doe", "john.roe")]
    for explorer in profiles:
        write(explorer / "thumbcache_256.db", b"CMMM" + b"\x00" * 64)
    vinetto({"thumbcache_256.db": [(f"{STORED}.png", png(4, 4))]})
    first, second = (TC.extract(str(explorer), str(tmp_path / "out")) for explorer in profiles)
    assert first["tsv"] != second["tsv"]
    for out, explorer in zip((first, second), profiles):
        rows = _tsv(out)
        assert [r["cache_file"] for r in rows] == [str(explorer / "thumbcache_256.db")]
        assert all(os.path.isfile(r["picture_path"]) for r in rows)        # the second call deleted nothing


def test_a_picture_pillow_refuses_has_no_size(tmp_path, monkeypatch):
    from PIL import Image
    big = tmp_path / "big.png"
    big.write_bytes(png(64, 64))
    monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", 10)       # 4096 pixels > 2 x 10: a decompression bomb
    assert TC._size(str(big)) == ("", "")
    monkeypatch.undo()
    assert TC._size(str(big)) == (64, 64)


# -- the map ---------------------------------------------------------------------

IDS = {101: {1: r"C:\Users\jane.doe\Pictures\plan.png", 2: u8(ft(2031, 3, 1, 8, 0, 0)), 4: bytes.fromhex(STORED)},
       102: {1: r"C:\Users\jane.doe\Pictures\gone.jpg", 2: u8(ft(2031, 3, 2, 9, 0, 0)),
             4: bytes.fromhex(REVERSED)[::-1]}}


def _index_with_ids(tmp_path) -> str:
    return write_index(tmp_path / "Windows.db", IDS, props=PROPS)


def test_entries_map_to_the_index_in_either_byte_order_and_say_which(tmp_path, vinetto):
    cache = write(tmp_path / "thumbcache_256.db", b"CMMM" + b"\x00" * 64)
    fake = vinetto({"thumbcache_256.db": [(f"{STORED}.png", png(4, 4)), (f"{REVERSED}.jpg", png(4, 4)),
                                          ("1111111111111111.png", png(4, 4))]})
    out = TC.extract(cache, str(tmp_path / "out"), edb_path=_index_with_ids(tmp_path))
    by = {r["entry_id"]: r for r in _tsv(out)}
    assert (by[STORED]["mapped_path"], by[STORED]["mapped_modified"], by[STORED]["id_byte_order"]) == (
        r"C:\Users\jane.doe\Pictures\plan.png", "2031-03-01T08:00:00Z", "stored")
    assert (by[REVERSED]["mapped_path"], by[REVERSED]["id_byte_order"]) == (
        r"C:\Users\jane.doe\Pictures\gone.jpg", "reversed")
    assert by["1111111111111111"]["mapped_path"] == "" and by["1111111111111111"]["id_byte_order"] == ""
    assert out["mapped"] == 2 and out["id_byte_order"] == {"stored": 1, "reversed": 1}
    assert out["rows_shown"][0]["mapped_path"] and "next_step" not in out
    assert all("-e" not in argv for argv in fake.calls)            # the lookup is the tool's, never Vinetto's


def test_the_index_copy_of_a_live_store_lands_under_output_dir(tmp_path, vinetto, monkeypatch):
    from tools import tabular

    def build(con):
        write_index(None, IDS, props=PROPS, con=con)
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("INSERT INTO SystemIndex_1_PropertyStore VALUES (103, 1, 'C:\\Users\\jane.doe\\late.txt')")
        con.commit()
    index = _live_copy(tmp_path, build)
    parents = []
    real = tabular._wal_copy
    monkeypatch.setattr(tabular, "_wal_copy", lambda path, parent=None: parents.append(parent) or real(path, parent))
    cache = write(tmp_path / "thumbcache_256.db", b"CMMM" + b"\x00" * 64)
    vinetto({"thumbcache_256.db": [(f"{STORED}.png", png(4, 4))]})
    out = TC.extract(cache, str(tmp_path / "out"), edb_path=index)
    assert out["mapped"] == 1 and parents == [str(tmp_path / "out")]


def test_an_index_without_the_id_says_so_and_a_wrong_edb_path_is_refused(tmp_path, vinetto):
    cache = write(tmp_path / "thumbcache_256.db", b"CMMM" + b"\x00" * 64)
    vinetto({"thumbcache_256.db": [("2222222222222222.png", png(4, 4))]})
    out = TC.extract(cache, str(tmp_path / "out"), edb_path=_index_with_ids(tmp_path))
    assert out["mapped"] == 0 and "no entry id is in that index" in out["next_step"]
    refused = TC.extract(cache, str(tmp_path / "out"), edb_path=write(tmp_path / "notes.db", b"\x00" * 64))
    assert refused["success"] is False and "not a Windows search index" in refused["error"]
    missing = TC.extract(cache, str(tmp_path / "out"), edb_path=str(tmp_path / "gone.db"))
    assert missing["failure_class"] == "missing_input"


# -- the next step names the volume's own index file -----------------------------

EXPLORER = "Users/jane.doe/AppData/Local/Microsoft/Windows/Explorer"
SEARCH = "ProgramData/Microsoft/Search/Data/Applications/Windows"
WS01, WS02 = "evidence/CORP-WS01/disk.raw", "evidence/CORP-WS02/disk.raw"
CACHE = b"CMMM" + b"\x00" * 64


def test_the_next_step_names_the_index_file_of_the_caches_own_tree(tmp_path, vinetto):
    host = tmp_path / "evidence" / "CORP-WS01" / "C"
    cache = write(host / EXPLORER / "thumbcache_256.db", b"CMMM" + b"\x00" * 64)
    write(tmp_path / "evidence" / "CORP-WS02" / SEARCH / "Windows.db", b"")       # another host's tree: never offered
    vinetto({"thumbcache_256.db": [(f"{STORED}.png", png(4, 4))]})
    assert TC._volume_indexes(cache) == []
    (host / SEARCH).mkdir(parents=True)
    index = write_index(host / SEARCH / "Windows.db", IDS, props=PROPS)
    for path in (cache, str(host / EXPLORER)):                                    # one cache, or the folder
        out = TC.extract(path, str(tmp_path / "out"))
        assert f'edb_path set to "{index}" (the search index on the cache\'s volume)' in out["next_step"]
        assert "Windows.edb" not in out["next_step"]
    mapped = TC.extract(cache, str(tmp_path / "out"), edb_path=index)             # the named path is the call
    assert mapped["mapped"] == 1 and "next_step" not in mapped
    old = write(host / SEARCH / "Windows.edb", ESE)                               # a volume that keeps both
    out = TC.extract(cache, str(tmp_path / "out"))
    assert f'one of "{index}", "{old}" (the search indexes on the cache\'s volume, a call each)' in out["next_step"]


def test_the_search_on_disk_stays_inside_the_caches_own_input_root(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    cache = write(root / "evidence" / "CORP-WS01" / EXPLORER / "thumbcache_256.db", CACHE)
    write(tmp_path / SEARCH / "Windows.db", b"")                 # above the case folder: this machine's, no evidence
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(root))
    assert TC._volume_indexes(cache) == []
    index = write(root / "evidence" / SEARCH / "Windows.db", b"")                 # a volume laid out in the root itself
    assert TC._volume_indexes(cache) == [index]


def _image_case(tmp_path, held: dict) -> tuple:
    """A case of images with one stem, so one extraction folder for all,
    each listed with the paths ``held`` gives it; -> (case folder,
    {(image, file name): entry id})."""
    from core import contents_index as ci
    from core.evidence_links import sync_evidence_links
    from core.mount_plan import save_mount_plan
    root = tmp_path / "CASE-A"
    for image in held:
        write(root / image, b"\x00" * 512)
    (root / ".atlas").mkdir()
    save_mount_plan(root, {"images": [{"path": str(root / i), "media_role": "disk", "action": "plan_only",
                                       "image_type": "raw_or_container"} for i in held]})
    sync_evidence_links(root, persist=True)
    con = ci._connect(root, create=True)
    for image, paths in held.items():
        host = image.split("/")[1]
        ci._insert_entries(con, host, image, [{"path": p, "name": p.rsplit("/", 1)[-1], "inode": f"{70 + k}-128-1",
                                               "size": 4096} for k, p in enumerate(paths)], "image")
        ci._meta_set(con, f"image:{image}", {"listed": 1, "complete": 1, "host": host, "volumes": [0]})
    con.commit()
    ids = {(r[0], r[1]): r[2] for r in con.execute("SELECT image, name, id FROM entries")}
    con.close()
    return root, ids


def _copied(root, ids: dict, image: str, inner: str, data: bytes) -> str:
    """An entry's registered copy, where an extraction puts it."""
    from core import contents_index as ci
    copy = write(root / "analysis" / "extracted" / "disk" / inner, data)
    ci.record_copy(root, copy, ids[image, inner.rsplit("/", 1)[-1]], 1, len(data))
    return copy


def test_a_copy_extracted_from_an_image_gets_the_handle_of_that_images_index(tmp_path, vinetto, monkeypatch):
    from core import contents_index as ci
    root, ids = _image_case(tmp_path, {
        WS01: [f"{EXPLORER}/thumbcache_256.db", f"{SEARCH}/windows.db"],                   # the index's own case
        WS02: [f"{EXPLORER}/thumbcache_256.db", f"{SEARCH}/Windows.edb"]})
    copy = _copied(root, ids, WS01, f"{EXPLORER}/thumbcache_256.db", CACHE)
    vinetto({"thumbcache_256.db": [(f"{STORED}.png", png(4, 4))]})
    out_dir = str(root / "analysis" / "exports" / "tc")
    assert "the same host's search index (ProgramData/" in TC.extract(copy, out_dir)["next_step"]    # outside a run
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(root))
    monkeypatch.setenv("ATLAS_IMAGE_HANDLES", "1")
    step = TC.extract(copy, out_dir)["next_step"]
    assert f'edb_path set to "{WS01}::{SEARCH}/Windows.db" (the search index' in step and "CORP-WS02" not in step
    assert ci.resolve(root, f"{WS01}::{SEARCH}/Windows.db").get("entry_id")                   # the handle resolves
    monkeypatch.setenv("ATLAS_IMAGE_HANDLES", "0")                # no handle a call could pass: the format's place
    assert "the same host's search index (ProgramData/" in TC.extract(copy, out_dir)["next_step"]


def test_a_copy_is_never_offered_the_index_another_image_left_in_the_shared_folder(tmp_path, monkeypatch):
    index = f"{SEARCH}/Windows.db"
    root, ids = _image_case(tmp_path, {image: [f"{EXPLORER}/thumbcache_256.db", index] for image in (WS01, WS02)})
    other = _copied(root, ids, WS02, index, b"\x00" * 68)                     # read earlier, on the other host
    copy = _copied(root, ids, WS01, f"{EXPLORER}/thumbcache_256.db", CACHE)
    assert os.path.isfile(other) and other.startswith(os.path.dirname(copy)[:-len(EXPLORER)])     # one tree
    monkeypatch.setattr("core.paths.active_case_dir", lambda: str(root))
    monkeypatch.setenv("ATLAS_IMAGE_HANDLES", "1")
    assert TC._volume_indexes(copy) == [f"{WS01}::{index}"]
    monkeypatch.setenv("ATLAS_IMAGE_HANDLES", "0")
    assert TC._volume_indexes(copy) == []                         # the format's place, never the other host's file


# -- the parameters are evidence; the call credits both inputs -------------------

def test_the_paths_are_evidence_and_a_call_credits_the_index_it_names(tmp_path):
    from core.paths import INPUT_PATH_PARAMS
    from core.provenance import input_tokens
    assert {p: INPUT_PATH_PARAMS[p] for p in ("thumbcache_path", "edb_path", "search_index_path")} == dict.fromkeys(
        ("thumbcache_path", "edb_path", "search_index_path"), "evidence")
    root = tmp_path / "CASE-A"
    cache = write(root / "evidence" / "CORP-WS01" / "Explorer" / "thumbcache_256.db", b"CMMM")
    index = write(root / "evidence" / "CORP-WS01" / "Windows.db", b"SQLite format 3\x00")
    args = {"thumbcache_path": cache, "edb_path": index, "output_dir": str(root / "analysis" / "exports" / "tc")}
    entry = {"type": "tool_call", "call_id": 1, "cmd": "<py>:thumbcache_extract", "mcp_tool": "thumbcache_extract",
             "success": True, "args": json.dumps(args)}
    tokens = input_tokens(entry, root, args)
    # The generic credit rule: every input path a call names counts as read,
    # the index too, which this call reads three properties of.
    assert cache in tokens and index in tokens and args["output_dir"] not in tokens


# -- the real program ------------------------------------------------------------

def test_the_real_vinetto_names_pictures_as_the_rows_assume(tmp_path):
    from core.execution_log import log
    from core.paths import tool_program
    if not tool_program("vinetto"):
        pytest.skip("vinetto is not installed")
    log.configure("CASE-A", str(tmp_path / "trace.json"), save_session=False)
    cache = write(tmp_path / "thumbcache_256.db", cmmm([(STORED, png(32, 24)), (STORED, png(16, 16)),
                                                        (REVERSED, png(8, 8))]))
    out = TC.extract(cache, str(tmp_path / "out"))
    assert out["success"], out
    rows = _tsv(out)
    assert sorted((r["entry_id"], os.path.basename(r["picture_path"]), r["width"]) for r in rows) == [
        (REVERSED, f"{REVERSED}.png", "8"), (STORED, f"{STORED}.png", "32"), (STORED, f"{STORED}_1.png", "16")]
    for name in ("thumbcache_32.db", "thumbcache_96.db"):
        write(tmp_path / "Explorer" / name, cmmm([(STORED, png(4, 4))]))
    both = TC.extract(str(tmp_path / "Explorer"), str(tmp_path / "out2"))
    assert [os.path.basename(r["picture_path"]) for r in _tsv(both)] == [f"{STORED}.png"] * 2   # _N per cache only
    shutil.rmtree(tmp_path / "out")


def test_the_readers_are_wired_where_atlas_looks_them_up():
    from pathlib import Path

    from core import handling_stop as H
    from core import tool_health
    from tools.tool_capabilities import _CAPABILITIES, EXTERNAL_BINARIES
    usage = next(c for c in _CAPABILITIES if c["id"] == "windows_usage_databases")
    assert {"thumbcache.extract", "winsearch.index_export"} <= set(usage["tools"])
    assert "thumbcache.extract" in usage["purpose"] and "winsearch.index_export" in usage["purpose"]
    assert EXTERNAL_BINARIES["thumbcache.extract"] == ("vinetto",)
    assert tool_health.SOURCES["vinetto"].startswith("install.sh")
    assert H.tool_class("thumbcache_extract") == H.tool_class("vol_vol_dumpfiles")       # writes pictures out
    assert H.tool_class("winsearch_index_export") == H.tool_class("ese_esedb_export")
    rows = (Path(__file__).resolve().parents[2] / "hub" / "playbook" / "05_tool_namespaces.md").read_text()
    assert "| `thumbcache.*` |" in rows and "| `winsearch.*` |" in rows
