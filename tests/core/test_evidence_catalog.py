"""The evidence catalog reads a file again only when it may have changed."""
from __future__ import annotations

import os
from pathlib import Path

from core import evidence_catalog as ec


def _case(tmp_path: Path) -> Path:
    case = tmp_path / "case"
    (case / "evidence").mkdir(parents=True)
    (case / "evidence" / "CORP-DC01.raw").write_bytes(b"\x00" * 4096)
    (case / "evidence" / "notes.txt").write_text("jane.doe 2031-03-04\n", encoding="utf-8")
    old = 1_000_000_000  # long before any hash in this test (a hash after a
    # file time in the future is never trusted)
    for p in (case / "evidence").iterdir():
        os.utime(p, (old, old))
    return case


def _count_reads(monkeypatch) -> list[str]:
    reads: list[str] = []
    real = ec.fingerprint_file

    def counting(path, **kw):
        reads.append(Path(path).name)
        return real(path, **kw)
    monkeypatch.setattr(ec, "fingerprint_file", counting)
    return reads


def test_an_unchanged_file_keeps_its_hash_without_a_read(tmp_path, monkeypatch):
    case = _case(tmp_path)
    first = ec.scan_evidence(case)
    reads = _count_reads(monkeypatch)
    second = ec.scan_evidence(case, previous={"units": first})
    assert reads == []
    assert {u["content_sha256"] for u in second.values()} == {u["content_sha256"] for u in first.values()}
    assert all(u["fingerprint_mode"] == "full" for u in second.values())


def test_a_changed_or_forced_file_is_read_again(tmp_path, monkeypatch):
    case = _case(tmp_path)
    first = ec.scan_evidence(case)
    target = case / "evidence" / "notes.txt"
    target.write_text("jane.doe 2031-03-05\n", encoding="utf-8")
    os.utime(target, (1_000_000_100, 1_000_000_100))
    reads = _count_reads(monkeypatch)
    ec.scan_evidence(case, previous={"units": first})
    assert reads == ["notes.txt"]
    reads.clear()
    ec.scan_evidence(case, previous={"units": first}, force_full_hash=True)
    assert sorted(reads) == ["CORP-DC01.raw", "notes.txt"]


def test_a_hash_taken_just_after_the_last_write_is_taken_again(tmp_path, monkeypatch):
    case = _case(tmp_path)
    first = ec.scan_evidence(case)
    for unit in first.values():
        unit["hashed_at_ns"] = unit["mtime_ns"] + 1_000_000_000   # within the racy window
    reads = _count_reads(monkeypatch)
    ec.scan_evidence(case, previous={"units": first})
    assert sorted(reads) == ["CORP-DC01.raw", "notes.txt"]


def test_a_unit_recorded_before_the_stamp_is_reused_on_its_stat(tmp_path, monkeypatch):
    case = _case(tmp_path)
    first = ec.scan_evidence(case)
    for unit in first.values():
        unit.pop("hashed_at_ns")
    reads = _count_reads(monkeypatch)
    ec.scan_evidence(case, previous={"units": first})
    assert reads == []


def test_the_scan_says_where_it_stands_without_flooding(tmp_path, monkeypatch):
    """The first fingerprinting of a large case takes minutes: the scan names
    its position before the first file, at most every few seconds, and
    after the last, with the byte totals."""
    import core.evidence_catalog as ec
    ev = tmp_path / "evidence"
    ev.mkdir()
    for n, size in enumerate((1000, 2000, 3000)):
        (ev / f"CORP-WS0{n}.bin").write_bytes(b"x" * size)
    ticks = [0.0, 0.5, 9.0, 9.5]
    monkeypatch.setattr(ec.time, "monotonic",
                        lambda: ticks.pop(0) if len(ticks) > 1 else ticks[0])
    heard = []
    ec.scan_evidence(tmp_path, progress=lambda *a: heard.append(a))
    # Before the first file, the second file after the pause, the last file;
    # the first file came too soon after the start to be reported.
    assert [h[0] for h in heard] == [0, 2, 3]
    assert heard[0] == (0, 3, 0, 6000) and heard[-1] == (3, 3, 6000, 6000)


def test_a_failing_listener_never_stops_the_scan(tmp_path):
    from core.evidence_catalog import scan_evidence
    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence" / "CORP-WS01.bin").write_bytes(b"x")

    def boom(*_a):
        raise RuntimeError("listener broke")
    assert len(scan_evidence(tmp_path, progress=boom)) == 1


# --- the evidence walk follows links and ends on every cycle shape ---------

_STEP_BOUND = 1_000  # directory steps, far above any fixture: a walk that
# lost its cycle guard fails here even when it yields nothing new


def _walk(case: Path) -> tuple[list[str], int]:
    """The walk's entries and the number of directories it entered."""
    from unittest import mock
    real, steps = os.walk, [0]

    def counted(*a, **kw):
        for item in real(*a, **kw):
            steps[0] += 1
            assert steps[0] <= _STEP_BOUND, "the evidence walk did not end"
            yield item
    with mock.patch.object(ec.os, "walk", counted):
        return [rel for rel, _ in ec.iter_evidence_files(case)], steps[0]


def _loop_case(tmp_path: Path) -> Path:
    case = tmp_path / "case"
    ev = case / "evidence"
    (ev / "deep").mkdir(parents=True)
    for n in range(3):
        (ev / f"CORP-WS0{n}.evtx").write_bytes(bytes([n]) * 64)
    os.symlink(ev, ev / "deep" / "loop")
    return case


def test_a_loop_back_to_the_evidence_root_yields_each_file_once(tmp_path, monkeypatch):
    case = _loop_case(tmp_path)
    rels, steps = _walk(case)
    assert sorted(rels) == [f"evidence/CORP-WS0{n}.evtx" for n in range(3)]
    assert steps == 2            # evidence, deep: the loop is not entered
    reads = _count_reads(monkeypatch)
    units = ec.scan_evidence(case)
    assert len(units) == 3
    assert sorted(reads) == [f"CORP-WS0{n}.evtx" for n in range(3)]


def test_mutual_links_between_two_folders_end(tmp_path):
    ev = tmp_path / "case" / "evidence"
    for x in ("a", "b"):
        (ev / x).mkdir(parents=True)
        (ev / x / f"{x}.log").write_text(x)
    os.symlink(ev / "b", ev / "a" / "to_b")
    os.symlink(ev / "a", ev / "b" / "to_a")
    rels, steps = _walk(tmp_path / "case")
    assert sorted(rels) == ["evidence/a/a.log", "evidence/b/b.log"]
    assert steps == 5            # each folder, and each once through the other's link


def test_a_link_out_and_a_link_back_end(tmp_path):
    ev = tmp_path / "case" / "evidence"
    ev.mkdir(parents=True)
    out = tmp_path / "collection"
    out.mkdir()
    (out / "triage.csv").write_text("jane.doe\n")
    os.symlink(out, ev / "coll")
    os.symlink(ev, out / "back")
    rels, steps = _walk(tmp_path / "case")
    assert rels == [(ev / "coll" / "triage.csv").as_posix()]
    assert steps == 2            # evidence, coll: the link back is not entered


def test_two_links_each_way_end_and_hash_each_file_once(tmp_path, monkeypatch):
    # fan-out 2: the kernel's 40-link bound alone would make this 2^40 folders
    case = tmp_path / "case"
    ev = case / "evidence"
    for x in ("a", "b"):
        (ev / x).mkdir(parents=True)
        (ev / x / f"{x}.log").write_text(x)
    for i in ("1", "2"):
        os.symlink(ev / "b", ev / "a" / f"to_b{i}")
        os.symlink(ev / "a", ev / "b" / f"to_a{i}")
    rels, steps = _walk(case)
    assert sorted(rels) == ["evidence/a/a.log", "evidence/b/b.log"]
    assert steps == 7            # evidence, a, b and each of the four links once
    reads = _count_reads(monkeypatch)
    units = ec.scan_evidence(case)
    assert len(units) == 2
    assert sorted(reads) == ["a.log", "b.log"]


def test_two_links_to_one_attached_collection_are_both_catalogued(tmp_path):
    ev = tmp_path / "case" / "evidence"
    ev.mkdir(parents=True)
    out = tmp_path / "collection"
    out.mkdir()
    (out / "image.raw").write_bytes(b"\x00" * 16)
    os.symlink(out, ev / "CORP-DC01")
    os.symlink(out, ev / "CORP-DC01-copy")
    assert sorted(_walk(tmp_path / "case")[0]) == sorted([
        (ev / "CORP-DC01" / "image.raw").as_posix(),
        (ev / "CORP-DC01-copy" / "image.raw").as_posix(),
    ])


def test_a_link_to_a_sibling_inside_evidence_is_followed_and_yielded_once(tmp_path):
    ev = tmp_path / "case" / "evidence"
    (ev / "host").mkdir(parents=True)
    (ev / "host" / "SYSTEM").write_bytes(b"regf")
    os.symlink(ev / "host", ev / "alias")
    assert _walk(tmp_path / "case")[0] == ["evidence/host/SYSTEM"]


def test_junction_style_aliases_of_a_mounted_volume_yield_each_file_once(tmp_path):
    vol = tmp_path / "case" / "evidence" / "vol"
    local = vol / "Users" / "jane.doe" / "AppData" / "Local"
    local.mkdir(parents=True)
    (local / "history.db").write_text("1")
    pd = vol / "ProgramData"
    pd.mkdir()
    (pd / "setup.log").write_text("2")
    os.symlink("Users", vol / "Documents and Settings")
    os.symlink("AppData/Local", vol / "Users" / "jane.doe" / "Local Settings")
    os.symlink(".", local / "Application Data")              # self-link
    os.symlink(".", pd / "Application Data")
    os.symlink("../ProgramData", vol / "Users" / "All Users")  # parent alias
    rels, steps = _walk(tmp_path / "case")
    assert sorted(rels) == [
        "evidence/vol/ProgramData/setup.log",
        "evidence/vol/Users/jane.doe/AppData/Local/history.db",
    ]
    assert steps == 15           # every alias path once, no self-link entered


def test_a_dangling_link_is_skipped_and_its_siblings_yielded(tmp_path):
    # Guards existing behaviour: a dangling link lands among the file names
    # and is_file() drops it; the walk's stat-failure branch is not reached.
    ev = tmp_path / "case" / "evidence"
    ev.mkdir(parents=True)
    (ev / "kept.txt").write_text("x")
    os.symlink(tmp_path / "gone", ev / "dangling")
    assert _walk(tmp_path / "case")[0] == ["evidence/kept.txt"]


def test_a_tree_without_inode_numbers_is_walked_whole_and_its_loop_ends(tmp_path):
    # A zero st_ino identifies nothing: keyed by it, every folder of the tree
    # would equal its parent and be pruned as a re-entry.
    import stat
    from unittest import mock
    ev = tmp_path / "case" / "evidence"
    logs = ev / "CORP-WS01" / "logs"
    logs.mkdir(parents=True)
    (logs / "Security.evtx").write_bytes(b"ElfFile")
    (ev / "CORP-WS01" / "notes.txt").write_text("jane.doe\n")
    os.symlink("..", logs / "back")
    tree = os.path.realpath(ev / "CORP-WS01")
    real = os.stat

    def no_inodes(path, *a, **kw):
        st = real(path, *a, **kw)
        if stat.S_ISDIR(st.st_mode) and os.path.realpath(path).startswith(tree):
            return os.stat_result((st.st_mode, 0) + tuple(st)[2:])
        return st
    with mock.patch.object(ec.os, "stat", no_inodes):
        rels, steps = _walk(tmp_path / "case")
    assert sorted(rels) == ["evidence/CORP-WS01/logs/Security.evtx",
                            "evidence/CORP-WS01/notes.txt"]
    assert steps == 3            # evidence, CORP-WS01, logs: back is not entered


# The intake read seeds the hash cache (tools.hashing) with the three
# digests of each disk or memory image it read in full, so the custody
# preflight and a later hash_file read nothing again. Invented files only.

import hashlib  # noqa: E402
from unittest.mock import patch  # noqa: E402

import pytest  # noqa: E402

_BODIES = {"CORP-WS01.E01": b"\x11" * 4096, "CORP-WS01.E02": b"\x22" * 4096,
           "CORP-WS01.dd": b"\x33" * 4096, "notes.txt": b"jane.doe 2031-03-04\n"}


@pytest.fixture
def hcache(tmp_path, monkeypatch):
    import tools.hashing as h
    monkeypatch.setattr(h, "_HASH_CACHE_PATH", str(tmp_path / "cache" / "hash_cache.json"))
    monkeypatch.setattr(h, "_HASH_CACHE", None)
    yield h
    monkeypatch.setattr(h, "_HASH_CACHE", None)


def _media_case(tmp_path: Path, bodies=_BODIES) -> Path:
    case = tmp_path / "case"
    (case / "evidence").mkdir(parents=True)
    for name, body in bodies.items():
        (case / "evidence" / name).write_bytes(body)
        os.utime(case / "evidence" / name, (1_000_000_000, 1_000_000_000))
    return case.resolve()


def _saves(h):
    saves: list[int] = []
    real = h._save_hash_cache
    return saves, patch.object(h, "_save_hash_cache", side_effect=lambda c: (saves.append(1), real(c)))


def test_a_scan_seeds_the_cache_with_the_images_it_read_in_full(tmp_path, hcache, monkeypatch):
    case = _media_case(tmp_path)
    saves, spy = _saves(hcache)
    with spy:
        units = ec.scan_evidence(case)
    assert len(saves) == 1                                    # one save per scan
    for name in ("CORP-WS01.E01", "CORP-WS01.E02", "CORP-WS01.dd"):
        hit = hcache.cached_hashes(str(case / "evidence" / name))
        body = _BODIES[name]
        assert hit and (hit["md5"], hit["sha1"], hit["sha256"], hit["size_bytes"]) == (
            hashlib.md5(body).hexdigest(), hashlib.sha1(body).hexdigest(),
            hashlib.sha256(body).hexdigest(), 4096)
        assert hit["hashed_at"].endswith("Z")
    assert hcache.cached_hashes(str(case / "evidence" / "notes.txt")) is None
    # The units are what they were: sha256 only, the same ids.
    for unit in units.values():
        assert not {"md5", "sha1"} & set(unit)
        assert unit["evidence_id"] == ec.evidence_id_for(unit["path"], unit["content_sha256"])
        assert unit["content_sha256"] == hashlib.sha256(_BODIES[Path(unit["path"]).name]).hexdigest()

    reads = _count_reads(monkeypatch)
    saves2, spy2 = _saves(hcache)
    with spy2:
        ec.scan_evidence(case, previous={"units": units})
    assert reads == [] and saves2 == []                       # a reused fingerprint seeds nothing


def test_a_sampled_file_is_not_seeded_and_the_cap_counts_per_image_set(tmp_path, hcache, monkeypatch):
    monkeypatch.setattr(ec, "_FULL_HASH_MAX_GB", 1)
    case = _media_case(tmp_path, {"CORP-WS02.E01": b"", "CORP-WS02.E02": b"", "CORP-WS03.E01": b"\x44" * 4096,
                                  "CORP-WS04.dd": b""})
    ev = case / "evidence"
    for name, size in (("CORP-WS02.E01", 600 * 1024 ** 2), ("CORP-WS02.E02", 600 * 1024 ** 2),
                       ("CORP-WS04.dd", 1024 ** 3 + 4096)):
        with open(ev / name, "r+b") as f:     # sparse
            f.truncate(size)
        os.utime(ev / name, (1_000_000_000, 1_000_000_000))
    units = {Path(u["path"]).name: u for u in ec.scan_evidence(case).values()}
    # Each segment is under the cap alone; the set is over it.
    assert units["CORP-WS02.E01"]["fingerprint_mode"] == "sampled"
    assert units["CORP-WS02.E02"]["fingerprint_mode"] == "sampled"
    assert units["CORP-WS04.dd"]["fingerprint_mode"] == "sampled"
    assert units["CORP-WS03.E01"]["fingerprint_mode"] == "full"
    assert hcache.cached_hashes(str(ev / "CORP-WS03.E01")) is not None
    for name in ("CORP-WS02.E01", "CORP-WS02.E02", "CORP-WS04.dd"):
        assert hcache.cached_hashes(str(ev / name)) is None
    # --full-hash reads the set in full whatever its size.
    forced = {Path(u["path"]).name: u for u in ec.scan_evidence(case, force_full_hash=True).values()}
    assert forced["CORP-WS02.E01"]["fingerprint_mode"] == "full"


def test_a_file_that_changes_during_the_read_or_was_just_written_is_not_seeded(tmp_path, hcache, monkeypatch):
    case = _media_case(tmp_path, {"CORP-WS01.E01": b"\x11" * 4096, "CORP-WS01.dd": b"\x33" * 4096})
    ev = case / "evidence"
    os.utime(ev / "CORP-WS01.dd")                                 # written now: within the racy window
    real = ec.file_digests

    def touched_during(path, *a, **k):
        out = real(path, *a, **k)
        if Path(path).name == "CORP-WS01.E01":
            os.utime(path, (1_000_000_500, 1_000_000_500))
        return out
    monkeypatch.setattr(ec, "file_digests", touched_during)
    units = ec.scan_evidence(case)
    assert len(units) == 2 and all(u["status"] == "current" for u in units.values())
    assert hcache.cached_hashes(str(ev / "CORP-WS01.E01")) is None
    assert hcache.cached_hashes(str(ev / "CORP-WS01.dd")) is None


def test_the_scan_stands_without_the_cache(tmp_path, hcache, monkeypatch):
    case = _media_case(tmp_path)

    def shape(units):
        return sorted((u["path"], u["evidence_id"], u["content_sha256"], u["fingerprint_mode"])
                      for u in units.values())
    want = shape(ec.scan_evidence(case))
    blocker = tmp_path / "blocker"
    blocker.write_text("a file where the cache folder would be")
    monkeypatch.setattr(hcache, "_HASH_CACHE_PATH", str(blocker / "cache" / "hash_cache.json"))
    monkeypatch.setattr(hcache, "_HASH_CACHE", None)
    assert shape(ec.scan_evidence(case)) == want                  # unwritable cache folder
    monkeypatch.setattr(hcache, "seed_hash_cache", lambda rows: (_ for _ in ()).throw(RuntimeError("x")))
    assert shape(ec.scan_evidence(case)) == want                  # a seed that raises


def test_a_collection_attached_by_link_is_seeded_under_the_walked_path(tmp_path, hcache):
    case = _media_case(tmp_path, {"notes.txt": b"x"})
    coll = tmp_path / "collection"
    coll.mkdir()
    (coll / "CORP-WS05.E01").write_bytes(b"\x55" * 4096)
    os.utime(coll / "CORP-WS05.E01", (1_000_000_000, 1_000_000_000))
    (case / "evidence" / "attached").symlink_to(coll, target_is_directory=True)
    ec.scan_evidence(case)
    walked = case / "evidence" / "attached" / "CORP-WS05.E01"
    assert hcache.cached_hashes(str(walked))["sha256"] == hashlib.sha256(b"\x55" * 4096).hexdigest()
    assert hcache.cached_hashes(str(coll.resolve() / "CORP-WS05.E01")) is None


def test_only_media_is_read_for_three_digests(tmp_path, hcache, monkeypatch):
    case = _media_case(tmp_path)
    names: dict[str, tuple[str, ...]] = {}
    real = ec.file_digests

    def spy(path, names_=ec._DIGESTS):
        names[Path(path).name] = tuple(names_)
        return real(path, names_)
    monkeypatch.setattr(ec, "file_digests", spy)
    ec.scan_evidence(case)
    assert names["notes.txt"] == ("sha256",)
    for name in ("CORP-WS01.E01", "CORP-WS01.E02", "CORP-WS01.dd"):
        assert names[name] == ("md5", "sha1", "sha256")
        assert hcache.cached_hashes(str(case / "evidence" / name))["sha256"] == hashlib.sha256(
            _BODIES[name]).hexdigest()


def test_a_set_is_formed_as_the_ledger_forms_it(tmp_path, hcache, monkeypatch):
    monkeypatch.setattr(ec, "_FULL_HASH_MAX_GB", 1)
    log = b"Created by an imager for CORP-WS01, examiner jane.doe\n"
    bodies = {"CORP-WS01.E01": b"", "CORP-WS01.E02": b"", "CORP-WS01.E01.txt": log,
              "CORP-WS05.001": b"", "CORP-WS05.002": b"", "CORP-WS06.Ex01": b"", "CORP-WS06.Ex02": b"",
              "CORP-WS07.zip.001": b"", "CORP-WS07.zip.002": b""}
    case = _media_case(tmp_path, bodies)
    ev = case / "evidence"
    for name in bodies:
        if not bodies[name]:
            with open(ev / name, "r+b") as f:   # sparse, each under the cap alone
                f.truncate(600 * 1024 ** 2)
            os.utime(ev / name, (1_000_000_000, 1_000_000_000))
    units = {Path(u["path"]).name: u for u in ec.scan_evidence(case).values()}
    for name in ("CORP-WS01.E01", "CORP-WS01.E02", "CORP-WS05.001", "CORP-WS05.002",
                 "CORP-WS06.Ex01", "CORP-WS06.Ex02"):
        assert units[name]["fingerprint_mode"] == "sampled", name
    # The imager's log beside the set is a loose file; a split archive keeps the cap per file.
    assert units["CORP-WS01.E01.txt"]["fingerprint_mode"] == "full"
    assert units["CORP-WS01.E01.txt"]["content_sha256"] == hashlib.sha256(log).hexdigest()
    assert units["CORP-WS07.zip.001"]["fingerprint_mode"] == "full"
    small = _media_case(tmp_path / "small", {"CORP-WS05.001": b"\x55" * 4096, "CORP-WS05.002": b"\x56" * 4096})
    units = {Path(u["path"]).name: u for u in ec.scan_evidence(small).values()}
    assert units["CORP-WS05.001"]["fingerprint_mode"] == units["CORP-WS05.002"]["fingerprint_mode"] == "full"
