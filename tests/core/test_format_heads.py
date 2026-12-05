"""A format class counted by name (a capture, a mail store, an Outlook
item) holds only files whose head does not refute the name: a head that is
plain text under such a name is no member, wherever the member rule runs
(the class units, the member SQL, the read credit, the profile's inside
count, the name-only mappers), and is named apart in the profile. Every
other head stays a member, also bytes no format names (zeros, encrypted,
compressed). Invented fixtures only (CORP-WS01, dates in 2031)."""
from __future__ import annotations

import gzip
import os

import pytest

from core import contents_index as ci
from core import evidence_profile as EP
from core.evidence_profile import head_says, path_classes

PCAP = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\0" * 8 + b"\xff\xff\0\0\x01\0\0\0" + b"\0" * 40
CATALOG = b"# message catalog of a scripting runtime\nnamespace eval ::demo {\n    ::msgcat::mcset de Yes Ja\n"


@pytest.mark.parametrize("suffix,head", [
    (".pcap", PCAP), (".pcap", b"\xa1\xb2\xc3\xd4" + b"\0" * 60), (".pcap", b"\xa1\xb2\x3c\x4d" + b"\0" * 60),
    (".pcapng", b"\x0a\x0d\x0d\x0a\x1c\0\0\0\x4d\x3c\x2b\x1a" + b"\0" * 52),
    (".cap", b"GMBU\x00\x02" + b"\0" * 58),
    (".pst", b"!BDN" + b"\0" * 60), (".msg", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 56),
    (".cap", b"\0" * 64), (".pst", gzip.compress(b"x" * 100)[:64]),
    (".cap", b"\xe9\x10\x00" + bytes(range(61))),                       # libmagic: a DOS executable
    (".cap", b"abc \x81\x85\x90 text \x9a\n" * 3),                      # text of no charset: unknown-8bit
    (".msg", b"MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nhello\r\n"),   # a mail held as text
    (".msg", b"From jane.doe@example.com Tue Mar  4 10:00:00 2031\nSubject: x\n"),
    (".msg", "MIME-Version: 1.0\r\nSubject: x\r\n\r\nhello\r\n".encode("utf-16")[:64]),  # decoded by its charset
    (".msg", b"\r\n\r\nReceived: from mx.example.com\r\nSubject: x\r\n"),        # blank lines before the header
])
def test_a_head_that_is_no_text_stays_a_member(suffix, head):
    assert head_says(suffix, head)[0] is True


@pytest.mark.parametrize("suffix,head", [(".msg", CATALOG), (".cap", b"capture notes of 2031-03-04\n" * 2),
                                         (".pst", "set greeting hello\n".encode("utf-16")),
                                         (".msg", "set greeting hello\n".encode("utf-16")),
                                         (".msg", b"\n\n" + CATALOG)])
def test_text_under_a_format_name_is_refuted_with_libmagics_name(suffix, head):
    verdict, said = head_says(suffix, head)
    assert verdict is False and "text" in said.lower()


def test_nothing_read_or_no_libmagic_decides_nothing(monkeypatch):
    assert head_says(".cap", b"") == (None, "") and head_says(".cap", None) == (None, "")
    monkeypatch.setattr(EP, "_MAGIC", [None])
    assert head_says(".msg", CATALOG) == (None, "")


def test_a_case_file_named_as_a_format_is_classed_by_its_head(tmp_path):
    ev = tmp_path / "evidence"
    ev.mkdir()
    (ev / "notes.cap").write_bytes(b"capture notes of 2031-03-04\n" * 2)
    (ev / "span.cap").write_bytes(PCAP)
    (ev / "de.msg").write_bytes(CATALOG)
    (ev / "item.msg").write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 56)
    assert path_classes(ev / "notes.cap") == ("file",) and path_classes(ev / "span.cap") == ("pcap",)
    assert path_classes(ev / "de.msg") == ("file",) and path_classes(ev / "item.msg") == ("email",)
    assert path_classes(ev / "missing.cap") == ("pcap",)                 # no file here: its name
    assert path_classes(ev / "notes.cap", declared="pcap") == ("pcap",)


# ── inside the images: the stored verdict and every consumer ──────────────

IMG = "evidence/disk/corp-ws01.raw"
FILES = {"Program Files/Demo/msgs/de.msg": CATALOG, "Program Files/Demo/notes.cap": b"notes of 2031\n" * 4,
         "Users/jane.doe/span.cap": PCAP, "Users/jane.doe/AppData/Local/Microsoft/Outlook/jane.pst": b"\x8f" * 64,
         "Users/jane.doe/gone.ost": b""}


@pytest.fixture
def indexed(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_CONTENTS_INDEX", "1")
    root = tmp_path / "case"
    (root / "evidence/disk").mkdir(parents=True)
    (root / IMG).write_bytes(b"\0" * 512)
    con = ci._connect(root, create=True)
    ci._insert_entries(con, "CORP-WS01", IMG, [{"path": p, "name": p.rsplit("/", 1)[-1], "inode": f"{n}-128-1",
                                                 "volume": 0, "size": 4096} for n, p in enumerate(FILES, 10)],
                       "image")
    ci._meta_set(con, f"image:{IMG}", {"listed": 1, "complete": 1, "host": "CORP-WS01", "volumes": [0]})
    con.commit()
    con.close()
    reads: list[str] = []
    by_inode = {f"{n}-128-1": FILES[p] for n, p in enumerate(FILES, 10)}
    monkeypatch.setattr(ci, "_heads_form", lambda root, image: "/dev/raw-view")
    monkeypatch.setattr(ci, "entry_head", lambda form, c, n: (reads.append(c["path"]), by_inode[c["inode"]][:n])[1])
    return root, reads


def _ids(root):
    con = ci._connect(root)
    try:
        return {r[0]: (r[1], r[2]) for r in con.execute(
            "SELECT e.path, f.ok, f.said FROM format_checks f JOIN entries e ON e.id = f.entry_id")}
    finally:
        con.close()


def test_a_refuted_member_leaves_every_consumer_and_is_named_apart(indexed):
    from core.evidence_disposition import _image_classes, class_member_where
    root, reads = indexed
    gen = ci.listing_generation(root)
    out = ci._check_formats(root)
    assert out["checked"] == 5 and out["refuted"] == 2 and len(reads) == 5
    rows = _ids(root)
    assert rows["Program Files/Demo/msgs/de.msg"][0] == 0 and rows["Program Files/Demo/notes.cap"][0] == 0
    assert rows["Users/jane.doe/span.cap"][0] == 1 and rows["Users/jane.doe/AppData/Local/Microsoft/Outlook/jane.pst"][0] == 1
    assert rows["Users/jane.doe/gone.ost"] == (None, "")       # nothing came back: undecided, a member
    assert ci.listing_generation(root) == gen + 1               # the members changed
    classes = _image_classes(root, {"path": IMG, "kind": "image"})
    assert classes["pcap"]["files"] == 1 and classes["email"]["files"] == 2
    clause, more = class_member_where("pcap")
    con = ci._connect(root)
    n = con.execute(f"SELECT COUNT(*) FROM entries WHERE {clause}", more).fetchone()[0]
    con.close()
    assert n == 1
    handles, total = ci.class_handles(root, "CORP-WS01", "email")
    assert total == 2 and not any(h.endswith("de.msg") for h in handles)
    counts = ci.read_state_by_class(root, [IMG])[IMG]
    assert counts["pcap"]["total"] == 1 and counts["email"]["total"] == 2
    inside = EP.inside_images(root)
    assert inside["pcap"]["files"] == 1 and inside["email"]["files"] == 2
    named = EP.inside_refuted(root)
    assert named == {"pcap": {"files": 1, "said": {"ASCII text": 1}}, "email": {"files": 1, "said": {"ASCII text": 1}}}
    assert EP.refuted_text("pcap", named["pcap"]) == (
        "1 files inside the images are named as pcap but hold text (ASCII text: 1): not counted as pcap; "
        "tsk.index_find(host, pattern) lists them")
    # A second build reads nothing: every verdict is kept.
    reads.clear()
    assert ci._check_formats(root)["checked"] == 0 and reads == []


def test_a_class_of_text_files_only_is_absent_and_still_named(indexed, monkeypatch):
    root, _reads = indexed
    monkeypatch.setattr(ci, "entry_head", lambda form, c, n: b"plain words of 2031\n" * 4)
    ci._check_formats(root)
    assert "pcap" not in EP.inside_images(root) and EP.inside_refuted(root)["pcap"]["files"] == 2
    profile = EP.build_evidence_profile(root)
    assert "pcap" not in profile["present_classes"] and profile["named_as_text"]["pcap"]["files"] == 2
    assert "named as pcap but hold text" in EP.format_profile_for_prompt(profile)


def test_a_column_label_stands_and_the_name_mappers_take_the_verdict(indexed):
    from core.evidence_disposition import REFUTED, suffix_label
    root, _reads = indexed
    con = ci._connect(root)
    con.execute("UPDATE entries SET class = 'program files' WHERE path LIKE 'Program Files/%'")
    con.commit()
    con.close()
    ci._check_formats(root)
    con = ci._connect(root)
    got = {p: suffix_label(n, bool(r)) for p, n, r in con.execute(f"SELECT path, name, {REFUTED} FROM entries")}
    con.close()
    assert got["Program Files/Demo/msgs/de.msg"] == "" and got["Users/jane.doe/span.cap"] == "pcap"
    _handles, total = ci.class_handles(root, "CORP-WS01", "program files")
    assert total == 2                                          # the folder's label is untouched


def test_an_image_with_no_form_to_read_through_is_asked_again(indexed, monkeypatch):
    root, reads = indexed
    monkeypatch.setattr(ci, "_heads_form", lambda root, image: "")
    out = ci._check_formats(root)
    assert out["unasked"] == 5 and out["checked"] == 0 and _ids(root) == {} and reads == []
    monkeypatch.setattr(ci, "_heads_form", lambda root, image: "/dev/raw-view")
    assert ci._check_formats(root)["checked"] == 5


def test_a_mounted_volume_is_read_before_any_icat(indexed, monkeypatch):
    root, reads = indexed
    point = root / "mnt" / "corp-ws01" / "fs"
    for rel, data in FILES.items():
        (point / rel).parent.mkdir(parents=True, exist_ok=True)
        (point / rel).write_bytes((data * (4096 // len(data) + 1))[:4096] if data else b"")
    monkeypatch.setattr("core.provenance.plan_mounts", lambda r: [(str(point), str(root / IMG), 0)])
    ci._check_formats(root)
    # Every file of the listed size came from the mount; the empty one is no such file: icat.
    assert reads == ["Users/jane.doe/gone.ost"]
    assert _ids(root)["Program Files/Demo/notes.cap"][0] == 0


def test_entry_head_closes_the_stream_once_its_bytes_are_in(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "icat"
    stub.write_text("#!/bin/sh\nprintf 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz++'\nsleep 30\n")
    stub.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    import time
    t0 = time.monotonic()
    assert ci.entry_head("/dev/raw-view", {"inode": "12-128-1"}, 64) == b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz++"
    assert time.monotonic() - t0 < 10
    stub.write_text("#!/bin/sh\nexit 1\n")
    assert ci.entry_head("/dev/raw-view", {"inode": "12-128-1"}, 64) == b""
    assert ci.entry_head("/dev/raw-view", {"inode": ""}, 64) is None
