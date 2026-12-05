"""misc.defender_quarantine: Microsoft Defender's quarantine read from its
Entries and ResourceData files. Every fixture is built here from the
documented layout with invented values (jane.doe, 2031, an example
detection name); nothing is copied from a real quarantine."""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import struct

import pytest

Crypto = pytest.importorskip("Crypto")
from Crypto.Cipher import ARC4  # noqa: E402

from tools import misc  # noqa: E402
from tools.misc import defender_quarantine  # noqa: E402

MAGIC = bytes.fromhex("dbe8c501010001000000000000000000")
ENTRY = "{80001234-0000-0000-ABCD-0123456789AB}"
ORIGINAL = r"C:\Users\jane.doe\Downloads\invoice.exe"
CONTENT = b"MZ" + bytes(range(256)) * 3 + b"synthetic payload"
ZONE = b"[ZoneTransfer]\r\nZoneId=3\r\n"
RID = bytes(range(0xA0, 0xB4))                      # the 20-byte resource id


def _rc4(data: bytes) -> bytes:
    return ARC4.new(misc._DQ_KEY).encrypt(data)


def _filetime(*when) -> int:
    moment = dt.datetime(*when, tzinfo=dt.timezone.utc)
    return int((moment - dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)).total_seconds()) * 10_000_000


def _field(fid: int, kind: int, data: bytes) -> bytes:
    return struct.pack("<HH", len(data), fid | (kind << 12)) + data


def _resource(path: str, kind: str, fields=()) -> bytes:
    out = path.encode("utf-16-le") + b"\0\0" + struct.pack("<H", len(fields)) + kind.encode() + b"\0"
    for f in fields:
        out += b"\0" * (-len(out) % 4) + f
    return out


def _entry(resources, detection="Example:Win32/Synthetic.A", threat=0x80001234, stamp=None) -> bytes:
    stamp = _filetime(2031, 3, 4, 10, 15, 0) if stamp is None else stamp
    guid = bytes.fromhex("3412008000000000abcd0123456789ab")          # ENTRY as a GUID is stored
    s1 = guid + bytes(16) + struct.pack("<QQ", stamp, threat) + struct.pack("<I", 1) + detection.encode() + b"\0"
    body, offsets, base = b"", [], 4 + 4 * len(resources)
    for r in resources:
        body += b"\0" * (-(base + len(body)) % 4)
        offsets.append(base + len(body))
        body += r
    s2 = struct.pack("<I", len(resources)) + b"".join(struct.pack("<I", o) for o in offsets) + body
    return _sections(s1, s2)


def _sections(s1: bytes, s2: bytes) -> bytes:
    header = MAGIC + bytes(0x18) + struct.pack("<II", len(s1), len(s2)) + bytes(0x0C)
    return _rc4(header) + _rc4(s1) + _rc4(s2)


def _stream(sid: int, name: str, data: bytes) -> bytes:
    raw = name.encode("utf-16-le")
    return struct.pack("<IIQI", sid, 0, len(data), len(raw)) + raw + data


def _file_resource(path=ORIGINAL, rid=RID, size=len(CONTENT)) -> bytes:
    return _resource(path.lower(), "file", [
        _field(0x02, 4, rid),
        _field(0x0C, 2, (path + "\0").encode("utf-16-le")),
        _field(0x0F, 6, struct.pack("<Q", _filetime(2031, 3, 1, 8, 0, 0))),
        _field(0x10, 6, struct.pack("<Q", _filetime(2031, 3, 3, 9, 30, 0))),
        _field(0x11, 6, struct.pack("<Q", _filetime(2031, 3, 2, 7, 45, 0))),
        _field(0x12, 6, struct.pack("<Q", size)),
    ])


def _quarantine(tmp_path, *, entry=None, streams=None, resource_data=True):
    """A Quarantine folder with one entry (a file and a registry key) and
    the file's ResourceData; returns the folder."""
    root = tmp_path / "ProgramData" / "Microsoft" / "Windows Defender" / "Quarantine"
    (root / "Entries").mkdir(parents=True)
    regkey = _resource(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\\Updater", "regkey")
    (root / "Entries" / ENTRY).write_bytes(entry if entry is not None else _entry([_file_resource(), regkey]))
    if resource_data:
        held = root / "ResourceData" / RID.hex().upper()[:2]
        held.mkdir(parents=True)
        if streams is None:
            streams = [_stream(3, "", b"\x01\x00\x04\x80" + bytes(16)), _stream(1, "", CONTENT),
                       _stream(4, ":Zone.Identifier:$DATA", ZONE)]
        (held / RID.hex().upper()).write_bytes(_rc4(b"".join(streams) + bytes(24)))     # trailing padding
    return root


def test_the_key_decrypts_the_formats_first_sixteen_bytes_to_the_documented_magic():
    """Known answer: the sixteen bytes every Entries file starts with on
    disk, a literal here, decrypt to the documented magic."""
    on_disk = bytes.fromhex("d345c59992fddf68c2f991c781fafc90")
    assert len(misc._DQ_KEY) == 256
    assert ARC4.new(misc._DQ_KEY).decrypt(on_disk) == MAGIC
    assert misc._DQ_MAGIC == MAGIC


def test_a_quarantine_folder_lists_each_resource_and_hashes_the_file_without_writing(tmp_path):
    root = _quarantine(tmp_path)
    before = sorted(p for p in tmp_path.rglob("*"))
    for given in (root, root / "Entries", root / "Entries" / ENTRY):
        out = defender_quarantine(str(given))
        assert out["success"] and out["entry_files"] == 1 and out["row_count"] == 2, out
        f, reg = out["rows"]
        assert f["detection"] == "Example:Win32/Synthetic.A" and f["threat_id"] == 0x80001234
        assert f["entry_file"] == ENTRY and f["entry_time_utc"] == "2031-03-04 10:15:00"
        assert f["type"] == "file" and f["path"] == ORIGINAL and f["size"] == len(CONTENT)
        assert (f["created_utc"], f["accessed_utc"], f["modified_utc"]) == (
            "2031-03-01 08:00:00", "2031-03-03 09:30:00", "2031-03-02 07:45:00")
        assert f["resource_id"] == RID.hex().upper() and f["resource_file"].endswith(RID.hex().upper())
        assert f["streams"] == ["SECURITY_DATA (20 bytes)", f"DATA ({len(CONTENT)} bytes)",
                                f"ALTERNATE_DATA :Zone.Identifier:$DATA ({len(ZONE)} bytes)"]
        assert f["md5"] == hashlib.md5(CONTENT).hexdigest() and f["sha1"] == hashlib.sha1(CONTENT).hexdigest()
        assert f["sha256"] == hashlib.sha256(CONTENT).hexdigest()
        assert "recovered_to" not in f and "damage" not in f
        assert reg["type"] == "regkey" and reg["path"].endswith(r"Run\\Updater") and "resource_id" not in reg
        assert "detected_utc" not in f
    assert sorted(p for p in tmp_path.rglob("*")) == before, "a listing wrote something"


def test_an_output_dir_gets_the_file_its_named_stream_and_the_rows(tmp_path):
    root = _quarantine(tmp_path)
    out_dir = tmp_path / "analysis" / "quarantine"
    out = defender_quarantine(str(root), output_dir=str(out_dir))
    f = out["rows"][0]
    name = f"{RID.hex().upper()}_invoice.exe"
    assert f["recovered_to"] == str(out_dir / name)
    assert (out_dir / name).read_bytes() == CONTENT
    assert (out_dir / f"{name}.Zone.Identifier").read_bytes() == ZONE
    assert f["written"] == [f"{out_dir / name}.Zone.Identifier ({len(ZONE)} bytes, sha256 "
                            f"{hashlib.sha256(ZONE).hexdigest()})"]
    assert f["sha256"] == hashlib.sha256(CONTENT).hexdigest()
    csv_text = (out_dir / "quarantine_entries.csv").read_text(encoding="utf-8")
    assert out["csv_path"] == str(out_dir / "quarantine_entries.csv")
    assert "Example:Win32/Synthetic.A" in csv_text and hashlib.md5(CONTENT).hexdigest() in csv_text
    assert sorted(p.name for p in out_dir.iterdir()) == sorted([name, f"{name}.Zone.Identifier",
                                                                "quarantine_entries.csv"])


def test_a_stream_longer_than_a_chunk_is_recovered_whole(tmp_path, monkeypatch):
    """The file is decrypted chunk by chunk with one cipher: a stream that
    spans several chunks comes back byte for byte with its hashes."""
    monkeypatch.setattr(misc, "_DQ_CHUNK", 64)
    big = bytes((i * 7 + 3) % 256 for i in range(1000))
    root = _quarantine(tmp_path, entry=_entry([_file_resource(size=len(big))]),
                       streams=[_stream(3, "", bytes(100)), _stream(1, "", big), _stream(4, ":a:$DATA", bytes(200))])
    out_dir = tmp_path / "analysis" / "q"
    f = defender_quarantine(str(root), output_dir=str(out_dir))["rows"][0]
    assert open(f["recovered_to"], "rb").read() == big
    assert f["md5"] == hashlib.md5(big).hexdigest() and f["sha256"] == hashlib.sha256(big).hexdigest()
    assert defender_quarantine(str(root))["rows"][0]["sha1"] == hashlib.sha1(big).hexdigest()


def test_an_entry_whose_file_is_not_kept_says_so(tmp_path):
    """The entry is listed either way; the row says whether the file is
    missing from ResourceData or no ResourceData folder was there to look
    in (one entry read from a copy)."""
    root = _quarantine(tmp_path, resource_data=False)
    f = defender_quarantine(str(root))["rows"][0]
    assert f["path"] == ORIGINAL and "no ResourceData folder" in f["resource_file"]
    assert "md5" not in f and "streams" not in f
    (root / "ResourceData" / "A0").mkdir(parents=True)
    out = defender_quarantine(str(root))
    assert "not present in ResourceData" in out["rows"][0]["resource_file"] and "hint" not in out


def test_a_damaged_entry_is_an_error_row_and_the_rest_is_listed(tmp_path):
    """Counts, offsets and lengths are checked against their section: a
    record that claims 0xFFFFFFFF resources, or an offset past its section,
    is a row saying so, never an exception or a read sized by the field."""
    root = _quarantine(tmp_path)
    s1 = bytes(0x20) + struct.pack("<QQ", 0, 1) + struct.pack("<I", 1) + b"Example:Win32/Synthetic.B\0"
    entries = root / "Entries"
    (entries / "{80001235-0000-0000-ABCD-0123456789AB}").write_bytes(
        _sections(s1, struct.pack("<I", 0xFFFFFFFF) + bytes(64)))
    (entries / "{80001236-0000-0000-ABCD-0123456789AB}").write_bytes(
        _sections(s1, struct.pack("<II", 1, 0x7FFFFFF0) + bytes(64)))
    header = MAGIC + bytes(0x18) + struct.pack("<II", 0x40, 0xFFFFFF00) + bytes(0x0C)
    (entries / "{80001237-0000-0000-ABCD-0123456789AB}").write_bytes(_rc4(header) + _rc4(s1 + bytes(8)))
    out = defender_quarantine(str(root))
    assert out["success"] and out["entry_files"] == 4
    errors = {r["entry_file"]: r["error"] for r in out["rows"] if "error" in r}
    assert set(errors) == {"{80001235-0000-0000-ABCD-0123456789AB}", "{80001236-0000-0000-ABCD-0123456789AB}",
                           "{80001237-0000-0000-ABCD-0123456789AB}"}
    assert "do not fit the section" in errors["{80001235-0000-0000-ABCD-0123456789AB}"]
    assert "past the section" in errors["{80001236-0000-0000-ABCD-0123456789AB}"]
    assert "exceed the file" in errors["{80001237-0000-0000-ABCD-0123456789AB}"]
    assert [r["path"] for r in out["rows"] if r.get("type") == "file"] == [ORIGINAL]


def test_a_stream_header_that_does_not_fit_the_file_is_damage_not_a_read(tmp_path):
    root = _quarantine(tmp_path, streams=[_stream(1, "", CONTENT),
                                          struct.pack("<IIQI", 1, 0, 1 << 40, 0)])
    f = defender_quarantine(str(root))["rows"][0]
    assert f["md5"] == hashlib.md5(CONTENT).hexdigest() and "does not fit" in f["damage"]


@pytest.mark.parametrize("name", [
    "{3f2b8c1e-9a4d-4e7b-8c2f-1a2b3c4d5e6f}",             # a random GUID name, other content
    "{00020906-0000-0000-C000-000000000046}",             # a name of the entry shape, other content
])
def test_a_guid_named_file_that_is_no_entry_is_the_wrong_input_kind(tmp_path, name):
    other = tmp_path / "Users" / "jane.doe" / "AppData" / name
    other.parent.mkdir(parents=True)
    other.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600))
    out = defender_quarantine(str(other))
    assert out["success"] is False and out["gate"] == "wrong_input_kind" == out["failure_class"]
    folder = defender_quarantine(str(other.parent))
    assert folder["success"] is False and folder["gate"] == "wrong_input_kind"


def test_a_resources_record_shares_the_magic_and_is_no_entry(tmp_path):
    """A Resources file has the same header magic and a 0x20-byte first
    section: it is refused as the wrong kind, not parsed as an entry."""
    record = tmp_path / "Resources" / "A0" / RID.hex().upper()
    record.parent.mkdir(parents=True)
    record.write_bytes(_sections(bytes(0x20), bytes(0x10)))
    out = defender_quarantine(str(record))
    assert out["success"] is False and out["gate"] == "wrong_input_kind"


def test_an_entry_with_another_value_after_the_four_magic_bytes_is_read(tmp_path):
    """One source names only the first four header bytes magic and the next
    four an undescribed field: another value there is still an entry."""
    raw = bytearray(_entry([_file_resource()]))
    other = b"\x02\x00\x07\x00\x01\x00\x00\x00"
    raw[4:12] = bytes(x ^ p ^ n for x, p, n in zip(raw[4:12], MAGIC[4:12], other))   # same key stream
    out = defender_quarantine(str(_quarantine(tmp_path, entry=bytes(raw))))
    assert out["success"] and out["row_count"] == 1 and out["rows"][0]["md5"] == hashlib.md5(CONTENT).hexdigest()


def test_names_from_the_quarantined_file_never_leave_the_output_folder(tmp_path):
    """The original path and a stream name come from the quarantined file:
    a written name is one component, whatever they hold."""
    hostile = "C:\\Users\\jane.doe\\..\\..\\x"
    rid2 = bytes(range(0xC0, 0xD4))
    root = _quarantine(
        tmp_path, entry=_entry([_file_resource(path=hostile), _file_resource(path="/tmp/../../..", rid=rid2)]),
        streams=[_stream(1, "", CONTENT), _stream(4, ":..\\..\\y:$DATA", ZONE), _stream(4, ":../../y:$DATA", ZONE),
                 _stream(4, ":\x00..:$DATA", ZONE)])
    held = root / "ResourceData" / "C0"
    held.mkdir()
    (held / rid2.hex().upper()).write_bytes(_rc4(_stream(1, "", b"second")))
    out_dir = tmp_path / "analysis" / "q"
    out = defender_quarantine(str(root), output_dir=str(out_dir))
    base = f"{RID.hex().upper()}_x"
    assert sorted(p.name for p in out_dir.iterdir()) == sorted([
        base, f"{base}.y", f"{base}.y.2", f"{base}.stream", f"{rid2.hex().upper()}_file", "quarantine_entries.csv"])
    assert all(p.is_file() for p in out_dir.iterdir())
    assert (out_dir / base).read_bytes() == CONTENT
    assert (out_dir / f"{rid2.hex().upper()}_file").read_bytes() == b"second"
    written = [out["rows"][0]["recovered_to"], out["rows"][1]["recovered_to"],
               *(w.split(" (")[0] for w in out["rows"][0]["written"])]
    assert all(os.path.dirname(w) == str(out_dir) for w in written)
    assert not any((tmp_path / where).exists() for where in ("x", "y", "analysis/x", "analysis/y"))
    assert len(misc._dq_fit("é" * 400, 180).encode("utf-8")) <= 180
    assert misc._dq_safe_name("a/b\\c\x00\x1f.exe", "file") == "c.exe" and misc._dq_safe_name("...", "file") == "file"


def test_an_output_dir_inside_evidence_is_refused(tmp_path):
    root = _quarantine(tmp_path)
    with pytest.raises(ValueError):
        defender_quarantine(str(root), output_dir="/cases/CASE-A/evidence/out")
    assert not (tmp_path / "evidence").exists()


# ── routing: existing channels only ────────────────────────────────────────

def test_an_entry_name_reaches_the_reader_and_a_random_guid_name_does_not():
    from tools.tool_capabilities import EXTERNAL_MODULES, capability_for_tool, readers_by_input_name
    assert "misc.defender_quarantine" in readers_by_input_name(ENTRY)
    assert "misc.defender_quarantine" in readers_by_input_name(
        f"mnt/corp-ws01/fs/ProgramData/Microsoft/Windows Defender/Quarantine/Entries/{ENTRY.lower()}")
    assert "misc.defender_quarantine" not in readers_by_input_name("{3f2b8c1e-9a4d-4e7b-8c2f-1a2b3c4d5e6f}")
    assert "misc.defender_quarantine" not in readers_by_input_name("{3f2b8c1e-9a4d-1e7b-8c2f-1a2b3c4d5e6f}")
    assert EXTERNAL_MODULES["misc.defender_quarantine"] == ("Crypto",)
    assert capability_for_tool("misc.defender_quarantine") == "static_file_triage"


def test_the_reader_is_refused_under_a_handling_stop():
    """It writes copies of quarantined content, and a tool's class is per
    name, so the listing goes with it while a stop stands."""
    from core.handling_stop import tool_class
    assert tool_class("misc_defender_quarantine") == "refused"
