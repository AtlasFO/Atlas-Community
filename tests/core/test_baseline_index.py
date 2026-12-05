"""The system baseline of an image the run reads through its raw form: the
contents index lists its config hives, the baseline copies them (with
their transaction logs) and reads them, and the profile binds the machine's
addresses to the case's label for the image; the reasons an image gives no
profile are stored and printed; an address no source binds is shown with
the names its authentication rows give, never bound in code. Invented
fixtures only (CORP-WS01, CORP-WS02, CORP-DC01, 10.0.0.x, dates in 2031)."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from core import baseline as B
from core import contents_index as ci
from core import own_assets as oa
from tests.core.test_baseline import _csv_text, _row
from tests.core.test_contents_index import (  # noqa: F401
    _MMLS_TWO,
    _body,
    _build,
    _fake_run,
    _image,
    _links,
    _plan,
    case,
)

CFG = "Windows/System32/config"
LEASE = ("1930000000", "1930086400")          # 2031-02-26 .. 2031-02-27


def _hive_rows(prefix: str = "", base: int = 500, logs=("SYSTEM", "SOFTWARE")) -> list[str]:
    rows = [_body(f"{prefix}{CFG}/{h}", f"{base + n}-128-1", 64) for n, h in enumerate(B.HIVES)]
    rows += [_body(f"{prefix}{CFG}/{h}.LOG1", f"{base + 10 + n}-128-1", 16) for n, h in enumerate(logs)]
    return rows


def _profile_rows(name: str, ifaces: dict[str, dict[str, str]]) -> dict[str, list[dict]]:
    sysr = [_row("SYSTEM", "Select", "Current", "1", vtype="RegDword"),
            _row("SYSTEM", "ControlSet001\\Control\\ComputerName\\ComputerName", "ComputerName", name)]
    for guid, values in ifaces.items():
        for k, v in values.items():
            sysr.append(_row("SYSTEM", f"ControlSet001\\services\\Tcpip\\Parameters\\Interfaces\\{{{guid}}}", k, v))
    return {"SYSTEM": sysr, "SOFTWARE": [_row("SOFTWARE", "Microsoft\\Windows NT\\CurrentVersion",
                                               "ProductName", "Windows 10 Pro")]}


def _recmd(by_stem: dict[str, dict[str, list[dict]]], calls: list):
    """RECmd stand-in: the rows of the image whose copy folder the hive is in."""
    def fake(case_dir, hive, out_dir, csv_name, *, nl):
        calls.append(hive)
        rows = next((r for stem, r in by_stem.items() if f"/{stem}/" in hive.replace("\\", "/")), {})
        Path(out_dir).mkdir(parents=True, exist_ok=True)
        (Path(out_dir) / csv_name).write_text(_csv_text(rows.get(Path(hive).name.upper(), [])), encoding="utf-8")
        return {"success": True, "stdout": "ok", "stderr": "", "exit_code": 0}
    return fake


def _icat(calls: list, fail: tuple[str, ...] = ()):
    """run_with_output_file stand-in: writes the copy, records the call as the
    executor does (no tool name: a pre-run call)."""
    def run(cmd, *, output_path, mode="w", timeout=0, **_kw):
        from core.execution_log import log
        ok = not any(output_path.endswith(f) for f in fail)
        if ok:                                           # the listed size (_hive_rows)
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            Path(output_path).write_bytes(b"regf".ljust(16 if ".LOG" in output_path.upper() else 64, b"\0"))
        calls.append(output_path)
        cid = log.record_tool_call(cmd=" ".join(cmd), success=ok, truncated=False, retries=0, exit_code=0 if ok else 1)
        return {"success": ok, "exit_code": 0 if ok else 1, "stderr": "" if ok else "icat: read error",
                "_atlas_call_id": cid}
    return run


def _listed(case, monkeypatch, listings, links=(), mmls=None):
    imgs = [_image(case, n) for n in listings]
    _plan(case, imgs)
    if links:
        _links(case, list(links))
    _build(case, monkeypatch, listings, mmls)
    monkeypatch.setattr(ci, "_readable", lambda root, image: (image, ""))
    return imgs


def _take(case, by_stem, icat_calls=None, fail=()):
    rec: list = []
    icat_calls = [] if icat_calls is None else icat_calls
    with patch.object(B, "_run_recmd", _recmd(by_stem, rec)), patch.object(B, "_rip", lambda h, p: ""), \
            patch("core.executor.run_with_output_file", _icat(icat_calls, fail)):
        out = B.run_baseline(case)
    return out, icat_calls, rec


WS01 = {"corp-ws01": _profile_rows("PC-0731", {"A1": {"IPAddress": "10.0.0.21"},
                                              "B2": {"EnableDHCP": "1", "DhcpIPAddress": "10.0.0.140",
                                                     "LeaseObtainedTime": LEASE[0], "LeaseTerminatesTime": LEASE[1]}})}


# ── S1, S3, C12: a listed image without a mount is profiled under its label ──

def test_a_listed_image_without_a_mount_is_profiled_and_bound_to_its_label(case, monkeypatch):
    (img,) = _listed(case, monkeypatch, {"corp-ws01.raw": _hive_rows()},
                     links=[("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    out, icat, rec = _take(case, WS01)
    assert [t["installation"] for t in out["taken"]] == ["corp-ws01"] and out["errors"] == []
    assert len(icat) == 6 and len(rec) == 4                   # four hives, two logs; four reads
    cfg = case / "analysis" / "extracted" / "corp-ws01" / CFG
    assert (cfg / "SYSTEM").is_file() and (cfg / "SYSTEM.LOG1").is_file() and (cfg / "SOFTWARE.LOG1").is_file()
    (prof,) = B.profiles(case)
    assert prof["source"] == "index" and prof["image"] == img and prof["volume"] == 0
    from core.evidence_links import host_for_image
    assert host_for_image(prof["image"], case) == "CORP-WS01"
    from core.claim_graph import load_graph
    obs = [n for n in load_graph(case)["nodes"].values() if n.get("kind") == "observation"]
    assert obs and {n["host"] for n in obs} == {"CORP-WS01"}
    a = oa.own_assets(case)
    assert oa.lookup(a, "10.0.0.21", "ip")["host"] == "CORP-WS01" and oa.lookup(a, "10.0.0.21")["basis"] == "static"
    assert oa.lookup(a, "10.0.0.140")["basis"].startswith("DHCP lease 2031-02-2")
    alias = oa.lookup(a, "PC-0731", "host")
    assert alias["host"] == "CORP-WS01" and alias["sources"] == ["baseline_name"]
    from core.ir_playbook import _system_hosts
    assert _system_hosts(case) == ["CORP-WS01"]                      # one entry per machine
    from core.recommendations import _is_own
    assert _is_own(a, "PC-0731", "host") and _is_own(a, "10.0.0.140", "ip")
    block = B.prompt_block(case)
    assert "- CORP-WS01: " in block and "10.0.0.21 (static)" in block            # the label heads it
    assert "10.0.0.140 (DHCP lease 2031-02-2" in block and "computer name PC-0731" in block
    # a second pass takes nothing and copies nothing
    out2, icat2, _rec2 = _take(case, WS01)
    assert out2["taken"] == [] and out2["skipped"][0]["why"] == "already profiled" and icat2 == []


def test_only_the_analysts_reads_credit_the_image_and_its_classes(case, monkeypatch):
    """C5: the baseline's copies and reads are intake reads: the image keeps
    "no file inside it was read" and its class states; an analyst's read
    of the image, and of the reused copy, credits as before."""
    _listed(case, monkeypatch, {"corp-ws01.raw": _hive_rows()}, links=[("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _take(case, WS01)
    from core import coverage_ledger as cl
    from core.execution_log import log
    rel = "evidence/disk/corp-ws01.raw"
    assert all(e.get("intake") == B.INTAKE for e in log._entries
               if e.get("type") == "tool_call" and str(e.get("cmd") or "").startswith(("icat", "RECmd")))
    assert cl.images_read(case) == set()

    def read(state):
        return sum(int(v.get("read") or 0) for v in (state.get(rel) or {}).values())
    assert read(ci.read_state_by_class(case, [rel])) == 0
    assert cl.extracted_outputs(case) == []                           # the copies form no open class
    copy = f"analysis/extracted/corp-ws01/{CFG}/SYSTEM"
    cid = log.record_tool_call("<py>:strings_strings_read_text", True, False, 0, 0, stdout_excerpt="x")
    log.annotate_tool_call(cid, args=json.dumps({"file_path": copy}), mcp_tool="strings_strings_read_text")
    assert read(ci.read_state_by_class(case, [rel])) == 1
    cid = log.record_tool_call(f"icat {case / rel} 500-128-1", True, False, 0, 0, stdout_excerpt="x")
    log.annotate_tool_call(cid, args=json.dumps({"image_path": rel, "inode": "500-128-1"}), mcp_tool="tsk_icat")
    assert cl.images_read(case) == {rel}


# ── C3: a reused hive copy needs its logs beside it ──────────────────────────

def test_a_registered_copy_is_reused_only_with_its_logs_in_the_same_folder(case, monkeypatch):
    _listed(case, monkeypatch, {"corp-ws01.raw": _hive_rows()})
    rows = {Path(r["path"]).name: r for r in ci.entries_matching(case, "evidence/disk/corp-ws01.raw", f"{CFG}/*")}
    other = case / "analysis" / "extracted" / "batch-1"
    other.mkdir(parents=True)
    for name in ("SYSTEM", "SOFTWARE", "SYSTEM.LOG1"):
        (other / name).write_bytes(b"regf-earlier-" + name.encode())
        ci.record_copy(case, str(other / name), rows[name]["entry_id"], None, (other / name).stat().st_size)
    for name in ("SYSTEM", "SOFTWARE", "SYSTEM.LOG1"):                  # listed sizes follow the copies
        rows[name]["size"] = (other / name).stat().st_size
    con = ci._connect(case)
    for name in ("SYSTEM", "SOFTWARE", "SYSTEM.LOG1"):
        con.execute("UPDATE entries SET size = ? WHERE id = ?", (rows[name]["size"], rows[name]["entry_id"]))
    con.commit()
    con.close()
    _out, icat, _rec = _take(case, {"batch-1": WS01["corp-ws01"], "corp-ws01": WS01["corp-ws01"]})
    (prof,) = B.profiles(case)
    assert prof["hives"]["SYSTEM"] == str(other / "SYSTEM")            # its one log is beside it
    assert prof["hives"]["SOFTWARE"].startswith(str(case / "analysis" / "extracted" / "corp-ws01"))
    assert any(p.endswith("corp-ws01/" + CFG + "/SOFTWARE.LOG1") for p in icat)   # copied anew with its log
    assert not any(p.endswith("/SYSTEM") for p in icat)


# ── C4: one installation per (image, volume, config folder) ──────────────────

def test_windows_old_and_a_second_volume_are_installations_of_their_own(case, monkeypatch):
    listing = _hive_rows() + _hive_rows("Windows.old/", base=600)
    _listed(case, monkeypatch, {"corp-ws01.raw": listing}, mmls={"corp-ws01.raw": _MMLS_TWO})
    found = B.find_installations(case)
    assert found == []                                             # nothing copied yet: nothing to read
    _take(case, WS01)
    stems = sorted(p["installation"] for p in B.profiles(case))
    assert stems == ["corp-ws01@1026048", "corp-ws01@1026048-previous", "corp-ws01@2048", "corp-ws01@2048-previous"]
    assert all(p["previous"] == p["installation"].endswith("-previous") for p in B.profiles(case))
    roots = {p["installation"]: p["root"] for p in B.profiles(case)}
    assert roots["corp-ws01@2048-previous"] == "evidence/disk/corp-ws01.raw@2048::Windows.old"
    assert roots["corp-ws01@2048"] == "evidence/disk/corp-ws01.raw@2048::/"


def test_an_image_both_mounted_and_listed_gives_one_installation(case, monkeypatch, tmp_path):
    (img,) = _listed(case, monkeypatch, {"corp-ws01.raw": _hive_rows()})
    mnt = case / "mnt" / "corp-ws01" / "fs"
    (mnt / CFG).mkdir(parents=True)
    for h in B.HIVES:
        (mnt / CFG / h).write_bytes(b"regf")
    vols = [{"stem": "corp-ws01", "path": img, "mount_point": str(mnt), "rel": "mnt/corp-ws01/fs"}]
    with patch("core.mount_plan.mounted_volumes", lambda root: vols), \
            patch("core.mount_plan.live_mounted_volume", lambda root, entry: None):
        found = B.find_installations(case, copy=True)
    assert [(i["source"], i["stem"]) for i in found] == [("mount", "corp-ws01")]


# ── S4: why an image gives no profile, where the readers print it ────────────

def test_the_reason_an_image_gives_no_profile_is_printed_everywhere(case, monkeypatch):
    imgs = _listed(case, monkeypatch, {"corp-ws01.raw": _hive_rows(), "corp-dc01.raw": [_body("etc/hostname")]},
                   links=[("CORP-WS01", "evidence/disk/corp-ws01.raw"), ("CORP-DC01", "evidence/disk/corp-dc01.raw")])
    _out, _icat_calls, _rec = _take(case, WS01, fail=(f"{CFG}/SYSTEM",))
    assert B.profiles(case) == []
    ws = B.status_line(case, stem="corp-ws01", image=imgs[0])
    assert ws.startswith("baseline: not taken (the copy of Windows/System32/config/SYSTEM failed: icat: read error")
    dc = B.status_line(case, stem="corp-dc01", image=imgs[1])
    assert dc == "baseline: not taken (no Windows/System32/config folder with a SYSTEM hive in its listing)"
    block = B.prompt_block(case)
    # an image without a Windows installation is no gap: one line for all of them
    assert ("- no Windows installation, nothing for this baseline to read (not a gap): "
            "CORP-DC01 (evidence/disk/corp-dc01.raw)\n") in block and "corp-dc01.raw): not taken" not in block
    assert "- CORP-WS01 (evidence/disk/corp-ws01.raw): not taken: the copy of" in block
    from tools import dair
    vols = [{"stem": "corp-dc01", "path": imgs[1], "basename": "corp-dc01.raw", "device": "/dev/null",
             "device_rel": "mnt/corp-dc01/raw", "mount_point": "", "rel": ""}]
    with patch.object(dair, "_case_root", lambda: str(case)), patch("core.mount_plan.mounted_volumes", lambda root: vols):
        text = dair._mounted_volumes_block()
    assert "no filesystem mount" in text and "baseline: not taken (no Windows/System32/config folder" in text
    from core.ioc_catalog import _baseline_basis
    basis = _baseline_basis(case, oa.own_assets(case))
    assert basis.startswith("; no system baseline: evidence/disk/") and "(and 1 more image not taken)" in basis


# ── C6, C7: the basis and the conflict live on the binding ────────────────────

def _profile(case, name, inst, ifaces, image=""):
    folder = case / "analysis" / "baseline"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{inst}.json").write_text(json.dumps({"installation": inst, "image": image,
                                                     "identity": {"computer_name": name},
                                                     "interfaces": ifaces}), encoding="utf-8")


def _claims(case, *statements, host=""):
    graph = {"nodes": {f"C{i:04d}": {"id": f"C{i:04d}", "kind": "claim", "status": "new", "confidence": "LIKELY",
                                     "statement": s, "host": host} for i, s in enumerate(statements, start=1)},
             "edges": []}
    (case / ".atlas").mkdir(parents=True, exist_ok=True)
    (case / ".atlas" / "claim_graph.json").write_text(json.dumps(graph), encoding="utf-8")


def test_one_address_two_profiles_state_binds_to_none_and_a_cell_gives_each_address(tmp_path):
    case = tmp_path / "case"
    _profile(case, "CORP-WS01", "ws01", [{"IPAddress": "10.0.0.21 10.0.0.22"}])
    _profile(case, "CORP-WS02", "ws02", [{"IPAddress": "10.0.0.22"}])
    a = oa.own_assets(case)
    assert oa.lookup(a, "10.0.0.21")["host"] == "CORP-WS01"
    both = oa.lookup(a, "10.0.0.22")
    assert both["host"] == "" and [b["host"] for b in both["bindings"]] == ["CORP-WS01", "CORP-WS02"]
    assert oa.binding_text(both) == ("no single host (stated for CORP-WS01 (static, the system baseline), "
                                     "CORP-WS02 (static, the system baseline))")


def test_a_hive_binding_stands_against_an_apposition_and_the_note_names_the_other_host(tmp_path):
    from tools.misc import _address_host_note
    case = tmp_path / "case"
    _profile(case, "CORP-WS01", "ws01", [{"EnableDHCP": "1", "DhcpIPAddress": "10.0.0.21",
                                          "LeaseObtainedTime": "2031-02-26 08:00:00 UTC",
                                          "LeaseTerminatesTime": "2031-02-27 08:00:00 UTC"}])
    _claims(case, "CORP-WS02 (10.0.0.21) opened a session to CORP-DC01.", host="CORP-WS02")
    a = oa.own_assets(case)
    hit = oa.lookup(a, "10.0.0.21")
    assert hit["host"] == "CORP-WS01" and [b["host"] for b in hit["bindings"]] == ["CORP-WS01", "CORP-WS02"]
    lease = "DHCP lease 2031-02-26 08:00:00 UTC to 2031-02-27 08:00:00 UTC"
    note = _address_host_note(description="Logon from 10.0.0.21 to CORP-DC01 by CORP-WS02.", host="CORP-DC01",
                              case_dir=case)
    assert note == (f"10.0.0.21 is an own address bound to CORP-WS01 ({lease}); also stated for CORP-WS02 "
                    "(a recorded claim); the statement names CORP-WS02, which another source also states for it.")
    plain = _address_host_note(description="A network logon from 10.0.0.21 reached CORP-DC01.", host="CORP-DC01",
                               case_dir=case)
    assert plain.endswith("the statement names none of that host's names (CORP-WS01).") and lease in plain
    assert _address_host_note(description="CORP-WS01 logged on from 10.0.0.21.", host="", case_dir=case) == ""
    assert _address_host_note(description="Traffic from 10.0.0.99.", host="", case_dir=case) == ""


def test_the_re_side_note_and_the_catalog_carry_the_binding(tmp_path):
    from core import indicators as I
    from tests.core.test_indicators import _case, _log
    d = _case(tmp_path, nodes=[{"host": "CORP-DC01", "statement": "Logons from 10.0.0.21 reached CORP-DC01."}])
    _profile(d, "CORP-WS01", "ws01", [{"IPAddress": "10.0.0.21"}])
    lg, ids = _log(tmp_path, "logon from 10.0.0.21")
    with patch("core.execution_log.log", lg):
        out = I.validate([{"type": "ip", "value": "10.0.0.21", "side": "attacker"}],
                         call_ids=ids, case_dir=d, frame="incident")
    (row,) = out["resided"]
    assert row["note"] == "stated attacker, matches own asset CORP-WS01 (static)"
    from core.ioc_catalog import build_catalog
    cat = build_catalog(d)
    assert "10.0.0.21" not in {r["value"] for r in cat["iocs"]}
    assert cat["own_asset_basis"].endswith(", system baseline")


# ── S5: the names an address's authentication rows give ──────────────────────

AUTH_HEAD = "TimeCreated,EventId,Computer,RemoteHost,PayloadData1\n"


def _auth(path: Path, rows: list[tuple[str, str, str, str]], computer="CORP-DC01.corp.example.com"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(AUTH_HEAD + "".join(f'{t},{eid},{computer},{rh},"{p1}"\n' for t, eid, rh, p1 in rows),
                    encoding="utf-8")


def test_the_names_beside_an_address_are_candidates_with_the_logging_host_marked(tmp_path):
    from core.auth_tabular import address_names
    t = tmp_path / "Security.csv"
    _auth(t, [("2031-03-01 08:00:00", "4624", "- (10.0.0.12)", "Target: CORP\\CORP-WS02$"),
              ("2031-03-01 09:00:00", "4624", "- (10.0.0.12)", "Target: CORP\\CORP-WS02$"),
              ("2031-03-01 09:30:00", "4624", "CORP-WS03 (10.0.0.13)", "Target: CORP\\CORP-WS04$"),
              ("2031-03-01 10:00:00", "4624", "- (10.0.0.14)", "Target: CORP\\CORP-DC01$"),
              ("2031-03-01 10:00:00", "4688", "- (10.0.0.12)", "Target: CORP\\CORP-WS09$"),
              ("2031-03-01 11:00:00", "4624", "- (10.0.0.120)", "Target: CORP\\CORP-WS09$")])
    got = address_names(t, ["10.0.0.12", "10.0.0.13", "10.0.0.14", "10.0.0.15"])
    assert set(got) == {"10.0.0.12", "10.0.0.13", "10.0.0.14"}
    (one,) = got["10.0.0.12"]["names"]
    assert one["name"] == "CORP\\CORP-WS02$" and one["rows"] == 2 and one["first"] == "2031-03-01 08:00:00"
    assert [n["name"] for n in got["10.0.0.13"]["names"]] == ["CORP-WS03", "CORP\\CORP-WS04$"]
    assert got["10.0.0.14"]["names"][0]["logging_host"] is True              # the row's own Computer column
    noc = tmp_path / "nocol" / "Security.csv"
    noc.parent.mkdir()
    noc.write_text("TimeCreated,EventId,RemoteHost,PayloadData1\n"
                   '2031-03-01 10:00:00,4624,- (10.0.0.14),"Target: CORP\\CORP-DC01$"\n', encoding="utf-8")
    assert address_names(noc, ["10.0.0.14"], table_host="CORP-DC01")["10.0.0.14"]["names"][0]["logging_host"] is True
    assert oa.own_assets(tmp_path)["values"] == {}                            # candidates never bind


def test_the_count_line_carries_the_bound_host_or_the_candidates(tmp_path):
    from core.ioc_pivots import count_lines
    from tools.tabular import count_indicators
    case = tmp_path / "case"
    _auth(case / "exports" / "CORP-DC01" / "Security.csv",
          [("2031-03-01 08:00:00", "4624", "- (10.0.0.12)", "Target: CORP\\CORP-WS02$"),
           ("2031-03-01 08:05:00", "4624", "- (10.0.0.21)", "Target: CORP\\CORP-WS01$"),
           ("2031-03-01 08:10:00", "4624", "- (10.0.0.30)", "Target: CORP\\CORP-DC01$"),
           ("2031-03-01 08:20:00", "4624", "- (203.0.113.7)", "Target: CORP\\CORP-WS05$")])
    _profile(case, "CORP-WS01", "ws01", [{"IPAddress": "10.0.0.21"}])
    tables = ["exports/CORP-DC01/Security.csv"]
    res = count_indicators(str(case), ["ip:10.0.0.12", "ip:10.0.0.21", "ip:10.0.0.30", "ip:203.0.113.7"], tables)
    # private by core.indicators.is_private_ip (a documentation range is not) and unbound only
    assert set(res["names"]) == {"ip:10.0.0.12", "ip:10.0.0.30"} and res["counts"]["ip:203.0.113.7"]
    lines = "\n".join(count_lines(str(case), res["counts"], sources=tables, names=res["names"]))
    assert "10.0.0.21: 1 rows exports/CORP-DC01/Security.csv" in lines and "own address, bound to CORP-WS01 (static)" in lines
    assert ("no host bound, names in its authentication rows (candidates, not a binding): CORP\\CORP-WS02$ "
            "(account of computer-account form, PayloadData1, 1 rows 2031-03-01 08:00)") in lines
    assert "CORP\\CORP-DC01$ (account of computer-account form, PayloadData1, 1 rows 2031-03-01 08:10; " \
           "the logging host's own name)" in lines


# ── S6(b, c): the standing line and the Evidence Gaps line ───────────────────

def test_an_unbound_cited_address_gives_the_line_and_the_gap_until_a_grounded_disposition(case, monkeypatch):
    _listed(case, monkeypatch, {"corp-ws02.raw": [_body("etc/hostname")]},
            links=[("CORP-WS02", "evidence/disk/corp-ws02.raw"), ("CORP-DC01", "evidence/disk/corp-dc01.raw")])
    _take(case, {})
    from core import ioc_pivots as P
    names = {"exports/CORP-DC01/Security.csv": {"rows": 3, "names": [
        {"name": "CORP\\CORP-WS02$", "cell": "PayloadData1", "rows": 3, "first": "2031-03-01 08:00:00",
         "last": "2031-03-01 09:00:00", "logging_host": False},
        {"name": "CORP\\CORP-DC01$", "cell": "PayloadData1", "rows": 1, "first": "", "last": "",
         "logging_host": True}]}}
    P.record_counts(case, {"ip:10.0.0.12": {"exports/CORP-DC01/Security.csv": {"full": 3, "name": 0}}},
                    {"ip:10.0.0.12": names})
    _claims(case, "Network logons from 10.0.0.12 reached CORP-DC01 at 2031-03-01 08:00.")
    (row,) = P.unbound_addresses(case, entries=[])
    assert row["cited_by"] == ["C0001"] and row["candidates"][0]["case_host"] == "CORP-WS02"
    (line,) = P.address_host_lines(case, entries=[])
    assert line.startswith("[address host] 10.0.0.12 (cited by C0001) is bound to no host; its authentication rows "
                           "name CORP\\CORP-WS02$ = case host CORP-WS02, no baseline profile (no Windows/System32")
    assert "CORP-DC01$ =" not in line                                       # the logging host is no candidate
    # the line names the open binding and what ends it, never what to read
    assert line.endswith("). A binding, or a disposition that names the address and cites a call whose rows "
                         "show it, ends this line.")
    assert "hive" not in line.split("no baseline profile (")[0] and "Tcpip" not in line
    (gap,) = P.address_gap_lines(case, "en", entries=[])
    assert gap.startswith("- Internal addresses bound to no host (1): `10.0.0.12` (its authentication rows name "
                          "CORP\\CORP-WS02$ [case host CORP-WS02, no baseline profile: no Windows")
    assert "CORP\\CORP-DC01$ [the logging host's own name]" in gap
    assert P.address_gap_lines(case, "de", entries=[])[0].startswith("- Interne Adressen ohne zugeordneten Host (1)")
    # A finding naming the address cites it and never rules it out.
    finding = [{"type": "finding", "call_id": 8, "description": "Logons from 10.0.0.12 reached CORP-DC01."}]
    (row,) = P.unbound_addresses(case, entries=finding)
    assert row["cited_by"] == ["C0001"] and "ruled_by" not in row and len(P.address_host_lines(case, entries=finding)) == 1
    shown = {"type": "tool_call", "call_id": 5, "success": True, "cmd": "",
             "stdout_excerpt": "2031-03-01 08:00:00 4624 logon from 10.0.0.12 account CORP\\CORP-WS02$"}
    said = "10.0.0.12 could not be bound: the hives of CORP-WS02 are not in the image."
    blind = [shown, {"type": "investigation_narration", "kind": "disposition", "call_id": 9, "content": said}]
    from core.execution_log import is_disposition
    assert is_disposition(blind[1])
    # A disposition citing no call that showed the address rules on nothing.
    assert len(P.address_host_lines(case, entries=blind)) == 1 and P.address_gap_lines(case, entries=blind) == [gap]
    ruling = [shown, dict(blind[1], input_call_ids=[5])]
    # One citing the call whose rows show it ends the line; a claim still
    # cites the address, so Evidence Gaps keeps it with the ruling's clause.
    assert P.address_host_lines(case, entries=ruling) == []
    left = ["- Internal addresses bound to no host (1): `10.0.0.12` left by disposition call 9: "
            f"{said} (cited by C0001)."]
    assert P.address_gap_lines(case, entries=ruling) == left
    assert P.address_gap_lines(case, "de", entries=ruling)[0].endswith(
        f"`10.0.0.12` per Disposition (Aufruf 9) ausgeschlossen: {said} (zitiert von C0001).")
    # without entries the case's own trace is read (the live log only when it is this case's)
    asked = []
    monkeypatch.setattr("core.execution_log.trace_entries", lambda c: asked.append(Path(c)) or ruling)
    assert P.address_gap_lines(case) == left and asked == [Path(case)]
    monkeypatch.setattr("core.execution_log.trace_entries", lambda c: None)
    assert P.address_gap_lines(case) == [gap]
    # An address no current claim cites leaves both on the grounded ruling.
    _claims(case, "Network logons reached CORP-DC01 at 2031-03-01 08:00.")
    assert P.address_host_lines(case, entries=ruling) == [] and P.address_gap_lines(case, entries=ruling) == []
    assert len(P.address_gap_lines(case, entries=blind)) == 1
    # A claim whose typed indicator rows hold the address cites it as its statement would.
    graph = json.loads((case / ".atlas" / "claim_graph.json").read_text(encoding="utf-8"))
    graph["nodes"]["C0001"]["indicators"] = [{"type": "ip", "value": "10.0.0.12", "side": "attacker"}]
    (case / ".atlas" / "claim_graph.json").write_text(json.dumps(graph), encoding="utf-8")
    assert [r["cited_by"] for r in P.unbound_addresses(case, entries=ruling)] == [["C0001"]]
    _profile(case, "CORP-WS02", "corp-ws02", [{"IPAddress": "10.0.0.12"}])           # a binding ends both too
    assert P.unbound_addresses(case, entries=[]) == [] and P.address_gap_lines(case, entries=[]) == []


# ── a machine's other names are its label; only a volume's own installation stands ─

def _linked_profile(case, label, name, inst, ifaces):
    img = case / "evidence" / "disk" / f"{inst}.raw"
    img.parent.mkdir(parents=True, exist_ok=True)
    img.write_bytes(b"\0" * 512)
    links = case / ".atlas" / "evidence_links.json"
    links.parent.mkdir(parents=True, exist_ok=True)
    entries = json.loads(links.read_text(encoding="utf-8"))["entries"] if links.is_file() else []
    links.write_text(json.dumps({"entries": entries + [{"label": label, "kind": "disk",
                                                         "path": f"evidence/disk/{inst}.raw"}]}), encoding="utf-8")
    _profile(case, name, inst, ifaces, image=str(img))


def test_a_statement_naming_the_computer_name_is_a_statement_about_its_label(tmp_path):
    from tools.misc import _address_host_note
    case = tmp_path / "case"
    _linked_profile(case, "CORP-WS02", "PC-0731", "corp-ws02", [{"IPAddress": "10.0.0.140"}])
    # the claim host is read before the baseline: the order of the sources decides nothing
    _claims(case, "A session from 10.0.0.140 (PC-0731) reached CORP-DC01.", host="PC-0731")
    a = oa.own_assets(case)
    hit = oa.lookup(a, "10.0.0.140")
    assert hit["host"] == "CORP-WS02" and {b["host"] for b in hit["bindings"]} == {"CORP-WS02"}
    assert oa.binding_text(hit) == "CORP-WS02 (static)" and oa.bound_hosts(hit) == ["CORP-WS02"]
    assert oa.lookup(a, "PC-0731", "host")["host"] == "CORP-WS02"
    assert _address_host_note(description="A session from PC-0731 (10.0.0.140) reached CORP-DC01.", host="CORP-DC01",
                              case_dir=case) == ""


def test_a_name_two_labels_carry_or_a_label_of_its_own_stands_for_itself(tmp_path):
    case = tmp_path / "case"
    _linked_profile(case, "CORP-WS02", "PC-0731", "corp-ws02", [{"IPAddress": "10.0.0.140"}])
    _linked_profile(case, "CORP-WS03", "PC-0731", "corp-ws03", [{"IPAddress": "10.0.0.141"}])   # a cloned machine
    _linked_profile(case, "CORP-WS04", "CORP-WS02", "corp-ws04", [{"IPAddress": "10.0.0.142"}])  # named as a label
    _claims(case, "A session from 10.0.0.150 (PC-0731) and one from 10.0.0.151 (CORP-WS02) reached CORP-DC01.")
    a = oa.own_assets(case)
    assert oa.lookup(a, "PC-0731", "host")["host"] == "PC-0731"
    assert oa.lookup(a, "10.0.0.150")["host"] == "PC-0731"                  # never one of the two machines
    assert oa.lookup(a, "CORP-WS02", "host")["host"] == "CORP-WS02" and oa.lookup(a, "10.0.0.151")["host"] == "CORP-WS02"


def test_an_evidence_links_alias_binds_to_its_target(tmp_path):
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS02", "kind": "disk", "path": "evidence/disk/corp-ws02.raw"},
        {"label": "ws02.corp.example.com", "kind": "alias", "alias_of": "CORP-WS02"}]}), encoding="utf-8")
    _claims(case, "The address of ws02.corp.example.com is 10.0.0.140.")
    a = oa.own_assets(case)
    assert oa.lookup(a, "10.0.0.140")["host"] == "CORP-WS02"
    assert oa.lookup(a, "ws02.corp.example.com", "host")["host"] == "CORP-WS02"


def test_only_the_installations_of_the_volume_itself_are_taken(case, monkeypatch, tmp_path):
    img = "evidence/disk/corp-ws01.raw"
    nested = _hive_rows("Users/jane.doe/Desktop/triage/CORP-WS09/", base=700) + _hive_rows("Backup/", base=800)
    _listed(case, monkeypatch, {"corp-ws01.raw": _hive_rows() + _hive_rows("Windows.old/", base=600) + nested,
                                "corp-ws02.raw": nested,                    # no installation of its own
                                "corp-ws03.raw": _hive_rows("C/") + _hive_rows("C/Windows.old/", base=600)
                                + _hive_rows("C/Users/jane.doe/copy/", base=700)})
    assert B._index_config_dirs(case, img) == [(0, f"Windows.old/{CFG}", True), (0, CFG, False)]
    # under one folder only on a volume without an installation at its root (a collection's volume folder)
    assert B._index_config_dirs(case, "evidence/disk/corp-ws02.raw") == [(0, f"Backup/{CFG}", False)]
    assert B._index_config_dirs(case, "evidence/disk/corp-ws03.raw") == [(0, f"C/Windows.old/{CFG}", True),
                                                                        (0, f"C/{CFG}", False)]
    # the mount route takes the same installations
    mnt = tmp_path / "mnt" / "fs"
    for sub in ("", "Windows.old/", "Backup/", "Users/jane.doe/triage/"):
        (mnt / sub / CFG).mkdir(parents=True)
        (mnt / sub / CFG / "SYSTEM").write_bytes(b"regf")
    vols = [{"stem": "corp-ws09", "path": "", "mount_point": str(mnt), "rel": "mnt/fs"}]
    with patch("core.mount_plan.mounted_volumes", lambda root: vols), \
            patch.object(B, "_index_installations", lambda *a, **k: []):
        found = B.find_installations(case)
    assert sorted(i["stem"] for i in found if i["source"] == "mount") == ["corp-ws09", "corp-ws09-previous"]


def test_a_folder_copy_on_another_volume_of_an_installed_image_is_no_installation(case, monkeypatch, tmp_path):
    """The depth is the image's: a data volume's OldPC/Windows (a migration
    copy of another machine) beside the first volume's own installation is
    a file set, listed or mounted; without an installation of its own the
    folder stands (a collection's volume folder)."""
    (img,) = [_image(case, "corp-ws01.raw")]
    _plan(case, [img])
    per_volume = {"2048": _hive_rows(), "1026048": _hive_rows("OldPC/", base=700)}
    mmls = _fake_run({}, {"corp-ws01.raw": _MMLS_TWO})
    monkeypatch.setattr(ci, "_run", lambda cmd, timeout: _fake_run({"corp-ws01.raw": per_volume[
        cmd[cmd.index("-o") + 1]]})(cmd, timeout) if cmd[0] == "fls" else mmls(cmd, timeout))
    ci.build(case)
    monkeypatch.setattr(ci, "_readable", lambda root, image: (image, ""))
    rel = "evidence/disk/corp-ws01.raw"
    assert B._index_config_dirs(case, rel) == [(2048, CFG, False)]
    # the mount route: the data volume mounted, the image's listing names its installation
    data = tmp_path / "mnt" / "data"
    (data / "OldPC" / CFG).mkdir(parents=True)
    (data / "OldPC" / CFG / "SYSTEM").write_bytes(b"regf")
    root_vol = tmp_path / "mnt" / "c"
    (root_vol / CFG).mkdir(parents=True)
    (root_vol / CFG / "SYSTEM").write_bytes(b"regf")

    def mount(vols):
        with patch("core.mount_plan.mounted_volumes", lambda root: vols), \
                patch.object(B, "_index_installations", lambda *a, **k: []):
            return sorted(i["config_dir"] for i in B.find_installations(case) if i["source"] == "mount")
    assert mount([{"stem": "corp-ws01", "path": img, "mount_point": str(data)}]) == []
    # two mounted volumes of one image decide together
    assert mount([{"stem": "w", "path": "/x/w.raw", "mount_point": str(data)},
                  {"stem": "w", "path": "/x/w.raw", "mount_point": str(root_vol)}]) == [str(root_vol / CFG)]
    assert mount([{"stem": "w", "path": "/x/w.raw", "mount_point": str(data)}]) == [str(data / "OldPC" / CFG)]


def test_a_previous_installations_address_says_so_in_its_basis(case):
    (case / "analysis" / "baseline").mkdir(parents=True)
    for stem, prev, ip in (("corp-ws01", False, "10.0.0.21"), ("corp-ws01-previous", True, "10.0.0.31")):
        (case / "analysis" / "baseline" / f"{stem}.json").write_text(json.dumps(
            {"installation": stem, "previous": prev, "identity": {"computer_name": "CORP-WS01"},
             "interfaces": [{"IPAddress": ip}]}), encoding="utf-8")
    a = oa.own_assets(case)
    assert oa.lookup(a, "10.0.0.21")["basis"] == "static"
    assert oa.lookup(a, "10.0.0.31")["basis"] == "static, previous installation"


def test_a_deleted_hive_is_no_installation_and_a_deleted_log_no_log(case, monkeypatch):
    gone = [_body(f"{CFG}/{h} (deleted)", f"{500 + n}-128-1", 64) for n, h in enumerate(B.HIVES)]
    live = _hive_rows(logs=()) + [_body(f"{CFG}/SYSTEM.LOG1 (deleted)", "510-128-1", 16)]
    _listed(case, monkeypatch, {"corp-ws01.raw": gone, "corp-ws02.raw": live})
    assert B._index_config_dirs(case, "evidence/disk/corp-ws01.raw") == []
    out, icat, _rec = _take(case, {"corp-ws02": WS01["corp-ws01"]})
    assert sorted(Path(c).name for c in icat) == sorted(B.HIVES)             # four hives of corp-ws02, no log
    assert all("/corp-ws02/" in c for c in icat) and [t["installation"] for t in out["taken"]] == ["corp-ws02"]
    assert B.status_line(case, stem="corp-ws01", image=str(case / "evidence/disk/corp-ws01.raw")) == \
        "baseline: not taken (no Windows/System32/config folder with a SYSTEM hive in its listing)"


def test_a_copy_that_would_cross_the_disk_floor_is_a_stored_reason(case, monkeypatch):
    (img,) = _listed(case, monkeypatch, {"corp-ws01.raw": _hive_rows()})
    monkeypatch.setattr("core.diskguard.check", lambda path=None: {
        "ok": True, "path": str(path), "free_bytes": 1050, "total_bytes": 10 ** 6, "required_bytes": 1000,
        "required_mb": 0.0, "free_mb": 0.0})                               # a hive of 64 bytes crosses it
    _out, icat, _rec = _take(case, WS01)
    assert icat == [] and B.profiles(case) == []
    assert "would leave less than the 0.0 MB floor" in B.status_line(case, stem="corp-ws01", image=img)


def test_a_static_value_of_an_adapter_set_to_dhcp_says_so():
    got = B.interface_addresses({"EnableDHCP": "1", "IPAddress": "10.0.0.9", "DhcpIPAddress": "10.0.0.140",
                                 "LeaseObtainedTime": "2031-02-26 08:00:00 UTC",
                                 "LeaseTerminatesTime": "2031-02-27 08:00:00 UTC"})
    assert got == [("10.0.0.140", "DHCP lease 2031-02-26 08:00:00 UTC to 2031-02-27 08:00:00 UTC"),
                   ("10.0.0.9", "static value, adapter set to DHCP")]
    assert B.interface_addresses({"IPAddress": "10.0.0.9"}) == [("10.0.0.9", "static")]


def test_an_adapter_gives_its_networks_by_the_mask_at_each_address():
    got = B.interface_networks({"EnableDHCP": "1", "IPAddress": "10.0.0.9", "SubnetMask": "255.255.255.0",
                                "DhcpIPAddress": "10.20.0.140", "DhcpSubnetMask": "255.255.0.0"})
    assert got == [("10.0.0.0/24", "10.0.0.9", "static value, adapter set to DHCP"),
                   ("10.20.0.0/16", "10.20.0.140", "DHCP lease ? to ?")]
    # two addresses, two masks: paired by position
    assert [n for n, _a, _b in B.interface_networks({"IPAddress": "10.0.0.9 10.1.0.9",
                                                     "SubnetMask": "255.255.255.0 255.255.0.0"})] == [
        "10.0.0.0/24", "10.1.0.0/16"]
    # a count mismatch or a mask no network has: nothing for that adapter
    assert B.interface_networks({"IPAddress": "10.0.0.9 10.1.0.9", "SubnetMask": "255.255.255.0"}) == []
    assert B.interface_networks({"IPAddress": "10.0.0.9", "SubnetMask": "255.0.255.0"}) == []
    assert B.interface_networks({"IPAddress": "10.0.0.9"}) == []
    # a host or point-to-point network and a link-local one name no site
    assert B.interface_networks({"IPAddress": "10.0.0.9", "SubnetMask": "255.255.255.255"}) == []
    assert B.interface_networks({"IPAddress": "10.0.0.9", "SubnetMask": "255.255.255.254"}) == []
    assert B.interface_networks({"IPAddress": "169.254.7.1", "SubnetMask": "255.255.0.0"}) == []


def test_a_case_without_a_windows_installation_has_no_block(case, monkeypatch):
    _listed(case, monkeypatch, {"corp-srv01.raw": [_body("etc/hostname")], "corp-srv02.raw": [_body("etc/hostname")]})
    _take(case, {})
    assert B.prompt_block(case) == ""


def test_a_doubled_quote_or_a_field_over_lines_never_shifts_the_endpoint_cell(tmp_path):
    from core.auth_tabular import address_names
    from core.input_kind import csv_dialect
    t = tmp_path / "Security.csv"
    head = "TimeCreated,EventId,Computer,PayloadData3,RemoteHost,TargetUserName\r\n"
    t.write_text(head
                 + '2031-03-01 08:00:00,4624,CORP-DC01,"cmd ""a, b"" /x",- (10.0.0.12),CORP\\CORP-WS02$\r\n'
                 + '2031-03-01 08:01:00,4624,CORP-DC01,"first line\nsecond, with ""q""",- (10.0.0.12),CORP\\CORP-WS02$\r\n'
                 + '2031-03-01 08:02:00,4624,CORP-DC01,a 5" disk,- (10.0.0.12),jane.doe\r\n'       # a stray quote
                 + '2031-03-01 08:03:00,4624,CORP-DC01,plain,- (10.0.0.12),CORP\\CORP-WS02$\r\n', encoding="utf-8",
                 newline="")
    got = address_names(t, ["10.0.0.12"])["10.0.0.12"]
    assert got["rows"] == 4 and [(n["name"], n["rows"]) for n in got["names"]] == [("CORP\\CORP-WS02$", 3)]
    # the dialect of a sample without a doubled quote still reads one as one quote
    assert csv_dialect(head + "2031-03-01 08:03:00,4624,CORP-DC01,plain,x,y\r\n").doublequote is True


# ── C10: the block on a thirty-host estate stays inside the prompt's tier cap ─

def test_the_block_of_a_thirty_host_estate_is_compacted_without_losing_a_host_or_an_address(tmp_path):
    case = tmp_path / "case"
    base = {"os": {"product_name": "Windows 10 Enterprise", "current_version": "6.3", "current_build": "19045",
                   "install_date": "2031-01-05 09:00:00 UTC", "install_date_note": "install of this build; on "
                   "Windows 10 and later the last feature update", "registered_owner": "IT", "csd_version": "",
                   "edition_id": "Enterprise"},
            "time": {"zone": "W. Europe Standard Time", "bias": "-60", "standard_bias": "0", "daylight_bias": "-60",
                     "active_time_bias": "-60", "zone_source": "TimeZoneKeyName"},
            "power": {"last_shutdown": ""}, "usb": [], "previous": False}
    accounts = [{"name": n, "rid": r} for n, r in (("Administrator", 500), ("Guest", 501), ("DefaultAccount", 503),
                                                    ("WDAGUtilityAccount", 504), ("svc-desk", 1001))]
    folder = case / "analysis" / "baseline"
    folder.mkdir(parents=True)
    for n in range(30):
        prof = {**base, "installation": f"corp-ws{n:02d}", "image": "",
                "identity": {"computer_name": f"CORP-WS{n:02d}", "domain": "CORP", "domain_sid": "S-1-5-21-1-2-3"},
                "accounts": accounts, "observations": [f"O{n * 20 + k:04d}" for k in range(16)],
                "interfaces": [{"IPAddress": f"10.0.0.{n + 10}"},
                               {"EnableDHCP": "1", "DhcpIPAddress": f"10.0.1.{n + 10}",
                                "LeaseObtainedTime": "2031-02-26 08:00:00 UTC",
                                "LeaseTerminatesTime": "2031-03-05 08:00:00 UTC"}]}
        (folder / f"corp-ws{n:02d}.json").write_text(json.dumps(prof), encoding="utf-8")
    block = B.prompt_block(case)
    assert len(block.encode()) <= B.BLOCK_BYTES
    for n in range(30):
        assert f"- CORP-WS{n:02d}: " in block
        assert f"10.0.0.{n + 10} (static)" in block and f"10.0.1.{n + 10} (DHCP lease" in block
    assert block.count("Windows 10 Enterprise") == 1 and "every installation:" in block and "O0001" not in block


def test_the_block_of_a_varied_thirty_host_estate_keeps_every_host_and_address_inside_the_bound(tmp_path):
    case = tmp_path / "case"
    folder = case / "analysis" / "baseline"
    folder.mkdir(parents=True)
    builtin = [("Administrator", 500), ("Guest", 501), ("DefaultAccount", 503), ("WDAGUtilityAccount", 504)]
    for n in range(30):
        prof = {"installation": f"corp-ws{n:02d}", "image": "", "previous": False,
                "os": {"product_name": "Windows 10 Enterprise", "current_version": "6.3", "current_build": "19045",
                       "install_date": f"2031-01-{n % 28 + 1:02d} 09:00:00 UTC", "install_date_note": "install of this "
                       "build; on Windows 10 and later the last feature update", "registered_owner": "IT",
                       "csd_version": "", "edition_id": "Enterprise"},
                "time": {"zone": "W. Europe Standard Time", "bias": "-60", "standard_bias": "0", "daylight_bias": "-60",
                         "active_time_bias": "-60", "zone_source": "TimeZoneKeyName"},
                "identity": {"computer_name": f"CORP-WS{n:02d}" if n else "PC-0731", "domain": "CORP",
                             "domain_sid": "S-1-5-21-1-2-3"},
                "accounts": [{"name": a, "rid": r} for a, r in builtin + [(f"user{n:02d}a", 1001), (f"user{n:02d}b", 1002)]],
                "power": {"last_shutdown": f"2031-03-{n % 28 + 1:02d} 18:00:00 UTC"},
                "usb": [{"serial": f"AA{n:02d}{k}0000000000"} for k in range(3)],
                "observations": [f"O{n * 20 + k:04d}" for k in range(16)],
                "interfaces": [{"IPAddress": f"10.0.0.{n + 10}"},
                               {"EnableDHCP": "1", "DhcpIPAddress": f"10.0.1.{n + 10}",
                                "LeaseObtainedTime": "2031-02-26 08:00:00 UTC",
                                "LeaseTerminatesTime": "2031-03-05 08:00:00 UTC"}]}
        (folder / f"corp-ws{n:02d}.json").write_text(json.dumps(prof), encoding="utf-8")
    block = B.prompt_block(case)
    assert len(block.encode()) <= B.BLOCK_BYTES
    for n in range(30):
        assert f"10.0.0.{n + 10} (static)" in block and f"10.0.1.{n + 10} (DHCP lease" in block
        assert (f"- CORP-WS{n:02d}:" if n else "- PC-0731 (installation corp-ws00):") in block
    # a computer name only where it differs from the label; shared facts and accounts once
    assert block.count("computer name") == 0 and block.count("Administrator (RID 500)") == 1
    assert block.count("time zone W. Europe Standard Time") == 1
    # what was left to the profile jsons is named
    assert "analysis/baseline/<installation>.json (each states its USB serials, last shutdown" in block


# ── no case token in the logic ───────────────────────────────────────────────

@pytest.mark.parametrize("module", ["core/baseline.py", "core/own_assets.py", "core/auth_tabular.py",
                                    "core/auth_ontology.py", "core/ioc_pivots.py"])
def test_no_case_identifiers_are_baked_into_the_modules(module):
    import re
    src = Path(module).read_text()
    code = re.sub(r'"""(?:.|\n)*?"""', "", src)
    code = "\n".join(line for line in code.splitlines() if not line.lstrip().startswith("#")).lower()
    for token in ("corp-ws", "corp-dc", "pc-0731", "10.0.0.", "10.0.1.", "2031-"):
        assert token not in code, f"{token!r} is case-specific, not knowledge"
