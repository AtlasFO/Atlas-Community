"""The leave of an extracted class through the leave gate (level derived):
its address forms, the proof scope (a read of the output, its source or an
output made from them), the sweep over its own members (names and bytes),
the stored leave the reader shows while it holds and reopens with its
cause, the head that names the call, and the loop loading the tool wherever
the head is printed. Invented fixtures only (CASE-A, CORP-WS01, CORP-WS02,
jane.doe, dates in 2031)."""
from __future__ import annotations

import json

import pytest

from core import coverage_ledger as cl
from core import evidence_leave as L
from core.execution_log import ExecutionLog
from tests.core.test_evidence_leave import _attacker

FOLDER = "exports/http_objects"
PCAP = "evidence/corp-ws01-capture.pcap"
MEMBERS = ("site/index.html", "site/about.html", "img/logo.gif", "img/spacer.gif", "js/app.js", "css/site.css")
ROWS = '<html><body><img src="logo.gif" alt="x"><script src="app.js"></script><a href="about.html">About</a></body></html>'
REASON_GIF = "logo.gif is an ordinary site graphic the page links, no payload"


@pytest.fixture
def case(tmp_path, monkeypatch):
    root = tmp_path / "CASE-A"
    for sub in ("analysis", "evidence", ".atlas", f"{FOLDER}/site", f"{FOLDER}/img", f"{FOLDER}/js", f"{FOLDER}/css"):
        (root / sub).mkdir(parents=True)
    (root / PCAP).write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20)
    (root / "evidence" / "corp-ws02.raw").write_bytes(b"\0" * 64)
    (root / ".atlas" / "evidence_links.json").write_text(json.dumps({"entries": [
        {"label": "CORP-WS01", "path": PCAP}, {"label": "CORP-WS02", "path": "evidence/corp-ws02.raw"}]}),
        encoding="utf-8")
    for name in MEMBERS:
        (root / FOLDER / name).write_bytes(ROWS.encode() if name.endswith(".html") else b"GIF89a plain bytes")
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    from core.provenance import reset_cache
    reset_cache()
    made = log.record_tool_call(f"tshark -r {PCAP} --export-objects http,{root}/{FOLDER}", True, False, 0, 0)
    log.annotate_tool_call(made, mcp_tool="net_tshark_export_objects", args=json.dumps(
        {"pcap_file": PCAP, "output_dir": FOLDER}))
    prov = {f"{FOLDER}/{n}": {"call": made, "class": "derived"} for n in MEMBERS}
    (root / ".atlas" / "output_provenance.json").write_text(json.dumps({"files": prov}), encoding="utf-8")
    assert cl.register_derived_outputs(root, tool_name="net_tshark_export_objects",
                                       arguments={"pcap_file": PCAP, "output_dir": FOLDER},
                                       result_text='{"success": true}') == [FOLDER]
    ids = {"html": _read(log, f"{FOLDER}/site/index.html", ROWS),
           "listing": _call(log, "misc_misc_list_evidence_dir", {"path": FOLDER}, ok=True),
           "ws02": _read(log, "evidence/corp-ws02.raw", "MZ header, nothing of the site")}
    return root, log, ids


def _call(log, tool, args, out="x", ok=True):
    cid = log.record_tool_call(f"<py>:{tool}", ok, False, 0, 0, stdout_excerpt=out)
    log.annotate_tool_call(cid, args=json.dumps(args), mcp_tool=tool)
    return cid


def _read(log, path, out="x"):
    return _call(log, "strings_strings_read_text", {"file_path": path}, out)


def _leave(root, ref, reason=REASON_GIF, proof=None, kind="unlikely_to_help", state="left", ids=None):
    return L.set_disposition(root, ref, state, kind, reason, proof if proof is not None else [ids["html"]])


def _out(root):
    return next(o for o in cl.extracted_outputs(root) if o["path"] == FOLDER)


def _stored(root):
    units = cl.load_ledger(root)["units"]
    return next(u for u in units.values() if u.get("path") == FOLDER).get("left_classes") or {}


# 1 ── the address forms ────────────────────────────────────────────────────

def test_find_unit_resolves_the_folder_a_class_form_and_a_member_path_only_with_the_case(case):
    root, _log, _ids = case
    led = cl.load_ledger(root)
    assert L.find_unit(led, FOLDER) == ("", None)                      # the lookup of another item: never
    assert L.find_unit(led, f"{FOLDER} (gif)") == ("", None)
    level, unit = L.find_unit(led, FOLDER, root)
    assert level == "derived_item" and unit["path"] == FOLDER
    for ref in (f"{FOLDER} (gif)", f"{FOLDER}: gif", f"{FOLDER}/img/logo.gif", f"{root}/{FOLDER}/img/spacer.gif"):
        level, unit = L.find_unit(led, ref, root)
        assert level == "derived", ref
        assert unit["label"] == "gif" and unit["host"] == "CORP-WS01" and unit["source_rel"] == PCAP
        assert unit["path"] == FOLDER and unit["id"].endswith("#gif") and unit["members"] == 2
    for ref in ("exports/other (gif)", f"{FOLDER} gif", f"{FOLDER}/img/none.gif", "http_objects"):
        assert L.find_unit(led, ref, root) == ("", None), ref
    assert "no evidence item or class" in L.set_disposition(root, f"{FOLDER} gif", "left", "unlikely_to_help",
                                                             REASON_GIF, [1])["error"]


def test_an_address_is_taken_as_the_block_prints_it_and_a_class_the_folder_lacks_is_answered_with_its_classes(case):
    root, _log, _ids = case
    (root / FOLDER / "site" / "README").write_bytes(b"plain text of the site")
    led = cl.load_ledger(root)
    line = cl.extracted_lines([_out(root)], only_open=True)[0]
    assert '("no extension", 0 of 1 read)' in line                   # a class that is no extension is shown quoted
    for ref in (f'{FOLDER} ("no extension")', f"{FOLDER} (no extension)", f'{FOLDER}: "no extension"',
                f"{FOLDER}/ (no extension)"):
        level, unit = L.find_unit(led, ref, root)
        assert level == "derived" and unit["label"] == "no extension" and unit["path"] == FOLDER, ref
    assert L.find_unit(led, FOLDER + "/", root)[0] == "derived_item"
    # A class the folder does not hold, and a line's head copied with what
    # made the output: the answer names the open classes as addresses.
    head = line.split(": read", 1)[0]
    assert head == f'{FOLDER} ("net_tshark_export_objects from corp-ws01-capture.pcap")'
    names = f"{FOLDER} (gif), {FOLDER} (css), {FOLDER} (js), {FOLDER} (no extension)"
    for ref in (f"{FOLDER} (png)", head):
        assert L.find_unit(led, ref, root)[0] == "derived_none", ref
        want = f"{ref!r} names no class of {FOLDER}; name the class: {names}, or {FOLDER} alone for every open class"
        r = L.set_disposition(root, ref, "left", "unlikely_to_help", REASON_GIF, [1])
        assert r == {"success": False, "gate": "evidence_leave", "error": want}
        assert L.check_leave(root, led, ref, "unlikely_to_help", REASON_GIF, [1]) == {"ok": False, "error": want}
    assert _stored(root) == {}


def test_a_member_path_names_the_deepest_output_that_holds_it(case):
    root, _log, _ids = case
    inner = f"{FOLDER}/img"
    assert cl.register_derived_outputs(root, tool_name="net_tshark_export_objects",
                                       arguments={"pcap_file": PCAP, "output_dir": inner},
                                       result_text='{"success": true}') == [inner]
    led = cl.load_ledger(root)
    assert L.find_unit(led, f"{inner}/logo.gif", root)[1]["path"] == inner
    assert L.find_unit(led, f"{FOLDER}/js/app.js", root)[1]["path"] == FOLDER


# 2 ── the names path on a host-bearing source ─────────────────────────────

def test_a_grounded_leave_of_a_class_is_stored_shown_counted_and_survives_the_rebuild(case):
    root, log, ids = case
    r = _leave(root, f"{FOLDER} (gif)", ids=ids)
    assert r["success"], r
    assert r["unit"] == f"{FOLDER} (gif)" and r["class"] == "gif" and r["files"] == 2
    rec = _stored(root)["gif"]
    assert rec["kind"] == "unlikely_to_help" and rec["proof_call_ids"] == [ids["html"]]
    assert rec["members"] == cl.class_fingerprint(["img/logo.gif", "img/spacer.gif"])
    assert rec["member_rels"] == ["img/logo.gif", "img/spacer.gif"] and rec["acknowledged_entities"] == []
    out = _out(root)
    # No reason role in the suite: the leave is stored unjudged and says so.
    assert out["left"]["gif"] == {"kind": "unlikely_to_help", "basis": cl.shown_name(REASON_GIF), "unjudged": True}
    assert "gif" not in out["open"] and "gif" not in out["sample"] and out["open"] == ["css", "js"]
    (line,) = cl.extracted_lines([out], only_open=True)
    assert line.endswith(f'; gif 0 of 2 read, left: unlikely_to_help ({cl.shown_name(REASON_GIF)})')
    from core.investigation_exit import completion_disclosure
    disc = completion_disclosure(root)
    assert disc["extracted_classes_left"] == 1 and disc["extracted_classes_unread"] == 2
    # Registering the output again and rebuilding the ledger keep the leave.
    cl.register_derived_outputs(root, tool_name="net_tshark_export_objects",
                                arguments={"pcap_file": PCAP, "output_dir": FOLDER}, result_text='{"success": true}')
    cl.build_coverage_ledger(root)
    assert _stored(root)["gif"] == rec and _out(root)["left"]["gif"]["kind"] == "unlikely_to_help"


# 3 ── the refusals ────────────────────────────────────────────────────────

def test_each_refusal_names_what_the_leave_lacks(case):
    root, log, ids = case
    gif = f"{FOLDER} (gif)"
    r = _leave(root, gif, "the graphics are ordinary site assets of the page", ids=ids)
    assert not r["success"] and r["gate"] == "evidence_leave"
    assert "read no file of this class, and their rows show no file of it the reason names" in r["error"]
    assert "and cite a read whose rows show that file's path" in r["error"]
    assert f"{FOLDER}/img/logo.gif, {FOLDER}/img/spacer.gif" in r["error"]
    r = _leave(root, gif, "spacer.gif is an ordinary site graphic the page links, no payload", ids=ids)
    assert "the reason names spacer.gif" in r["error"]
    r = _leave(root, gif, proof=[ids["listing"]], ids=ids)
    assert f"call {ids['listing']} is no successful content read" in r["error"]
    # The hint lists only reads in the output's scope (the html read, the
    # export that read the source), never the other host's.
    assert f"reads of it: call {ids['html']} (strings_read_text), call 1 (net_tshark_export_objects)" in r["error"]
    assert str(ids["ws02"]) not in r["error"].split("reads of it:")[1]
    r = _leave(root, gif, proof=[ids["ws02"]], ids=ids)
    assert f"call {ids['ws02']} read another host's evidence" in r["error"]
    r = _leave(root, gif, kind="other_scope", ids=ids)
    assert "left only as unlikely_to_help" in r["error"] and "cite the read's call number as proof" in r["error"]
    assert PCAP in r["error"] and FOLDER in r["error"]
    r = _leave(root, gif, state="relevant", ids=ids)
    assert "nothing to mark relevant" in r["error"]
    r = _leave(root, gif, "too short", ids=ids)
    assert "at least 20 characters" in r["error"]
    r = _leave(root, FOLDER, kind="other_scope", ids=ids)
    assert not r["success"] and "left only as unlikely_to_help" in r["error"]
    assert L.check_leave(root, cl.load_ledger(root), FOLDER, "unlikely_to_help", REASON_GIF, [ids["html"]])["error"] \
        == f"name the class: {FOLDER} (<class>)"
    assert _stored(root) == {} and _out(root)["open"] == ["gif", "css", "js"]


# 4 ── the folder alone ────────────────────────────────────────────────────

def test_the_folder_alone_leaves_each_open_class_the_reason_names_and_refuses_the_rest(case):
    root, log, ids = case
    r = _leave(root, FOLDER, "logo.gif and app.js are ordinary site assets the page links, no payload", ids=ids)
    assert r["success"] is False and r["left"] == ["gif", "js"] and set(r["refused"]) == {"css"}
    assert r["error"].startswith(f"{FOLDER}: left gif, js; refused css: ")
    assert "show no file of it the reason names" in r["refused"]["css"]
    out = _out(root)
    assert out["open"] == ["css"] and set(out["left"]) == {"gif", "js"}
    assert set(_stored(root)) == {"gif", "js"}


# 5 ── the sweep over the members only ─────────────────────────────────────

def test_the_sweep_reads_member_names_and_bytes_never_the_hosts_exports(case, monkeypatch):
    root, log, ids = case
    monkeypatch.setattr(L, "_host_exports", lambda c, h: pytest.fail("the host's exports are not this unit's"))
    _attacker(root, "app.js")
    r = _leave(root, f"{FOLDER} (js)", "app.js is the page's own script, no payload in it", ids=ids)
    assert not r["success"] and f"app.js in {FOLDER}/js/app.js" in r["error"]
    # A mixed-case value as UTF-16LE bytes of a member (the file scan lowers
    # the bytes, so the value is lowered for it and the hit named as given).
    (root / FOLDER / "img" / "logo.gif").write_bytes(b"GIF89a" + "EvilTool.exe".encode("utf-16-le"))
    _attacker(root, "EvilTool.exe")
    r = _leave(root, f"{FOLDER} (gif)", ids=ids)
    assert not r["success"] and f"EvilTool.exe in {FOLDER}/img/logo.gif" in r["error"]
    # A value only the host's exports hold blocks nothing here.
    (root / "exports" / "corp-ws01-procs.csv").write_text("time,image\n2031-03-10 14:00:00,svc_kit.exe\n")
    _attacker(root, "svc_kit.exe")
    (root / FOLDER / "img" / "logo.gif").write_bytes(b"GIF89a plain bytes")
    # EvilTool.exe stays an attacker value but is in no member now: the leave holds.
    r = _leave(root, f"{FOLDER} (gif)", ids=ids)
    assert r["success"], r
    assert set(_stored(root)["gif"]["acknowledged_entities"]) == {"EvilTool.exe", "app.js", "svc_kit.exe"}


# 6 ── drift: the stored leave is inert, the class open again with its cause ──

def test_a_stored_leave_reopens_with_its_cause_and_offers_the_member_that_hit(case, monkeypatch):
    root, log, ids = case
    assert _leave(root, f"{FOLDER} (gif)", ids=ids)["success"]
    new = root / FOLDER / "img" / "new.gif"
    new.write_bytes(b"GIF89a more")
    out = _out(root)
    assert "gif" in out["open"] and "gif" not in out["left"]
    assert out["reopened"]["gif"] == "1 files added since the leave" and out["sample"]["gif"] == f"{FOLDER}/img/new.gif"
    assert "(gif, 0 of 3 read; reopened: 1 files added since the leave)" in cl.extracted_lines([out], only_open=True)[0]
    new.unlink()
    out = _out(root)
    assert "gif" in out["left"] and "gif" not in out["open"] and out["reopened"] == {}
    # A value acknowledged at the leave never reopens it, one it did not does,
    # by a member's bytes (mixed case, UTF-16LE); the member that holds it is
    # the offered file, and a read of another gif leaves it owed.
    _attacker(root, "svc_kit.exe")
    assert _leave(root, f"{FOLDER} (gif)", ids=ids)["success"]            # acknowledged now
    (root / FOLDER / "img" / "spacer.gif").write_bytes(b"GIF89a" + "svc_kit.exe".encode("utf-16-le"))
    assert "gif" in _out(root)["left"]
    (root / FOLDER / "img" / "spacer.gif").write_bytes(b"GIF89a" + "Jane.Doe".encode("utf-16-le"))
    _attacker(root, "Jane.Doe")
    out = _out(root)
    assert "gif" in out["open"] and out["sample"]["gif"] == f"{FOLDER}/img/spacer.gif"
    assert out["reopened"]["gif"] == '"Jane.Doe" in "img/spacer.gif"'
    _read(log, f"{FOLDER}/img/logo.gif", "GIF89a")
    out = _out(root)
    assert "gif" in out["open"] and out["classes"]["gif"] == [1, 2] and out["sample"]["gif"] == f"{FOLDER}/img/spacer.gif"
    _read(log, f"{FOLDER}/img/spacer.gif", "GIF89a")
    assert "gif" not in _out(root)["open"]


def test_a_reopened_class_keeps_the_dead_end_rule_for_the_member_it_offers(case):
    root, log, ids = case
    from tests.core.test_extracted_outputs import _fail
    gif, spacer = f"{FOLDER} (gif)", f"{FOLDER}/img/spacer.gif"
    assert _leave(root, gif, ids=ids)["success"]
    (root / FOLDER / "img" / "spacer.gif").write_bytes(b"GIF89a" + "Jane.Doe".encode("utf-16-le"))
    _attacker(root, "Jane.Doe")
    _fail(log, "strings_strings_read_text", {"file_path": spacer})
    assert _out(root)["sample"]["gif"] == spacer                       # one failed read keeps the offer
    _fail(log, "strings_strings_read_text", {"file_path": spacer})
    # Two failed reads: the owed member is no longer offered, the class
    # stays open with its cause, and a read of another file does not close it.
    for _ in range(2):
        out = _out(root)
        assert "gif" in out["open"] and "gif" not in out["sample"]
        assert cl.offered_open([out])[0]["open"] == ["css", "js"]
        assert ('every read of it failed (reopened: "Jane.Doe" in "img/spacer.gif")'
                in cl.extracted_lines([out], only_open=True)[0])
        _read(log, f"{FOLDER}/img/logo.gif", "GIF89a")
    # A member added since the leave that two reads failed on gives way to
    # the class's first file.
    assert _leave(root, f"{FOLDER} (js)", "app.js is the page's own script, nothing else in it", ids=ids)["success"]
    (root / FOLDER / "js" / "zz.js").write_bytes(b"var a = 1;")
    assert _out(root)["sample"]["js"] == f"{FOLDER}/js/zz.js"
    for _ in range(2):
        _fail(log, "strings_strings_read_text", {"file_path": f"{FOLDER}/js/zz.js"})
    out = _out(root)
    assert out["sample"]["js"] == f"{FOLDER}/js/app.js" and out["reopened"]["js"] == "1 files added since the leave"


# ── one rule for what covers a class: its read credit's ────────────────────

def test_a_leave_is_held_to_the_file_whose_read_would_close_the_class(case, monkeypatch):
    root, log, ids = case
    gif = f"{FOLDER} (gif)"
    # A package's own wiring is no content of its class: its read does not
    # close the class, and named in a reason it does not leave it.
    wiring = str((root / FOLDER / "img" / "logo.gif").resolve())
    monkeypatch.setattr(cl, "_package_structure", lambda d, files: {wiring: "wiring"} if wiring in files else {})
    # The refusal says what was reached (the wiring file, named in the reason
    # and shown by the page, then read) and names a content file to read.
    wired = "only the package's own wiring of this class (logo.gif), no content of it"
    r = _leave(root, gif, ids=ids)
    assert not r["success"] and wired in r["error"] and "read no file of this class" not in r["error"]
    assert f"(for example {FOLDER}/img/spacer.gif)" in r["error"]
    proof = _read(log, f"{FOLDER}/img/logo.gif", "GIF89a")
    assert "gif" in _out(root)["open"]
    r = _leave(root, gif, "logo.gif holds the GIF89a header and nothing else of note", [proof], ids=ids)
    assert not r["success"] and wired in r["error"] and f"(for example {FOLDER}/img/spacer.gif)" in r["error"]
    # Nothing of the class reached at all keeps the plain refusal.
    r = _leave(root, gif, "index.html links two ordinary site graphics and no payload", ids=ids)
    assert not r["success"] and "read no file of this class" in r["error"] and "wiring" not in r["error"]
    # One file of the content, shown by the read and named, leaves the class
    # of two, as one read of it would close it.
    shown = _read(log, f"{FOLDER}/site/about.html", '<img src="spacer.gif">')
    r = _leave(root, gif, "spacer.gif is an ordinary site graphic the page links, no payload", [shown], ids=ids)
    assert r["success"] and r["files"] == 2, r


def test_a_plain_word_of_the_reason_leaves_no_extensionless_class(case):
    """An extracted file without an extension is named like a word of any
    prose (page, update): the word in the reason covers it only when the
    cited reads show its case path."""
    root, log, ids = case
    for rel in ("site/page", "js/update"):
        (root / FOLDER / rel).write_bytes(b"MZ plain bytes")
    bare = f"{FOLDER} (no extension)"
    assert "no extension" in _out(root)["open"]
    r = _leave(root, bare, "index.html is the page that links logo.gif and app.js, nothing else in it", ids=ids)
    assert not r["success"] and "read no file of this class" in r["error"]
    r = _leave(root, FOLDER, "logo.gif and app.js are ordinary site assets the page links, no payload", ids=ids)
    assert {"gif", "js"} <= set(r["left"]) and "no extension" in r["refused"]
    shown = _read(log, f"{FOLDER}/site/index.html", f"{FOLDER}/site/page: 14 bytes, an MZ stub")
    r = _leave(root, bare, f"index.html lists {FOLDER}/site/page as a 14 byte MZ stub and nothing else", [shown],
               ids=ids)
    assert r["success"] and r["files"] == 2, r


# ── the members are the evidence's: the byte scan opens regular files only ──

def test_the_byte_scan_never_opens_a_pipe_a_device_or_a_file_outside_the_folder(case, monkeypatch):
    root, log, ids = case
    import os
    import stat
    from core import indicators
    real, below = indicators.file_holds, str((root / FOLDER).resolve()) + os.sep

    def holds(path, terms):
        if not stat.S_ISREG(os.lstat(path).st_mode) or not str(path).startswith(below):
            pytest.fail(f"the byte scan opened {path}")          # a pipe would block here, a device never end
        return real(path, terms)
    monkeypatch.setattr(indicators, "file_holds", holds)
    img = root / FOLDER / "img"
    os.mkfifo(img / "pipe.gif")
    os.symlink("/dev/zero", img / "zero.gif")
    (root / "analysis" / "notes.txt").write_bytes(b"EvilTool.exe")
    os.symlink(root / "analysis" / "notes.txt", img / "linked.gif")
    _attacker(root, "EvilTool.exe")
    assert _leave(root, f"{FOLDER} (gif)", ids=ids)["success"]       # the sweep read logo.gif and spacer.gif only
    assert "gif" in _out(root)["left"]
    # A pipe added after the leave and a value the leave did not acknowledge:
    # the reader that shows the stored leave returns too.
    os.mkfifo(img / "late.gif")
    _attacker(root, "svc_kit.exe")
    assert _out(root)["reopened"]["gif"] == "1 files added since the leave"


def test_the_byte_scan_itself_reads_no_link_and_nothing_but_a_regular_file(case, monkeypatch):
    """core.indicators.file_holds, where every byte scan routes: a link or a
    pipe holds nothing, also when it took a regular file's place after the
    check."""
    root, log, ids = case
    import os
    from core import indicators
    img = root / FOLDER / "img"
    (img / "real.gif").write_bytes(b"GIF89a EvilTool.exe")
    term = ["eviltool.exe"]
    assert indicators.file_holds(img / "real.gif", term) == set(term)
    os.symlink(img / "real.gif", img / "link.gif")
    os.mkfifo(img / "pipe.gif")
    # The pipe has a writer and the term waiting in it: an open by path
    # would return and a read find it.
    writer = os.open(img / "pipe.gif", os.O_RDWR | os.O_NONBLOCK)
    try:
        os.write(writer, b"EvilTool.exe")
        assert indicators.file_holds(img / "link.gif", term) == set()
        assert indicators.file_holds(img / "pipe.gif", term) == set()
        # Swapped in after the check: the lstat still saw a regular file.
        real, was = os.lstat, os.lstat(img / "real.gif")
        monkeypatch.setattr(os, "lstat", lambda p, *a, **k: was if str(p).endswith(("link.gif", "pipe.gif"))
                            else real(p, *a, **k))
        assert indicators.file_holds(img / "link.gif", term) == set()
        assert indicators.file_holds(img / "pipe.gif", term) == set()
    finally:
        os.close(writer)


# ── a member is a file of the folder: a link names none of its own ──────────

def test_a_link_adds_no_member_and_no_offer_leads_out_of_the_case(case):
    root, log, ids = case
    import os
    img = root / FOLDER / "img"
    before = cl.derived_members(root, FOLDER)
    os.symlink("/dev/zero", img / "aaa.gif")                             # out of the case, first of its class by name
    (root / "analysis" / "notes.txt").write_bytes(b"x")
    os.symlink(root / "analysis" / "notes.txt", img / "aab.gif")         # out of the folder
    os.symlink(img / "logo.gif", img / "aac.bin")                        # into the folder: logo.gif, walked as itself
    os.symlink("/dev/zero", root / FOLDER / "only.lnk")                  # a class no file stands for
    assert cl.derived_members(root, FOLDER) == before
    out = _out(root)
    assert out["classes"]["gif"][1] == 2 and not {"bin", "lnk"} & set(out["classes"])
    assert out["sample"]["gif"] == f"{FOLDER}/img/logo.gif" and ".." not in json.dumps(out["sample"])
    assert _leave(root, f"{FOLDER} (gif)", ids=ids)["files"] == 2


# ── one walk of the folder per leave call ───────────────────────────────────

def test_a_leave_walks_the_folder_once_and_nothing_is_kept_for_the_next_call(case, monkeypatch):
    root, log, ids = case
    walks: list[str] = []
    real = cl._derived_files
    monkeypatch.setattr(cl, "_derived_files", lambda r, u, *a: walks.append(u["path"]) or real(r, u, *a))
    # A refused class leave (address, sweep, members, covering files, the
    # refusal's example) and the folder form over three open classes (the
    # open classes, then each class's check): one walk each, the call
    # holding the store lock throughout.
    assert not _leave(root, f"{FOLDER} (css)", ids=ids)["success"]
    assert walks == [FOLDER]
    del walks[:]
    r = _leave(root, FOLDER, "logo.gif and app.js are ordinary site assets the page links, no payload", ids=ids)
    assert set(r["left"]) == {"gif", "js"} and set(r["refused"]) == {"css"}
    assert walks == [FOLDER]
    # Outside a leave every reader walks: a file written since is seen at
    # once, and the stored leave reopens on it.
    del walks[:]
    (root / FOLDER / "img" / "late.gif").write_bytes(b"GIF89a")
    assert len(cl.derived_members(root, FOLDER)["gif"]) == 3 and len(cl.derived_members(root, FOLDER)["gif"]) == 3
    assert walks == [FOLDER, FOLDER]
    assert _out(root)["reopened"]["gif"] == "1 files added since the leave"


def test_a_leave_builds_the_name_lexicon_once_and_a_check_outside_a_leave_builds_its_own(case, monkeypatch):
    root, log, ids = case
    import core.answer_synthesis as synth
    built: list[int] = []
    real = synth.case_name_lexicon
    monkeypatch.setattr(synth, "case_name_lexicon", lambda graph: built.append(1) or real(graph))
    # The folder form checks its three open classes in one call under the
    # store lock; every build reads all the Brain's notes.
    r = _leave(root, FOLDER, "logo.gif and app.js are ordinary site assets the page links, no payload", ids=ids)
    assert set(r["left"]) == {"gif", "js"} and set(r["refused"]) == {"css"}
    assert len(built) == 1
    # Nothing is kept past the call: a belief or a Brain note written
    # between two checks is in the second one's lexicon.
    del built[:]
    ledger = cl.load_ledger(root)
    for _ in range(2):
        assert not L.check_leave(root, ledger, f"{FOLDER} (css)", "unlikely_to_help", REASON_GIF, [ids["html"]])["ok"]
    assert len(built) == 2


# C5 ── the proof scope ────────────────────────────────────────────────────

def test_the_scope_takes_a_read_of_the_source_or_an_output_made_from_it_and_refuses_another_output(case):
    root, log, ids = case
    gif = f"{FOLDER} (gif)"
    src = _read(log, PCAP, "GET /img/logo.gif HTTP/1.1")
    assert _leave(root, gif, proof=[src], ids=ids)["success"]
    # A parsed export of the same capture: its producing call read the source.
    made = _call(log, "net_net_tcpdump_extract_http", {"pcap_file": PCAP, "output_path": "analysis/http_requests.csv"})
    (root / "analysis" / "http_requests.csv").write_text("method,uri\nGET,/img/logo.gif\n")
    other = _call(log, "reg_reg_dump", {"image_path": "evidence/corp-ws01.raw", "output_dir": "exports/registry"})
    (root / "exports" / "registry").mkdir()
    (root / "exports" / "registry" / "x.txt").write_text("logo.gif\n")
    prov = json.loads((root / ".atlas" / "output_provenance.json").read_text())
    prov["files"]["analysis/http_requests.csv"] = {"call": made, "class": "derived"}
    prov["files"]["exports/registry/x.txt"] = {"call": other, "class": "derived"}
    (root / ".atlas" / "output_provenance.json").write_text(json.dumps(prov))
    parsed = _call(log, "table_table_query", {"path": "analysis/http_requests.csv"}, "GET,/img/logo.gif")
    assert L.check_leave(root, cl.load_ledger(root), gif, "unlikely_to_help", REASON_GIF, [parsed])["ok"]
    foreign = _read(log, "exports/registry/x.txt", "logo.gif")
    r = L.check_leave(root, cl.load_ledger(root), gif, "unlikely_to_help", REASON_GIF, [foreign])
    assert not r["ok"] and f"call {foreign} read neither this output (a file under {FOLDER}) nor its source {PCAP}" \
        in r["error"]


# 7 ── the head ────────────────────────────────────────────────────────────

def test_the_head_names_the_call_only_with_the_disposition_on_and_every_printer_uses_it(case, monkeypatch):
    root, log, ids = case
    from core import work_order as W
    monkeypatch.setenv("ATLAS_EVIDENCE_DISPOSITION", "0")
    assert cl.extracted_open_head() == cl.EXTRACTED_OPEN_HEAD
    assert "set_evidence_disposition" not in cl.EXTRACTED_OPEN_HEAD
    monkeypatch.setenv("ATLAS_EVIDENCE_DISPOSITION", "1")
    head = cl.extracted_open_head()
    assert head.startswith("Extracted file classes no call has read:") and head != cl.EXTRACTED_OPEN_HEAD
    for piece in ("coverage.set_evidence_disposition", 'unit="<folder> (<class>)"', "unlikely_to_help",
                  "proof=that read's call number", "or by a recorded observation"):
        assert piece in head
    work = {"parts": [], "derived": [o for o in cl.extracted_outputs(root) if o["open"]], "due": []}
    assert W.open_work_lines(work)[0] == head
    monkeypatch.setenv("ATLAS_WORK_ORDER", "0")
    from tests.agent.test_finish_coverage_gate import _bare_agent
    cl.build_coverage_ledger(root)
    msg = _bare_agent(str(root))._finish_coverage_check(wall_expired=False)
    assert head + f"\n  - {FOLDER}" in msg


# 8 ── the loop loads the tool where the head is printed ───────────────────

def _agent(root, log):
    from agent.loop import Agent
    from tests.agent.test_loop_reliability import _ScriptedClient, _StubToolbox
    agent = Agent(_ScriptedClient([]), _StubToolbox(), case_dir=root, quiet=True)
    agent.case_dir = str(root)
    agent._log = lambda e: None
    agent._finish_named_at = 0
    return agent


def test_the_class_block_and_the_close_out_nudge_load_the_leave_tool_with_the_disposition_on(case, monkeypatch):
    root, log, ids = case
    (root / ".atlas" / "investigation_tasks.json").write_text(json.dumps({"tasks": []}), encoding="utf-8")
    monkeypatch.setenv("ATLAS_EVIDENCE_DISPOSITION", "1")
    agent = _agent(root, log)
    text, readers = agent._extracted_open_block(1)
    assert text.startswith(cl.extracted_open_head()) and "coverage.set_evidence_disposition" in readers
    monkeypatch.setenv("ATLAS_EVIDENCE_DISPOSITION", "0")
    agent = _agent(root, log)
    text, readers = agent._extracted_open_block(1)
    assert text.startswith(cl.EXTRACTED_OPEN_HEAD) and "coverage.set_evidence_disposition" not in readers
    # The held close-out prints the list with the head: the tool loads there too.
    monkeypatch.setenv("ATLAS_EVIDENCE_DISPOSITION", "1")
    agent = _agent(root, log)
    loaded: list[str] = []
    agent._load_namespaces_for = lambda refs, **kw: loaded.extend(refs) or []
    agent._finish_open_work_check = lambda: ""
    from core import work_order as W
    from core.execution_log import log as elog
    keys = W.open_work_keys(W.open_work(elog, str(root)))
    assert keys
    agent._close_hold = (keys | {("item", 999)}, -1)
    assert agent._close_out_held(3, wall_expired=False) is True
    assert "coverage.set_evidence_disposition" in loaded
    assert cl.extracted_open_head() in agent.messages[-1]["content"]

# 9 ── the block's order follows the open parts ────────────────────────────

def test_the_class_block_is_shown_on_a_case_without_a_tasks_file(case):
    root, log, _ids = case
    assert not (root / ".atlas" / "investigation_tasks.json").exists()
    text, _readers = _agent(root, log)._extracted_open_block(1)
    assert text.startswith(cl.extracted_open_head()) and 'read "exports/http_objects/img/logo.gif"' in text


def test_the_class_block_offers_the_file_an_open_part_names_first_and_a_tasks_rewrite_reorders_it(case):
    import os
    root, log, _ids = case
    tasks = root / ".atlas" / "investigation_tasks.json"
    tasks.write_text(json.dumps({"tasks": [{"id": "task-0001", "status": "open",
                                            "text": "Which script did the page load?"}]}), encoding="utf-8")
    agent = _agent(root, log)
    text, _readers = agent._extracted_open_block(1)
    assert text.index('read "exports/http_objects/img/logo.gif"') < text.index('read "exports/http_objects/js/app.js"')
    # The part now names app.js; the tasks file changed, no call was made:
    # the mark sees the file's mtime and the block is built again.
    st = tasks.stat()
    tasks.write_text(json.dumps({"tasks": [{"id": "task-0001", "status": "open",
                                            "text": "What does app.js load?"}]}), encoding="utf-8")
    os.utime(tasks, ns=(st.st_atime_ns, st.st_mtime_ns + 10 ** 9))
    text2, _readers = agent._extracted_open_block(2)
    assert text2.index('read "exports/http_objects/js/app.js"') < text2.index('read "exports/http_objects/img/logo.gif"')
    assert text2 != text and agent._extracted_open_block(3)[0] == text2       # cached: nothing changed


def test_a_reopened_leave_keeps_its_hit_member_as_the_offer_beside_a_named_member(case):
    root, _log, ids = case
    assert _leave(root, f"{FOLDER} (gif)", ids=ids)["success"]
    (root / FOLDER / "img" / "spacer.gif").write_bytes(b"GIF89a" + "Jane.Doe".encode("utf-16-le"))
    _attacker(root, "Jane.Doe")
    terms = (frozenset(), frozenset({"logo.gif", "site.css"}))
    out = next(o for o in cl.extracted_outputs(root, terms=terms) if o["path"] == FOLDER)
    # The reopen's hit member is the offer, not the named logo.gif; the
    # class ranks by that offer (not named), behind the named css.
    assert out["sample"]["gif"] == f"{FOLDER}/img/spacer.gif" and out["reopened"]["gif"] == '"Jane.Doe" in "img/spacer.gif"'
    assert out["open"] == ["css", "gif", "js"] and out["sample"]["css"] == f"{FOLDER}/css/site.css"
