"""Artifact value model + absence-contradiction guard.

Fixtures model a listing of event logs whose first entries are empty
channels: a run that reads only the top of such a listing and then reports
the rest as absent must be caught.
"""
from __future__ import annotations

import json
import os

import pytest

from core import artifact_value as av

EMPTY_EVTX = 69632


def _by_name(known, name):
    """The index entry for a basename (volume entries are keyed by path)."""
    return next(v for v in known.values() if v["name"].lower() == name.lower())


def _names(known):
    return {v["name"].lower() for v in known.values()}


@pytest.fixture(autouse=True)
def _scratch_mounts_are_live(monkeypatch):
    """A scratch volume is a plain directory; the mount plan's liveness
    rule reads the mount table, so a test volume under ``mnt/`` counts as
    mounted when it exists."""
    from core import mount_plan
    real = mount_plan._path_is_mounted
    monkeypatch.setattr(mount_plan, "_path_is_mounted",
                        lambda p: (os.path.isdir(p) and "/mnt/" in str(p).replace("\\", "/"))
                        or real(p))


def _case(tmp_path, *, listing=(), files=(), claims=(), trace_cmds=()):
    (tmp_path / ".atlas").mkdir(parents=True, exist_ok=True)
    (tmp_path / "analysis").mkdir(parents=True, exist_ok=True)
    if listing:
        lines = ["_host,FileName,FileSize"]
        lines += [f"{h},{n},{s}" for h, n, s in listing]
        (tmp_path / "analysis" / "mft_rows.csv").write_text(
            "\n".join(lines) + "\n", encoding="utf-8")
    for rel, size in files:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"x" * size)
    nodes = {
        f"C{i:04d}": {"id": f"C{i:04d}", "kind": "claim", "status": "new",
                      "statement": t}
        for i, t in enumerate(claims, start=1)
    }
    (tmp_path / ".atlas" / "claim_graph.json").write_text(
        json.dumps({"schema_version": "1.0", "nodes": nodes, "edges": []}),
        encoding="utf-8")
    (tmp_path / "analysis" / "CASE_trace.json").write_text(
        json.dumps([{"type": "tool_call", "cmd": c} for c in trace_cmds]),
        encoding="utf-8")
    return tmp_path


class TestValueModel:
    def test_security_log_outranks_a_noise_channel(self):
        sec, _ = av.artifact_score("Security.evtx", 20_971_520)
        bio, _ = av.artifact_score(
            "Microsoft-Windows-Biometrics%4Operational.evtx", 5_000_000)
        assert sec > bio

    def test_an_empty_log_is_worth_almost_nothing(self):
        """The exact trap: a 69,632-byte evtx is a header, not a channel."""
        full, _ = av.artifact_score("Security.evtx", 20_971_520)
        empty, why = av.artifact_score("Setup.evtx", EMPTY_EVTX)
        assert empty < full / 10
        assert "empty" in why

    def test_zero_byte_artifacts_are_empty(self):
        assert av.looks_empty("CORP-DC01_UsnJrnl_J.bin", 0)
        assert not av.looks_empty("Security.evtx", 20_971_520)

    def test_unknown_artifacts_score_zero(self):
        assert av.artifact_score("thumbs.db", 4096)[0] == 0

    def test_ranking_is_by_value_not_listing_order(self):
        entries = [
            {"name": "Setup.evtx", "size": EMPTY_EVTX},          # listed first
            {"name": "Microsoft-Windows-Biometrics%4Operational.evtx",
             "size": EMPTY_EVTX},
            {"name": "Security.evtx", "size": 134_217_728},      # listed last
        ]
        assert av.rank_artifacts(entries)[0]["name"] == "Security.evtx"


class TestKnownArtifacts:
    def test_a_listing_counts_as_knowing(self, tmp_path):
        """A run that wrote the listing cannot claim not to know."""
        case = _case(tmp_path, listing=[("h1", "Security.evtx", "20971520")])
        known = av.known_artifacts(case)
        assert "h1|security.evtx" in known
        assert known["h1|security.evtx"]["size"] == 20_971_520

    def test_the_largest_sighting_wins(self, tmp_path):
        case = _case(tmp_path, listing=[("h1", "Security.evtx", str(EMPTY_EVTX)),
                                        ("h1", "Security.evtx", "134217728")])
        assert av.known_artifacts(case)["h1|security.evtx"]["size"] == 134_217_728

    def test_two_hosts_copies_are_two_artifacts(self, tmp_path):
        case = _case(tmp_path, listing=[("h1", "Security.evtx", "20971520"),
                                        ("h2", "Security.evtx", "134217728")])
        assert sorted(v["host"] for v in av.known_artifacts(case).values()
                      if v["name"] == "Security.evtx") == ["h1", "h2"]


class TestUnexaminedHighValue:
    def test_unread_high_value_artifacts_are_surfaced(self, tmp_path):
        case = _case(
            tmp_path,
            listing=[("h1", "Security.evtx", "20971520"),
                     ("h1", "Setup.evtx", str(EMPTY_EVTX)),
                     ("h1", "notes.txt", "10")],
            trace_cmds=["evtx_dump analysis/Setup.evtx"])
        names = [a["name"] for a in av.unexamined_high_value(case)]
        assert "Security.evtx" in names

    def test_an_artifact_the_run_opened_is_not_owed(self, tmp_path):
        case = _case(
            tmp_path,
            listing=[("h1", "Security.evtx", "20971520")],
            trace_cmds=["evtxecmd -f analysis/Security.evtx"])
        assert not av.unexamined_high_value(case)

    def test_empty_artifacts_are_not_owed(self, tmp_path):
        """Nothing to read is not the same as something unread."""
        case = _case(tmp_path,
                     listing=[("h1", "Setup.evtx", str(EMPTY_EVTX))])
        assert not av.unexamined_high_value(case)


def _mounted_case(tmp_path, *, trace_cmds=()):
    """A case whose one image is mounted: an XP-spelled volume with three
    hives and a profile, recorded in the mount plan the way plane_a does."""
    from core.mount_plan import save_mount_plan
    case = _case(tmp_path, trace_cmds=trace_cmds)
    fs = case / "mnt" / "host" / "fs"
    config = fs / "WINDOWS" / "system32" / "config"
    config.mkdir(parents=True)
    for hive, size in (("SAM", 262_144), ("system", 4_980_736), ("software", 9_437_184)):
        (config / hive).write_bytes(b"regf" + b"\x00" * 64)
        os.truncate(config / hive, size)
    profile = fs / "Documents and Settings" / "Bob"
    profile.mkdir(parents=True)
    (profile / "NTUSER.DAT").write_bytes(b"regf" + b"\x00" * 64)
    os.truncate(profile / "NTUSER.DAT", 1_048_576)
    (case / "evidence").mkdir(exist_ok=True)
    (case / "evidence" / "host.E01").write_bytes(b"EVF" * 16)
    save_mount_plan(case, {"images": [{
        "path": str(case / "evidence" / "host.E01"), "stem": "host",
        "status": "mounted",
        "mount_result": {"success": True, "mount_point": str(fs),
                         "ewf_device": str(case / "mnt" / "host" / "ewf" / "ewf1")}}]})
    return case


class TestVolumeArtifacts:
    def test_a_mounted_volume_makes_its_hives_known_by_path(self, tmp_path):
        """Once an image is mounted the run reads it through the mount and
        the image is one coverage unit; the value table's artifacts on the
        volume must still be known, spelled as the volume spells them."""
        case = _mounted_case(tmp_path)
        known = av.known_artifacts(case)
        assert {"sam", "system", "software", "ntuser.dat"} <= _names(known)
        assert _by_name(known, "sam")["path"] == "mnt/host/fs/WINDOWS/system32/config/SAM"
        assert _by_name(known, "ntuser.dat")["path"].startswith("mnt/host/fs/Documents and Settings/")
        assert _by_name(known, "system")["source"] == "mount:host"

    def test_the_name_alone_in_the_trace_does_not_count_as_reading_a_hive(self, tmp_path):
        """"system" and "software" appear in any trace; a hive on a mounted
        volume is read by its path, or extracted under analysis/ by name."""
        case = _mounted_case(tmp_path, trace_cmds=[
            "strings_grep pattern=system file_path=analysis/notes.txt",
            "tsk_fls mnt/host/fs/WINDOWS/system32",
        ])
        owed = {a["name"].lower() for a in av.unexamined_high_value(case)}
        assert {"sam", "system", "software", "ntuser.dat"} <= owed

    def test_a_hive_read_in_place_or_extracted_is_not_owed(self, tmp_path):
        case = _mounted_case(tmp_path, trace_cmds=[
            "ez_recmd_hive mnt/host/fs/WINDOWS/system32/config/SAM",
            "tsk_icat image 1234 analysis/SYSTEM",
            "ez_recmd_hive -f analysis/SYSTEM --csv analysis/system_out",
        ])
        owed = {a["name"].lower() for a in av.unexamined_high_value(case)}
        assert "sam" not in owed and "system" not in owed
        assert "software" in owed and "ntuser.dat" in owed

    def test_the_nudge_names_where_the_artifact_is(self, tmp_path):
        case = _mounted_case(tmp_path)
        text = av.format_value_nudge(av.unexamined_high_value(case))
        assert "SAM" in text and "at mnt/host/fs/WINDOWS/system32/config/SAM" in text


class TestAbsenceContradiction:
    def test_absence_over_an_indexed_artifact_is_caught(self, tmp_path):
        case = _case(
            tmp_path,
            listing=[("h1", "Security.evtx", "20971520")],
            claims=("Standard Windows forensic artifacts are absent from "
                    "FILESRV01: no Security.evtx, no Prefetch directory.",))
        clashes = av.contradicted_absence_claims(case)
        assert len(clashes) == 1
        assert clashes[0]["artifact"] == "Security.evtx"
        assert clashes[0]["size"] == 20_971_520

    def test_absence_of_something_truly_missing_is_fine(self, tmp_path):
        case = _case(
            tmp_path,
            listing=[("h1", "Setup.evtx", str(EMPTY_EVTX))],
            claims=("No Amcache.hve was recovered from this image.",))
        assert av.contradicted_absence_claims(case) == []

    def test_a_positive_statement_is_not_a_contradiction(self, tmp_path):
        case = _case(
            tmp_path,
            listing=[("h1", "Security.evtx", "20971520")],
            claims=("Security.evtx shows logon events for the tempadmin "
                    "account.",))
        assert av.contradicted_absence_claims(case) == []

    def test_withdrawn_beliefs_are_ignored(self, tmp_path):
        case = _case(tmp_path, listing=[("h1", "Security.evtx", "20971520")])
        graph = json.loads(
            (case / ".atlas" / "claim_graph.json").read_text())
        graph["nodes"] = {"C0001": {"id": "C0001", "kind": "claim",
                                    "status": "withdrawn",
                                    "statement": "no Security.evtx present"}}
        (case / ".atlas" / "claim_graph.json").write_text(json.dumps(graph))
        assert av.contradicted_absence_claims(case) == []

    def test_an_empty_indexed_artifact_does_not_refute_absence(self, tmp_path):
        """Claiming a channel has nothing in it is fair when it is empty."""
        case = _case(
            tmp_path,
            listing=[("h1", "Setup.evtx", str(EMPTY_EVTX))],
            claims=("no Setup.evtx content was recoverable",))
        assert av.contradicted_absence_claims(case) == []


class TestObligations:
    def test_both_duties_block_complete(self, tmp_path):
        from core.investigation_obligations import (
            list_obligations, obligations_met_for_complete,
        )
        case = _case(
            tmp_path,
            listing=[("h1", "Security.evtx", "20971520")],
            claims=("no Security.evtx was recovered from the MFT",))
        ids = {o["id"] for o in list_obligations(case) if not o["met"]}
        assert "absence_claims_supported" in ids
        assert "high_value_artifacts_examined" in ids
        assert not obligations_met_for_complete(case)

    def test_a_clean_case_does_not_trip_them(self, tmp_path):
        from core.investigation_obligations import list_obligations
        case = _case(
            tmp_path,
            listing=[("h1", "Security.evtx", "20971520")],
            claims=("Security.evtx shows 4624 logons for tempadmin.",),
            trace_cmds=["evtxecmd -f analysis/Security.evtx"])
        unmet = {o["id"] for o in list_obligations(case) if not o["met"]}
        assert "absence_claims_supported" not in unmet
        assert "high_value_artifacts_examined" not in unmet


class TestNudge:
    def test_nudge_explains_both_problems(self, tmp_path):
        case = _case(
            tmp_path,
            listing=[("h1", "Security.evtx", "20971520")],
            claims=("no Security.evtx was recovered",))
        text = av.format_value_nudge(
            av.unexamined_high_value(case),
            av.contradicted_absence_claims(case))
        assert "Security.evtx" in text
        assert "20,971,520" in text
        assert "absent" in text.lower()

    def test_nothing_owed_means_no_message(self):
        assert av.format_value_nudge([], []) == ""


class TestResilience:
    def test_empty_case_is_inert(self, tmp_path):
        assert av.known_artifacts(tmp_path) == {}
        assert av.unexamined_high_value(tmp_path) == []
        assert av.contradicted_absence_claims(tmp_path) == []

    def test_malformed_listing_does_not_raise(self, tmp_path):
        (tmp_path / "analysis").mkdir(parents=True)
        (tmp_path / "analysis" / "broken.csv").write_text(
            "not,a,listing\n1,2\n", encoding="utf-8")
        assert av.unexamined_high_value(tmp_path) == []


class TestPayloadIsNotEvidence:
    """A component-store assembly or package carries the name of the channel
    it installs, never its records: an RDP client package is not RDP
    session history and must not be owed as unread evidence."""

    def test_component_store_names_score_nothing(self):
        for name in ("amd64_microsoft-windows-t..localsessionmanager_31bf3856ad364e35_6.1.7601.17514_none_036ad230212a39ce",
                     "amd64_microsoft-windows-t..localsessionmanager_31bf3856ad364e35_6.1.7601.17514_none_036ad230212a39ce.manifest",
                     "Microsoft-Windows-TerminalServices-MiscRedirection-Package~31bf3856ad364e35~amd64~~6.1.7601.17514.mum",
                     "Microsoft-Windows-SmbClient-Package~31bf3856ad364e35~amd64~~6.1.7601.17514.cat"):
            assert av.artifact_score(name) == (0, ""), name

    def test_the_event_logs_of_those_channels_still_score(self):
        assert av.artifact_score("Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx")[0] == 86
        assert av.artifact_score("Microsoft-Windows-SmbClient%4Security.evtx")[0] == 68
        assert av.artifact_score("Microsoft-Windows-Windows Defender%4Operational.evtx")[0] == 70



class TestQuestionNamedArtifactsRankByValue:
    """A file the case's questions name ranks by the value table like any
    other: a question may name a file to exclude it, and what the analyst
    already knows is not unread high value."""

    def _with_question(self, tmp_path, question, listing):
        from core.investigation_tasks import reconcile_case_md
        case = _case(tmp_path, listing=listing)
        (case / "CASE.md").write_text(
            f"## Investigation Requests\n\n- {question}\n", encoding="utf-8")
        reconcile_case_md(case, persist=True)
        return case

    def test_a_named_file_is_not_lifted_above_the_value_table(self, tmp_path):
        case = self._with_question(
            tmp_path, "Which tool other than syncbeam.exe copied the archive to the share?",
            [("h1", "Security.evtx", "20971520"), ("h1", "syncbeam.exe", "204800")])
        owed = av.unexamined_high_value(case)
        assert [a["name"] for a in owed][:1] == ["Security.evtx"]
        assert all(a.get("why") != "named in the case's own questions" for a in owed)

    def test_a_named_artifact_the_run_read_is_not_owed(self, tmp_path):
        case = self._with_question(
            tmp_path, "Read the sync database snapshot.db",
            [("h1", "snapshot.db", "204800")])
        (case / "analysis" / "CASE_trace.json").write_text(
            '[{"type": "tool_call", "cmd": "sqlite3 analysis/snapshot.db .tables"}]', encoding="utf-8")
        assert not av.unexamined_high_value(case)

    def test_a_question_naming_no_file_changes_nothing(self, tmp_path):
        case = self._with_question(tmp_path, "Who used the machine and when?",
                                   [("h1", "Security.evtx", "20971520")])
        assert [a["name"] for a in av.unexamined_high_value(case)] == ["Security.evtx"]


def _win10_case(tmp_path, *, trace_cmds=(), pf_files=0):
    """A mounted Windows 10 volume with the artifact classes the table
    learned: a Recycle Bin record, the device-install log, a Recent folder
    with a shortcut and a Jump List, Chrome's History, an empty burn
    folder, the hives, and as many Prefetch files as asked for."""
    from core.mount_plan import save_mount_plan
    case = _case(tmp_path, trace_cmds=trace_cmds)
    fs = case / "mnt" / "host" / "fs"
    config = fs / "Windows" / "System32" / "config"
    config.mkdir(parents=True)
    for hive in ("SAM", "SYSTEM", "SOFTWARE"):
        (config / hive).write_bytes(b"regf" + b"\x00" * 64)
        os.truncate(config / hive, 262_144)
    (config / "systemprofile").mkdir()
    (fs / "Windows" / "inf").mkdir(parents=True)
    (fs / "Windows" / "inf" / "setupapi.dev.log").write_text("x" * 5000, encoding="utf-8")
    bin_dir = fs / "$Recycle.Bin" / "S-1-5-21-1-2-3-1001"
    bin_dir.mkdir(parents=True)
    (bin_dir / "$IABCDEF.docx").write_bytes(b"\x02" * 544)
    (bin_dir / "$RABCDEF.docx").write_bytes(b"\x00" * 4096)
    recent = fs / "Users" / "bob" / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Recent"
    (recent / "AutomaticDestinations").mkdir(parents=True)
    (recent / "CustomDestinations").mkdir()
    (recent / "desktop.ini").write_text("[.ShellClassInfo]", encoding="utf-8")
    (recent / "plan.docx.lnk").write_bytes(b"L" * 900)
    (recent / "AutomaticDestinations" / "1b4dd67f29cb1962.automaticDestinations-ms").write_bytes(b"\xd0" * 3000)
    chrome = fs / "Users" / "bob" / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default"
    chrome.mkdir(parents=True)
    (chrome / "History").write_bytes(b"SQLite format 3" + b"\x00" * 8000)
    burn = fs / "Users" / "bob" / "AppData" / "Local" / "Microsoft" / "Windows" / "Burn" / "Burn"
    burn.mkdir(parents=True)
    (burn / "desktop.ini").write_text("[.ShellClassInfo]", encoding="utf-8")
    prefetch = fs / "Windows" / "Prefetch"
    prefetch.mkdir()
    for i in range(pf_files):
        (prefetch / f"PROGRAM{i:04d}.EXE-{i:08X}.pf").write_bytes(b"MAM\x04" + b"\x00" * 300)
    (case / "evidence").mkdir(exist_ok=True)
    (case / "evidence" / "host.E01").write_bytes(b"EVF" * 16)
    save_mount_plan(case, {"images": [{
        "path": str(case / "evidence" / "host.E01"), "stem": "host", "status": "mounted",
        "mount_result": {"success": True, "mount_point": str(fs)}}]})
    return case


class TestWiderValueTable:
    def test_the_new_classes_score(self):
        assert av.artifact_score("$IABCDEF.docx")[0] == 76
        assert av.artifact_score("INFO2")[0] == 76
        assert av.artifact_score("setupapi.dev.log")[0] == 75
        assert av.artifact_score("Recent")[0] == 74
        assert av.artifact_score("1b4dd67f29cb1962.automaticDestinations-ms")[0] == 74
        assert av.artifact_score("History")[0] == 72
        assert av.artifact_score("places.sqlite")[0] == 72
        assert av.artifact_score("StickyNotes.snt")[0] == 70
        assert av.artifact_score("Burn")[0] == 70
        assert av.artifact_score("Windows.edb")[0] == 68
        assert av.artifact_score("thumbcache_256.db")[0] == 66
        assert av.artifact_score("Login Data")[0] == 66
        # shortcuts and thumbnails are not scored: a weight is never inert
        assert av.artifact_score("plan.docx.lnk")[0] == 0
        assert av.artifact_score("Thumbs.db")[0] == 0
        assert av.artifact_score("recent_report.docx")[0] == 0

    def test_the_volume_knows_the_classes_by_path(self, tmp_path):
        case = _win10_case(tmp_path)
        known = av.known_artifacts(case)
        rec = _by_name(known, "$iabcdef.docx")
        assert rec["path"] == "mnt/host/fs/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABCDEF.docx"
        assert rec["roots"] == ["mnt/host/fs/$Recycle.Bin/S-1-5-21-1-2-3-1001", "mnt/host/fs/$Recycle.Bin"]
        assert _by_name(known, "setupapi.dev.log")["path"].endswith("Windows/inf/setupapi.dev.log")
        assert _by_name(known, "recent")["kind"] == "directory" and _by_name(known, "recent")["size"] == 1
        assert _by_name(known, "automaticdestinations")["size"] == 1
        assert _by_name(known, "history")["path"].endswith("Chrome/User Data/Default/History")
        assert _by_name(known, "burn")["kind"] == "directory" and _by_name(known, "burn")["size"] == 0
        # shortcuts are read through their folder; the $R payload is not a record
        names = _names(known)
        assert "plan.docx.lnk" not in names and "$rabcdef.docx" not in names

    def test_an_idle_folder_is_not_owed_and_a_full_one_is(self, tmp_path):
        case = _win10_case(tmp_path)
        owed = {a["name"].lower() for a in av.unexamined_high_value(case)}
        assert "burn" not in owed
        # the Recycle Bin's records are read as the bin
        assert {"recent", "automaticdestinations", "history", "$recycle.bin",
                "setupapi.dev.log", "sam"} <= owed

    def test_a_folder_parse_credits_the_family(self, tmp_path):
        case = _win10_case(tmp_path, pf_files=3, trace_cmds=[
            "ez_rbcmd -d mnt/host/fs/$Recycle.Bin --csv analysis/rb",
            "ez_pecmd -d mnt/host/fs/Windows/Prefetch --csv analysis/pf",
            "ez_lecmd -d mnt/host/fs/Users/bob/AppData/Roaming/Microsoft/Windows/Recent/",
        ])
        owed = {a["name"].lower() for a in av.unexamined_high_value(case)}
        assert "$recycle.bin" not in owed and "prefetch" not in owed
        assert not any(n.endswith(".pf") or n.startswith("$i") for n in owed)
        assert "recent" not in owed
        # the family is one thing to read per volume, owed as its folder
        # with its members counted, and a read of a member reads it
        case = _win10_case(tmp_path / "b", pf_files=2)
        pf = [a for a in av.unexamined_high_value(case, limit=50) if a["name"] == "Prefetch"]
        assert len(pf) == 1 and pf[0]["size"] == 2 and pf[0]["kind"] == "directory"
        assert pf[0]["score"] == 78 and pf[0]["path"] == "mnt/host/fs/Windows/Prefetch"
        case = _win10_case(tmp_path / "c", pf_files=2, trace_cmds=[
            "tsk_icat image 77 mnt/host/fs/Windows/Prefetch/PROGRAM0000.EXE-00000000.pf"])
        assert "Prefetch" not in {a["name"] for a in av.unexamined_high_value(case, limit=50)}

    def test_a_listing_of_the_folder_does_not_credit_a_singleton(self, tmp_path):
        case = _win10_case(tmp_path, trace_cmds=[
            "tsk_fls mnt/host/fs/Windows/System32/config",
            "tsk_fls mnt/host/fs/Windows/System32/config/systemprofile",
            "strings_read_text mnt/host/fs/Windows/System32/config/SAM.LOG1",
        ])
        owed = {a["name"].lower() for a in av.unexamined_high_value(case)}
        assert {"sam", "system", "software"} <= owed

    def test_a_large_family_does_not_crowd_out_the_singletons(self, tmp_path):
        case = _win10_case(tmp_path, pf_files=500)
        known = av.known_artifacts(case)
        assert {"sam", "system", "software", "setupapi.dev.log", "history"} <= _names(known)
        assert sum(1 for n in _names(known) if n.endswith(".pf")) == 100

    def test_the_nudge_counts_a_folder_in_files(self, tmp_path):
        case = _win10_case(tmp_path)
        text = av.format_value_nudge(av.unexamined_high_value(case))
        assert "Recent (1 file)" in text and "bytes" in text

    def test_every_volume_keeps_its_own_hives(self, tmp_path):
        """Two mounted volumes hold two SAM hives; reading one leaves the
        other owed, and an absence claimed about a named host is checked
        against every volume."""
        from core.mount_plan import save_mount_plan
        case = _case(tmp_path, trace_cmds=["ez_recmd_hive mnt/one/fs/Windows/System32/config/SAM"],
                     claims=("No Security.evtx is present on DC01",))
        images = []
        for stem in ("one", "two"):
            config = case / "mnt" / stem / "fs" / "Windows" / "System32" / "config"
            config.mkdir(parents=True)
            (config / "SAM").write_bytes(b"regf" + b"\x00" * 64)
            os.truncate(config / "SAM", 262_144)
            logs = case / "mnt" / stem / "fs" / "Windows" / "System32" / "winevt" / "Logs"
            logs.mkdir(parents=True)
            (logs / "Security.evtx").write_bytes(b"ElfFile" + b"\x00" * 64)
            os.truncate(logs / "Security.evtx", 4_194_304)
            (case / "evidence").mkdir(exist_ok=True)
            (case / "evidence" / f"{stem}.E01").write_bytes(b"EVF" * 16)
            images.append({"path": str(case / "evidence" / f"{stem}.E01"), "stem": stem,
                           "status": "mounted",
                           "mount_result": {"success": True, "mount_point": str(case / "mnt" / stem / "fs")}})
        save_mount_plan(case, {"images": images})
        known = av.known_artifacts(case)
        assert sum(1 for v in known.values() if v["name"] == "SAM") == 2
        owed = [a["path"] for a in av.unexamined_high_value(case) if a["name"] == "SAM"]
        assert owed == ["mnt/two/fs/Windows/System32/config/SAM"]
        clashes = av.contradicted_absence_claims(case)
        assert clashes and clashes[0]["artifact"] == "Security.evtx"

    def test_a_volume_answers_only_for_the_host_the_links_tie_it_to(self, tmp_path):
        """Two images, the links naming each image's host: an absence
        claimed for one host is not contradicted by the other host's
        volume; without links and with several volumes, a host-tagged claim
        is not judged against a volume of unknown host."""
        from core.evidence_links import empty_links, save_evidence_links
        from core.mount_plan import save_mount_plan
        case = _case(tmp_path)
        (case / ".atlas" / "claim_graph.json").write_text(json.dumps({
            "schema_version": "1.0", "edges": [], "nodes": {"C0001": {
                "id": "C0001", "kind": "claim", "status": "new", "host": "WS-LAPTOP",
                "statement": "No Amcache.hve is present on WS-LAPTOP"}}}), encoding="utf-8")
        images = []
        for host, folder, image in (("DC01", "DC01", "20240101_0000_CDrive.E01"),
                                    ("WS-LAPTOP", "WS-LAPTOP", "desktop.E01")):
            stem = image.rsplit(".", 1)[0]
            amcache = case / "mnt" / stem / "fs" / "Windows" / "AppCompat" / "Programs"
            if host == "DC01":
                amcache.mkdir(parents=True)
                (amcache / "Amcache.hve").write_bytes(b"regf" + b"\x00" * 64)
                os.truncate(amcache / "Amcache.hve", 4_194_304)
            else:
                (case / "mnt" / stem / "fs" / "Windows").mkdir(parents=True)
            (case / "evidence" / folder).mkdir(parents=True, exist_ok=True)
            (case / "evidence" / folder / image).write_bytes(b"EVF" * 16)
            images.append({"path": str(case / "evidence" / folder / image), "stem": stem,
                           "status": "mounted",
                           "mount_result": {"success": True, "mount_point": str(case / "mnt" / stem / "fs")}})
        save_mount_plan(case, {"images": images})
        # no links: a volume of unknown host judges no host-tagged claim
        assert av.contradicted_absence_claims(case) == []
        links = {**empty_links("X"), "entries": [
            {"label": "DC01", "kind": "disk", "path": "evidence/DC01/20240101_0000_CDrive.E01"},
            {"label": "WS-LAPTOP", "kind": "disk", "path": "evidence/WS-LAPTOP/desktop.E01"}],
            "hosts": ["DC01", "WS-LAPTOP"],
            "paths": ["evidence/DC01/20240101_0000_CDrive.E01", "evidence/WS-LAPTOP/desktop.E01"]}
        save_evidence_links(case, links)
        assert _by_name(av.known_artifacts(case), "amcache.hve")["host"] == "DC01"
        assert av.contradicted_absence_claims(case) == []
        # the same absence claimed for the DC's own host is a clash
        (case / ".atlas" / "claim_graph.json").write_text(json.dumps({
            "schema_version": "1.0", "edges": [], "nodes": {"C0001": {
                "id": "C0001", "kind": "claim", "status": "new", "host": "DC01",
                "statement": "No Amcache.hve is present on DC01"}}}), encoding="utf-8")
        clashes = av.contradicted_absence_claims(case)
        assert clashes and clashes[0]["artifact"] == "Amcache.hve"

    def test_a_listing_row_of_a_volume_file_is_owed_once(self, tmp_path):
        case = _win10_case(tmp_path)
        (case / "analysis" / "mft_rows.csv").write_text(
            "_host,FileName,FileSize\nh1,setupapi.dev.log,9000\n", encoding="utf-8")
        owed = [a for a in av.unexamined_high_value(case, limit=50) if a["name"].lower() == "setupapi.dev.log"]
        assert len(owed) == 1 and owed[0]["path"]

    def test_a_host_label_is_a_whole_token_of_the_image_path_inside_the_case(self, tmp_path):
        from core.evidence_links import empty_links, host_for_image, save_evidence_links
        case = tmp_path / "DC01-intrusion"
        (case / ".atlas").mkdir(parents=True)
        save_evidence_links(case, {**empty_links("X"), "hosts": ["WS1", "WS10", "DC01"]})
        assert host_for_image(str(case / "evidence" / "WS10" / "disk.E01"), case) == "WS10"
        assert host_for_image(str(case / "evidence" / "WS1" / "disk.E01"), case) == "WS1"
        assert host_for_image(str(case / "evidence" / "WS02" / "disk.E01"), case) == ""

    def test_one_unlinked_volume_in_a_two_host_case_judges_no_host_tagged_claim(self, tmp_path):
        from core.mount_plan import save_mount_plan
        case = _case(tmp_path)
        amcache = case / "mnt" / "disk" / "fs" / "Windows" / "AppCompat" / "Programs"
        amcache.mkdir(parents=True)
        (amcache / "Amcache.hve").write_bytes(b"regf" + b"\x00" * 64)
        os.truncate(amcache / "Amcache.hve", 4_194_304)
        (case / "evidence").mkdir(exist_ok=True)
        (case / "evidence" / "disk.E01").write_bytes(b"EVF" * 16)
        save_mount_plan(case, {"images": [{"path": str(case / "evidence" / "disk.E01"), "stem": "disk",
                                           "status": "mounted",
                                           "mount_result": {"success": True, "mount_point": str(case / "mnt" / "disk" / "fs")}}]})
        def graph(*nodes):
            (case / ".atlas" / "claim_graph.json").write_text(json.dumps({
                "schema_version": "1.0", "edges": [],
                "nodes": {f"C{i:04d}": {"id": f"C{i:04d}", "kind": "claim", "status": "new", **n}
                          for i, n in enumerate(nodes, 1)}}), encoding="utf-8")
        graph({"host": "WS02", "statement": "No Amcache.hve is present on WS02"},
              {"host": "WS01", "statement": "WS01 ran the sync client"})
        assert av.contradicted_absence_claims(case) == []
        graph({"host": "WS02", "statement": "No Amcache.hve is present on WS02"})
        assert av.contradicted_absence_claims(case)

    def test_a_question_naming_a_file_does_not_lift_it(self, tmp_path):
        from core.investigation_tasks import load_tasks, save_tasks
        from core.mount_plan import save_mount_plan
        case = _case(tmp_path)
        images = []
        for stem in ("one", "two"):
            edb = case / "mnt" / stem / "fs" / "ProgramData" / "Microsoft" / "Search" / "Data" / "Applications" / "Windows"
            edb.mkdir(parents=True)
            (edb / "Windows.edb").write_bytes(b"\xef\xcd\xab\x89" + b"\x00" * 64)
            os.truncate(edb / "Windows.edb", 8_388_608)
            (case / "evidence").mkdir(exist_ok=True)
            (case / "evidence" / f"{stem}.E01").write_bytes(b"EVF" * 16)
            images.append({"path": str(case / "evidence" / f"{stem}.E01"), "stem": stem, "status": "mounted",
                           "mount_result": {"success": True, "mount_point": str(case / "mnt" / stem / "fs")}})
        save_mount_plan(case, {"images": images})
        store = load_tasks(case)
        store["tasks"] = [{"id": "task-0001", "text": "What did the user search for (Windows.edb)?", "status": "open"}]
        save_tasks(case, store)
        # a listing row of the same file is not a third thing to read
        (case / "analysis" / "mft_rows.csv").write_text(
            "_host,FileName,FileSize\nh1,Windows.edb,9000000\n", encoding="utf-8")
        owed = [a for a in av.unexamined_high_value(case, limit=50) if a["name"] == "Windows.edb"]
        # ranked by the value table like any other file: never lifted to 100
        assert all(a["score"] < 100 and a.get("why") != "named in the case's own questions" for a in owed)



class TestWhatCountsAsARead:
    """A listing, a stat or a hash names an artifact without reading it; a
    name counts only as a whole name in a call that read content."""

    def _history_case(self, tmp_path, entries):
        case = _case(tmp_path, listing=[("h1", "History", "204800")])
        (case / "analysis" / "CASE_trace.json").write_text(json.dumps(entries), encoding="utf-8")
        return case

    def _owed(self, case):
        return [a["name"] for a in av.unexamined_high_value(case)]

    def test_a_stat_or_a_listing_naming_the_file_is_no_read(self, tmp_path):
        case = self._history_case(tmp_path, [
            {"type": "tool_call", "mcp_tool": "strings_stat_file", "cmd": "stat /mnt/h1/fs/History"},
            {"type": "tool_call", "mcp_tool": "tsk_tsk_fls", "cmd": "fls -r image History"}])
        assert "History" in self._owed(case)

    def test_a_parser_call_on_the_file_is_a_read(self, tmp_path):
        case = self._history_case(tmp_path, [
            {"type": "tool_call", "mcp_tool": "misc_sqlite_query", "cmd": "sqlite3 /mnt/h1/fs/History .tables"}])
        assert "History" not in self._owed(case)

    def test_the_word_inside_other_text_is_no_read(self, tmp_path):
        case = self._history_case(tmp_path, [
            {"type": "finding", "description": "browser history was reviewed"},
            {"type": "tool_call", "mcp_tool": "misc_sqlite_query", "cmd": "sqlite3 /x/chrome_history_export.db"}])
        assert "History" in self._owed(case)


def _hosts_case(tmp_path, listings, *, trace_cmds=()):
    """A case whose Evidence Links name CORP-WS01 and CORP-WS02 and whose
    analysis/ holds MFT-style listings without a host column."""
    case = _case(tmp_path, trace_cmds=trace_cmds)
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps({
        "schema_version": "1.0", "entries": [{"label": "CORP-WS01"}, {"label": "CORP-WS02"}]}),
        encoding="utf-8")
    for name, rows in listings.items():
        lines = ["EntryNumber,ParentPath,FileName,FileSize"]
        lines += [f"{i},{parent},{fname},{size}" for i, (parent, fname, size) in enumerate(rows, start=40)]
        (case / "analysis" / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return case


PROFILES = {
    "ws01_mft.csv": [(".\\Users\\jane.doe", "NTUSER.DAT", 262_144),
                     (".\\Users\\john.roe", "NTUSER.DAT", 524_288)],
    "ws02_mft.csv": [(".\\Users\\jane.doe", "NTUSER.DAT", 786_432)],
}


class TestListingRowsByHostAndPath:
    """A listing row is one artifact per host and path in the image: two
    profiles' or two hosts' NTUSER.DAT are three things to read, not one."""

    def test_each_profile_on_each_host_is_its_own_entry(self, tmp_path):
        case = _hosts_case(tmp_path, PROFILES)
        rows = sorted((v["host"], v["lpath"]) for v in av.known_artifacts(case).values()
                      if v["name"] == "NTUSER.DAT")
        assert rows == [("CORP-WS01", "Users/jane.doe/NTUSER.DAT"), ("CORP-WS01", "Users/john.roe/NTUSER.DAT"),
                        ("CORP-WS02", "Users/jane.doe/NTUSER.DAT")]

    def test_reading_one_profiles_copy_leaves_the_others_owed(self, tmp_path):
        case = _hosts_case(tmp_path, PROFILES, trace_cmds=[
            "ez_recmd_hive -f evidence/ws01/Users/john.roe/NTUSER.DAT --csv analysis/john"])
        owed = sorted((a["host"], a["lpath"]) for a in av.unexamined_high_value(case, limit=50)
                      if a["name"] == "NTUSER.DAT")
        assert owed == [("CORP-WS01", "Users/jane.doe/NTUSER.DAT"), ("CORP-WS02", "Users/jane.doe/NTUSER.DAT")]

    def test_an_extracted_copy_credits_the_rows_of_its_name(self, tmp_path):
        case = _hosts_case(tmp_path, PROFILES, trace_cmds=[
            "tsk_icat image 41 exports/NTUSER.DAT", "ez_recmd_hive -f exports/NTUSER.DAT --csv analysis/out"])
        assert not [a for a in av.unexamined_high_value(case, limit=50) if a["name"] == "NTUSER.DAT"]

    def test_a_folder_row_is_read_by_a_call_under_it(self):
        row = {"name": "Recent", "lpath": "Users/jane.doe/AppData/Roaming/Microsoft/Windows/Recent"}
        assert av._examined_in_trace(
            row, "ez_lecmd -d mnt/ws01/fs/users/jane.doe/appdata/roaming/microsoft/windows/recent/ --csv analysis")
        assert av._examined_in_trace(row, 'ez_lecmd -d "c:\\users\\jane.doe\\appdata\\roaming\\microsoft'
                                          '\\windows\\recent"')
        assert not av._examined_in_trace(row, "ez_lecmd -d mnt/ws01/fs/users/jane.doe/appdata/roaming/microsoft/windows")

    def test_two_listings_of_one_volume_give_one_entry_per_path(self, tmp_path):
        rows = [(".\\Users\\jane.doe", "NTUSER.DAT", 262_144)]
        case = _hosts_case(tmp_path, {"mft.csv": rows, "usn.csv": rows})
        assert [v["lpath"] for v in av.known_artifacts(case).values()
                if v["name"] == "NTUSER.DAT"] == ["Users/jane.doe/NTUSER.DAT"]

    def test_a_listing_without_host_or_folder_folds_by_name(self, tmp_path):
        case = _case(tmp_path)
        (case / "analysis" / "names.csv").write_text(
            "FileName,FileSize\nNTUSER.DAT,262144\nNTUSER.DAT,524288\n", encoding="utf-8")
        known = av.known_artifacts(case)
        assert [k for k, v in known.items() if v["name"] == "NTUSER.DAT"] == ["ntuser.dat"]
        assert known["ntuser.dat"]["size"] == 524_288

    def test_a_volume_with_no_host_shows_a_host_tagged_row(self, tmp_path):
        from core.mount_plan import save_mount_plan
        case = _hosts_case(tmp_path, {"ws01_mft.csv": PROFILES["ws01_mft.csv"]})
        profile = case / "mnt" / "disk" / "fs" / "Users" / "jane.doe"
        profile.mkdir(parents=True)
        (profile / "NTUSER.DAT").write_bytes(b"regf" + b"\x00" * 64)
        os.truncate(profile / "NTUSER.DAT", 262_144)
        (case / "evidence").mkdir(exist_ok=True)
        (case / "evidence" / "disk.E01").write_bytes(b"EVF" * 16)
        save_mount_plan(case, {"images": [{"path": str(case / "evidence" / "disk.E01"), "stem": "disk",
                                           "status": "mounted",
                                           "mount_result": {"success": True,
                                                            "mount_point": str(case / "mnt" / "disk" / "fs")}}]})
        owed = [a for a in av.unexamined_high_value(case, limit=50) if a["name"] == "NTUSER.DAT"]
        assert sorted(a["path"] or a["lpath"] for a in owed) == [
            "Users/john.roe/NTUSER.DAT", "mnt/disk/fs/Users/jane.doe/NTUSER.DAT"]

    def test_the_nudge_folds_a_hosts_profiles_into_one_line_with_the_host(self, tmp_path):
        case = _hosts_case(tmp_path, PROFILES)
        lines = av.format_value_nudge(av.unexamined_high_value(case, limit=50)).splitlines()
        ws01 = [ln for ln in lines if "[CORP-WS01]" in ln]
        assert len(ws01) == 1 and ws01[0].startswith("- NTUSER.DAT at ")
        assert "Users/john.roe/NTUSER.DAT" in ws01[0] and "Users/jane.doe/NTUSER.DAT" in ws01[0]
        assert any("at Users/jane.doe/NTUSER.DAT [CORP-WS02]" in ln for ln in lines)

    def test_ten_profiles_fold_so_the_machines_artifacts_stay_within_the_cut(self, tmp_path):
        rows = [(f".\\Users\\user{i:02d}", "NTUSER.DAT", 262_144 + i) for i in range(10)]
        rows += [(".\\Windows\\System32\\config", "SYSTEM", 4_980_736),
                 (".\\Windows\\System32\\config", "SOFTWARE", 9_437_184),
                 (".\\Windows\\AppCompat\\Programs", "Amcache.hve", 1_048_576)]
        case = _hosts_case(tmp_path, {"ws01_mft.csv": rows})
        lines = av.format_value_nudge(av.unexamined_high_value(case, limit=10_000)).splitlines()[1:]
        hive = [ln for ln in lines if ln.startswith("- NTUSER.DAT at ")]
        # Every place is named; none is left for the model to go and find.
        assert len(hive) == 1 and all(f"Users/user{i:02d}/NTUSER.DAT" in hive[0] for i in range(10))
        assert " more" not in hive[0] and "Users/user00/NTUSER.DAT [CORP-WS01] — " in hive[0]
        assert len(lines) == 4
        assert all(any(ln.startswith(f"- {n} (") for ln in lines) for n in ("SYSTEM", "SOFTWARE", "Amcache.hve"))

    def test_thirty_profiles_name_twelve_and_the_rest_come_in_as_those_are_read(self, tmp_path):
        """A folded line is bounded: the twelve richest places by name, the
        rest counted; reading a named one brings the next into the line."""
        rows = [(f".\\Users\\user{i:02d}", "NTUSER.DAT", 262_144 + i) for i in range(30)]
        rows += [(".\\Windows\\System32\\config", "SYSTEM", 4_980_736)]
        case = _hosts_case(tmp_path, {"ws01_mft.csv": rows})

        def hive_line():
            lines = av.format_value_nudge(av.unexamined_high_value(case, limit=10_000)).splitlines()[1:]
            assert any(ln.startswith("- SYSTEM (") for ln in lines)
            (line,) = [ln for ln in lines if ln.startswith("- NTUSER.DAT at ")]
            return line

        line = hive_line()
        assert [i for i in range(30) if f"Users/user{i:02d}/NTUSER.DAT" in line] == list(range(18, 30))
        assert "[CORP-WS01] (and 18 more, named in this list as these are read) — " in line
        assert len(line) < 600
        _trace(case, _call(7, "strings_read_text -f evidence/ws01/Users/user29/NTUSER.DAT", tool="strings_read_text"))
        line = hive_line()
        assert [i for i in range(30) if f"Users/user{i:02d}/NTUSER.DAT" in line] == list(range(17, 29))
        assert "(and 17 more, named in this list as these are read)" in line

    def test_a_mounted_hosts_profiles_fold_by_their_case_paths(self, tmp_path):
        """The host's image mounted: each profile is named by the case path a
        read takes, every one of them, and no host bracket."""
        from core.mount_plan import save_mount_plan
        rows = [(f".\\Users\\user{i:02d}", "NTUSER.DAT", 262_144 + i) for i in range(10)]
        case = _hosts_case(tmp_path, {"ws01_mft.csv": rows})
        (case / ".atlas" / "evidence_links.json").write_text(json.dumps({
            "schema_version": "1.0", "entries": [{"label": "CORP-WS01", "kind": "disk",
                                                  "path": "evidence/ws01.E01"}]}), encoding="utf-8")
        fs = case / "mnt" / "ws01" / "fs"
        for i in range(10):
            (fs / "Users" / f"user{i:02d}").mkdir(parents=True)
            (fs / "Users" / f"user{i:02d}" / "NTUSER.DAT").write_bytes(b"regf" + b"\x00" * 64)
            os.truncate(fs / "Users" / f"user{i:02d}" / "NTUSER.DAT", 262_144 + i)
        (case / "evidence").mkdir(exist_ok=True)
        (case / "evidence" / "ws01.E01").write_bytes(b"EVF" * 16)
        save_mount_plan(case, {"images": [{"path": str(case / "evidence" / "ws01.E01"), "stem": "ws01",
                                           "status": "mounted",
                                           "mount_result": {"success": True, "mount_point": str(fs)}}]})
        lines = av.format_value_nudge(av.unexamined_high_value(case, limit=10_000)).splitlines()[1:]
        assert len(lines) == 1 and "[CORP-WS01]" not in lines[0] and " more" not in lines[0]
        assert all(f"mnt/ws01/fs/Users/user{i:02d}/NTUSER.DAT" in lines[0] for i in range(10))

    def test_a_profile_read_in_part_keeps_its_own_line(self, tmp_path):
        rows = [(f".\\Users\\user{i:02d}", "NTUSER.DAT", 262_144 + i) for i in range(3)]
        case = _hosts_case(tmp_path, {"ws01_mft.csv": rows})
        _trace(case, {**_call(7, "strings_read_text -f evidence/ws01/Users/user01/NTUSER.DAT", tool="strings_read_text"),
                      "scan": {"done": 100, "total": 5000, "from": [0, 0], "to": [1, 100], "end": False}})
        lines = av.format_value_nudge(av.unexamined_high_value(case, limit=10_000)).splitlines()[1:]
        assert sorted(ln.count("Users/user") for ln in lines) == [1, 2]
        own = next(ln for ln in lines if ln.count("Users/user") == 1)
        assert "at Users/user01/NTUSER.DAT [CORP-WS01] — " in own and own.endswith(")")


LOGS = (".\\Windows\\System32\\winevt\\Logs", ".\\Windows\\System32\\config")
TWO_HOSTS = {
    "ws01_mft.csv": [(LOGS[0], "Security.evtx", 20_971_520), (LOGS[0], "System.evtx", 5_242_880),
                     (LOGS[1], "SECURITY", 262_144)],
    "ws02_mft.csv": [(LOGS[0], "Security.evtx", 20_971_520), (LOGS[0], "System.evtx", 5_242_880)],
}


def _trace(case, *entries):
    (case / "analysis" / "CASE_trace.json").write_text(json.dumps(list(entries)), encoding="utf-8")


def _call(cid, cmd, tool="ez_evtxecmd", **kw):
    return {"call_id": cid, "type": "tool_call", "mcp_tool": tool, "cmd": cmd, "success": True, **kw}


def _synthesis(cid, text):
    """A reason.synthesize entry whose input carries the analyst's text."""
    return {"call_id": cid, "type": "reason_call", "tool": "reason_synthesize", "success": True,
            "conclusion": "BLOCKERS: None", "inputs": {"user_message": f"FINDINGS:\n{text}"}}


def _states(case):
    return {(a["host"], a["name"]): a for a in av.high_value_state(case)["items"]}


@pytest.mark.usefixtures("todays_report_check")
class TestWhatSettlesAnArtifact:
    """A high-value artifact is settled by a read, by a read that failed, or
    by a recorded reason, each on the hosts it names; the report lists every
    one not read with what stands for it."""

    def test_a_read_settles_the_copy_of_the_host_it_names(self, tmp_path):
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case, _call(5, "EvtxECmd -f exports/CORP-WS01/Security.evtx --csv analysis/out"))
        state = av.high_value_state(case)
        items = {(a["host"], a["name"]): a for a in state["items"]}
        assert ("CORP-WS01", "Security.evtx") not in items and state["read"] == 1
        assert items[("CORP-WS02", "Security.evtx")]["state"] == "open"

    def test_a_failed_read_is_recorded_and_a_refusal_or_a_stop_is_not(self, tmp_path):
        from core.coverage_ledger import save_ledger
        case = _hosts_case(tmp_path, TWO_HOSTS)
        save_ledger(case, {"units": {"u1": {
            "path": "evidence/CORP-WS02/Windows/System32/winevt/Logs/System.evtx",
            "status": "blocked", "reason": "parser rejects the file"}}})
        _trace(case,
               _call(7, "EvtxECmd -f exports/CORP-WS01/System.evtx", success=False,
                     failure_class="tool_error", stderr="Invalid EVTX header signature"),
               _call(8, "EvtxECmd -f exports/CORP-WS02/System.evtx", success=False,
                     failure_class="gate_refusal", stderr="refused"),
               _call(9, "EvtxECmd -f exports/CORP-WS02/Security.evtx", success=False,
                     interrupted=True, stderr="stopped"))
        items = _states(case)
        failed = items[("CORP-WS01", "System.evtx")]
        assert failed["state"] == "failed" and failed["call_id"] == 7
        assert "Invalid EVTX header" in failed["reason"]
        # a blocked unit alone, a refusal and a stopped call settle nothing
        assert items[("CORP-WS02", "System.evtx")]["state"] == "open"
        assert items[("CORP-WS02", "Security.evtx")]["state"] == "open"

    def test_a_waiver_settles_what_it_names_on_the_hosts_it_names(self, tmp_path):
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case, _synthesis(11, (
            "UNRESOLVABLE: System.evtx on CORP-WS02 — the collection holds a zero-filled "
            "placeholder for this channel, there is nothing to parse\n"
            "- UNRESOLVABLE: Security.evtx — each host forwarded this channel to the collector "
            "whose export was searched in full")))
        items = _states(case)
        assert items[("CORP-WS02", "System.evtx")]["state"] == "waived"
        assert "zero-filled placeholder" in items[("CORP-WS02", "System.evtx")]["reason"]
        assert items[("CORP-WS01", "System.evtx")]["state"] == "open"
        assert {items[(h, "Security.evtx")]["state"] for h in ("CORP-WS01", "CORP-WS02")} == {"waived"}
        # naming the log does not name the registry hive of the same word
        assert items[("CORP-WS01", "SECURITY")]["state"] == "open"
        assert [a["name"] for a in av.unexamined_high_value(case)] == ["System.evtx", "SECURITY"]

    def test_a_reason_too_short_does_not_count_and_is_named(self, tmp_path):
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case, _synthesis(11, "UNRESOLVABLE: System.evtx — not needed here"))
        state = av.high_value_state(case)
        assert all(a["state"] == "open" for a in state["items"])
        assert state["short_waivers"] == ["System.evtx — not needed here"]

    def test_a_listed_family_is_one_folder_per_host(self, tmp_path):
        pf = ".\\Windows\\Prefetch"
        case = _hosts_case(tmp_path, {
            "ws01_mft.csv": [(pf, f"TOOL{i}.EXE-0000000{i}.pf", 30_000) for i in range(3)]
            + [(".\\Users\\jane.doe\\Desktop", "COPY.EXE-12345678.pf", 30_000)],
            "ws02_mft.csv": [(pf, f"TOOL{i}.EXE-0000000{i}.pf", 30_000) for i in range(2)]})
        owed = av.unexamined_high_value(case, limit=50)
        units = sorted((a["host"], a["name"], a["size"], a["lpath"]) for a in owed if a["kind"] == "directory")
        assert units == [("CORP-WS01", "Prefetch", 3, "Windows/Prefetch"),
                         ("CORP-WS02", "Prefetch", 2, "Windows/Prefetch")]
        # a member kept in a folder of another name is a copy, read on its own
        assert any(a["name"] == "COPY.EXE-12345678.pf" for a in owed)
        _trace(case, _call(3, "PECmd -d exports/CORP-WS01/Windows/Prefetch --csv analysis/pf", tool="ez_pecmd"),
               _synthesis(4, "UNRESOLVABLE: Prefetch on CORP-WS02 — the collection profile of this "
                             "host excluded the folder entirely"))
        items = _states(case)
        assert ("CORP-WS01", "Prefetch") not in items
        assert items[("CORP-WS02", "Prefetch")]["state"] == "waived"

    def test_the_report_lists_each_unread_artifact_with_what_stands_for_it(self, tmp_path):
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case,
               _call(7, "EvtxECmd -f exports/CORP-WS01/System.evtx", success=False,
                     failure_class="tool_error", stderr="Invalid EVTX header signature"),
               _synthesis(11, "UNRESOLVABLE: Security.evtx — each host forwarded this channel to the "
                              "collector whose export was searched in full"))
        lines = av.gap_lines(case)
        assert ("- Not opened: `Security.evtx` at `Windows/System32/winevt/Logs/Security.evtx` on "
                "CORP-WS01, CORP-WS02: each host forwarded this channel to the collector whose "
                "export was searched in full") in lines
        assert ("- Not opened: `System.evtx` at `Windows/System32/winevt/Logs/System.evtx` on "
                "CORP-WS01: the read failed (call 7: Invalid EVTX header signature)") in lines
        assert ("- Not opened: `System.evtx` at `Windows/System32/winevt/Logs/System.evtx` on "
                "CORP-WS02: no read was attempted and no reason was recorded.") in lines
        assert any(l.startswith("- Nicht geöffnet: `SECURITY` unter ") and "weder ein Leseversuch" in l
                   for l in av.gap_lines(case, "de"))
        # a host's report lists that host's artifacts
        assert not any("CORP-WS01" in l for l in av.gap_lines(case, host="CORP-WS02"))

    def test_the_obligation_is_met_once_every_artifact_is_settled(self, tmp_path):
        from core.investigation_obligations import list_obligations
        case = _hosts_case(tmp_path, {"ws01_mft.csv": [(LOGS[0], "System.evtx", 5_242_880),
                                                       (LOGS[0], "Security.evtx", 20_971_520)]})
        _trace(case,
               _call(7, "EvtxECmd -f exports/CORP-WS01/System.evtx", success=False,
                     failure_class="tool_error", stderr="Invalid EVTX header signature"))
        ob = next(o for o in list_obligations(case) if o["id"] == "high_value_artifacts_examined")
        assert not ob["met"] and "1 whose read failed" in ob["detail"]
        _trace(case,
               _call(7, "EvtxECmd -f exports/CORP-WS01/System.evtx", success=False,
                     failure_class="tool_error", stderr="Invalid EVTX header signature"),
               _synthesis(9, "UNRESOLVABLE: Security.evtx — the channel was cleared before "
                             "collection; the clearing event is the finding"))
        ob = next(o for o in list_obligations(case) if o["id"] == "high_value_artifacts_examined")
        assert ob["met"] and "1 not opened with a recorded reason, 1 whose read failed" in ob["detail"]


@pytest.mark.usefixtures("todays_report_check")
class TestWhatIsNoReason:
    """A to-do list is no recorded reason: a negated or empty UNRESOLVABLE
    statement settles nothing, and one that names no listed artifact is
    said back."""

    def test_negated_and_empty_statements_settle_nothing(self, tmp_path):
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case, {
            "call_id": 4, "type": "reason_call", "tool": "reason_synthesize", "success": True,
            "conclusion": (
                "UNRESOLVABLE: none - every blocker is actionable: System.evtx on CORP-WS01 and "
                "CORP-WS02 must still be parsed with EvtxECmd\n"
                "BLOCKERS: Security.evtx on CORP-WS01 and CORP-WS02 not yet parsed; not "
                "unresolvable - extract each copy and parse it before the report"),
            "inputs": {"user_message": "System.evtx on CORP-WS02 could not be parsed yet - this "
                                       "is not unresolvable, a second export should work"}})
        state = av.high_value_state(case)
        assert {a["state"] for a in state["items"]} == {"open"}
        assert state["short_waivers"] == [] and state["unmatched_waivers"] == []

    def test_a_reason_that_names_no_listed_artifact_is_said_back(self, tmp_path):
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case, _synthesis(4, "UNRESOLVABLE: the System hive on CORP-WS01 — the exported copy "
                                   "is cut short at 4 KB and the parser rejects it"))
        state = av.high_value_state(case)
        assert _states(case)[("CORP-WS01", "SECURITY")]["state"] == "open"
        assert state["unmatched_waivers"] == [
            "the System hive on CORP-WS01 — the exported copy is cut short at 4 KB and the parser rejects it"]

    def test_a_host_named_in_the_reason_does_not_widen_the_waiver(self, tmp_path):
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case, _synthesis(4, "UNRESOLVABLE: System.evtx on CORP-WS02 — the placeholder is "
                                   "zero-filled here, unlike CORP-WS01 whose copy still has to be parsed"))
        items = _states(case)
        assert items[("CORP-WS02", "System.evtx")]["state"] == "waived"
        assert items[("CORP-WS01", "System.evtx")]["state"] == "open"

    def test_the_head_opening_a_sentence_inside_a_summary_line_starts_the_statement(self, tmp_path):
        # The prose before the head names the log in other words: the
        # subject is what follows the head, so the waiver matches.
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case, _synthesis(4, "Filtered the event log of CORP-WS02 for event 4624 and found two logons. "
                                   "UNRESOLVABLE: System.evtx [CORP-WS02] — the filter covered every logon; the "
                                   "service records left out do not bear on the question"))
        state = av.high_value_state(case)
        items = {(a["host"], a["name"]): a for a in state["items"]}
        assert items[("CORP-WS02", "System.evtx")]["state"] == "waived"
        assert items[("CORP-WS02", "System.evtx")]["reason"].startswith("the filter covered every logon")
        assert items[("CORP-WS01", "System.evtx")]["state"] == "open" and not state["unmatched_waivers"]

    def test_a_head_after_a_colon_keeps_the_subject_before_it(self, tmp_path):
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case, _synthesis(4, "System.evtx on CORP-WS02: UNRESOLVABLE: the placeholder is zero-filled "
                                   "and holds no record"))
        assert _states(case)[("CORP-WS02", "System.evtx")]["state"] == "waived"

    def test_a_negation_in_an_earlier_clause_does_not_void_the_statement(self, tmp_path):
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case, _synthesis(4, "The SECURITY hive is not recoverable; UNRESOLVABLE: SECURITY on "
                                   "CORP-WS01 — the exported hive is cut short at 4 KB and the parser "
                                   "rejects it"))
        assert _states(case)[("CORP-WS01", "SECURITY")]["state"] == "waived"

    def test_each_sentence_head_is_a_statement_and_the_line_keeps_its_own(self, tmp_path):
        # Two heads in one summary line waive both; a head inside a reason or
        # a section item starts its own statement and leaves the first one's
        # subject standing.
        two = ("UNRESOLVABLE: Security.evtx [CORP-WS01] — the scan read every record and the rest "
               "holds nothing of the day. UNRESOLVABLE: System.evtx [CORP-WS01] — the placeholder is "
               "zero-filled and holds no record")
        inner = ("UNRESOLVABLE: Security.evtx [CORP-WS02] — the scan read every record of the log "
                 "and the rest holds nothing of the day. "
                 "Unresolvable: the rest of the channel set, no parser is installed for it")
        section = ("UNRESOLVABLE:\n- System.evtx [CORP-WS02] — the placeholder is zero-filled and holds "
                   "no record. Unresolvable: the rest of the channel set, no parser is installed for it")
        for n, (text, waived) in enumerate((
                (two, {("CORP-WS01", "Security.evtx"), ("CORP-WS01", "System.evtx")}),
                (inner, {("CORP-WS02", "Security.evtx")}),
                (section, {("CORP-WS02", "System.evtx")}))):
            case = _hosts_case(tmp_path / str(n), TWO_HOSTS)
            _trace(case, _synthesis(4, text))
            items = _states(case)
            assert {k for k, a in items.items() if a["state"] == "waived"} == waived, text

    def test_a_negated_earlier_sentence_leaves_the_head_after_it(self, tmp_path):
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case, _synthesis(4, "The Security log is not unresolvable in general. UNRESOLVABLE: "
                                   "System.evtx [CORP-WS02] — the placeholder is zero-filled and holds "
                                   "no record"))
        items = _states(case)
        assert items[("CORP-WS02", "System.evtx")]["state"] == "waived"
        assert items[("CORP-WS02", "Security.evtx")]["state"] == "open"

    def test_a_head_in_emphasis_waives_only_its_artifact(self, tmp_path):
        # The prose before the head names another artifact: it stays open.
        case = _hosts_case(tmp_path, TWO_HOSTS)
        _trace(case, _synthesis(4, "System.evtx [CORP-WS01] was not parsed yet. **UNRESOLVABLE:** "
                                   "Security.evtx [CORP-WS01] — the scan read every record and the rest "
                                   "holds nothing of the day\n"
                                   "**UNRESOLVABLE**: Security.evtx [CORP-WS02] — the scan read every "
                                   "record and the rest holds nothing of the day"))
        items = _states(case)
        assert {k for k, a in items.items() if a["state"] == "waived"} == {
            ("CORP-WS01", "Security.evtx"), ("CORP-WS02", "Security.evtx")}

    def test_a_folder_on_a_volume_is_waived_by_its_name(self, tmp_path):
        case = _win10_case(tmp_path, pf_files=3)
        _trace(case, _synthesis(4, "UNRESOLVABLE: Prefetch — prefetching is switched off in this "
                                   "build and the folder holds only stale entries"))
        pf = next(a for a in av.high_value_state(case)["items"] if a["name"] == "Prefetch")
        assert pf["state"] == "waived" and pf["path"] == "mnt/host/fs/Windows/Prefetch"


class TestWhichHostACallRead:
    """A call that says nothing of its host reads every host's copy; one
    whose image the Evidence Links tie to a host, or that parses a copy
    extracted from that host's image, reads that host's."""

    def _linked_case(self, tmp_path, name="case"):
        case = _hosts_case(tmp_path / name, TWO_HOSTS)
        (case / ".atlas" / "evidence_links.json").write_text(json.dumps({
            "schema_version": "1.0", "entries": [
                {"label": "CORP-WS01", "kind": "disk", "path": "evidence/img01.raw"},
                {"label": "CORP-WS02", "kind": "disk", "path": "evidence/img02.raw"}]}),
            encoding="utf-8")
        return case

    def test_a_parse_of_a_copy_reads_the_host_it_was_extracted_from(self, tmp_path):
        case = self._linked_case(tmp_path)
        _trace(case,
               _call(3, f"icat -o 2048 {case}/evidence/img02.raw 4711", tool="tsk_icat",
                     evidence_ref="evidence/img02.raw",
                     stdout_excerpt=f"Output written to {case}/exports/Security.evtx"),
               _call(4, f"EvtxECmd -f {case}/exports/Security.evtx --csv {case}/analysis/sec"))
        items = _states(case)
        assert ("CORP-WS02", "Security.evtx") not in items
        assert items[("CORP-WS01", "Security.evtx")]["state"] == "open"

    def test_a_relative_case_directory_keeps_the_copys_host(self, tmp_path, monkeypatch):
        case = self._linked_case(tmp_path)
        _trace(case,
               _call(3, "icat -o 2048 evidence/img02.raw 4711", tool="tsk_icat",
                     evidence_ref="evidence/img02.raw",
                     stdout_excerpt="Output written to exports/Security.evtx"),
               _call(4, "EvtxECmd -f exports/Security.evtx --csv analysis/sec"))
        monkeypatch.chdir(case)
        items = {(a["host"], a["name"]) for a in av.high_value_state(".")["items"]}
        assert ("CORP-WS02", "Security.evtx") not in items and ("CORP-WS01", "Security.evtx") in items

    def test_a_copy_that_says_nothing_of_its_host_reads_every_hosts(self, tmp_path):
        case = self._linked_case(tmp_path)
        _trace(case, _call(4, "EvtxECmd -f exports/Security.evtx --csv analysis/sec"))
        assert not any(name == "Security.evtx" for _, name in _states(case))

    def test_a_case_directory_named_after_a_host_does_not_scope_every_call(self, tmp_path):
        case = self._linked_case(tmp_path, name="CORP-WS01_intrusion")
        _trace(case, _call(4, f"EvtxECmd -f {case}/exports/CORP-WS02/System.evtx --csv {case}/analysis/s"))
        items = _states(case)
        assert ("CORP-WS02", "System.evtx") not in items
        assert items[("CORP-WS01", "System.evtx")]["state"] == "open"

    def test_report_lines_leave_out_a_delivered_file_the_item_lines_name(self, tmp_path):
        case = _case(tmp_path, files=[("evidence/CORP-WS01/Security.evtx", 4096)])
        assert any("`Security.evtx`" in line for line in av.gap_lines(case))
        named = "- Not examined: `evidence/CORP-WS01/Security.evtx` (file); no content of it was read."
        assert not any("`Security.evtx`" in line for line in av.gap_lines(case, named=named))


def test_an_image_a_read_reached_is_not_called_untouched(tmp_path, monkeypatch):
    """The gaps' "no file inside it was read" line asks the read rule, not the
    ranked items: an image whose index lists only low-value entries, read by
    a grep of the image itself, is not called untouched; with only a listing
    in the trace it is."""
    import json
    from core.artifact_value import _GAP_T, _index_gap_lines
    from core.contents_index import _connect, _meta_set
    from core.execution_log import ExecutionLog
    from core.provenance import reset_cache
    root = tmp_path / "CASE-A"
    for sub in ("analysis", "evidence", ".atlas"):
        (root / sub).mkdir(parents=True)
    (root / "evidence" / "corp-ws01.raw").write_bytes(b"\0")
    con = _connect(root, create=True)
    _meta_set(con, "image:evidence/corp-ws01.raw",
              {"listed": True, "host": "", "entries": 2, "complete": True})
    con.commit()
    con.close()
    log = ExecutionLog()
    log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    reset_cache()
    tx = _GAP_T["en"]
    cid = log.record_tool_call("<py>:tsk_fls", True, False, 0, 0, stdout_excerpt="r/r 4: a.txt")
    log.annotate_tool_call(cid, args=json.dumps({"image_path": "evidence/corp-ws01.raw"}), mcp_tool="tsk_fls")
    assert any("no file inside it was read" in ln for ln in _index_gap_lines([], [], root, tx, ""))
    cid = log.record_tool_call("<py>:strings_strings_grep", True, False, 0, 0, stdout_excerpt="a hit")
    log.annotate_tool_call(cid, args=json.dumps({"file_path": "evidence/corp-ws01.raw", "pattern": "a"}),
                           mcp_tool="strings_strings_grep")
    reset_cache()
    assert not any("no file inside it was read" in ln for ln in _index_gap_lines([], [], root, tx, ""))


# ── which host a call read: the identity reader's images and entries, the
#    host cell's one mapping, a listing row the index holds ─────────────────

LINKS = [{"label": "CORP-WS01", "kind": "disk", "path": "evidence/img01.raw"},
         {"label": "CORP-WS02", "kind": "disk", "path": "evidence/img02.raw"}]
SEC = "Windows/System32/winevt/Logs/Security.evtx"
HIVE = "Users/john.roe/NTUSER.DAT"
ENTRIES = [{"path": "Users/jane.doe/NTUSER.DAT", "name": "NTUSER.DAT", "inode": "40-128-1", "volume": 2048,
            "size": 262_144},
           {"path": HIVE, "name": "NTUSER.DAT", "inode": "41-128-1", "volume": 2048, "size": 524_288}]
TWO_PROFILES = [(40, ".\\Users\\jane.doe", "NTUSER.DAT", 262_144), (41, ".\\Users\\john.roe", "NTUSER.DAT", 524_288)]


def _indexed_case(tmp_path, monkeypatch, *, links=LINKS, aliases=None, index=True):
    """A case with Evidence Links (the operator's alias rows as
    parse_evidence_links writes them), two image files, an empty trace and
    claim graph; the contents index on or off."""
    monkeypatch.setenv("ATLAS_CONTENTS_INDEX", "1" if index else "0")
    case = _case(tmp_path)
    (case / ".atlas" / "evidence_links.json").write_text(json.dumps(
        {"schema_version": "1.0", "entries": links, "aliases": aliases or {}}), encoding="utf-8")
    for d in ("evidence", "exports"):
        (case / d).mkdir(exist_ok=True)
    for img in ("img01.raw", "img02.raw"):
        (case / "evidence" / img).write_bytes(b"\0" * 512)
    return case


def _listing(case, fname, rows, header="EntryNumber,ParentPath,FileName,FileSize"):
    (case / "analysis" / fname).write_text(
        "\n".join([header] + [",".join(str(x) for x in r) for r in rows]) + "\n", encoding="utf-8")


def _index(case, rows, image="evidence/img01.raw", host="CORP-WS01", origin="image"):
    from core import contents_index as ci
    from core.evidence_identity import reset_cache
    con = ci._connect(case, create=True)
    ci._insert_entries(con, host, image, rows, origin)
    ci._meta_set(con, f"image:{image}", {"listed": 1, "complete": 1, "host": host, "volumes": [2048],
                                         "readable": image})
    con.commit()
    con.close()
    reset_cache()


def _mount(case, *stems, files=()):
    from core.mount_plan import save_mount_plan
    images = []
    for stem in stems:
        fs = case / "mnt" / stem / "fs"
        fs.mkdir(parents=True, exist_ok=True)
        for rel, size in files:
            f = fs / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(b"regf" + b"\0" * 64)
            os.truncate(f, size)
        images.append({"path": str(case / "evidence" / f"{stem}.raw"), "stem": stem, "status": "mounted",
                       "mount_result": {"success": True, "mount_point": str(fs)}})
    save_mount_plan(case, {"images": images})


def _copy(case, rel, size):
    f = case / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(b"regf" + b"\0" * 64)
    os.truncate(f, size)
    return f


def _rows(case, name, source=None):
    """(host, place, source kind, state) of the open, failed or waived rows
    of ``name``; a read row is absent."""
    from core.evidence_identity import reset_cache
    reset_cache()
    av._HV_MEMO.clear()
    return sorted((i["host"], i.get("path") or i.get("lpath"), i["source"].split(":")[0], i["state"])
                  for i in av.high_value_state(case)["items"]
                  if i["name"] == name and (source is None or i["source"].startswith(source)))


class TestWhichHostAResolvedReadIs:
    """A call's host is also what the identity reader resolved for it: the
    image behind a mount whose folder spells no host, and the entry a
    registered copy came from. Without links a call that says nothing of
    its host still reads every host's."""

    def test_a_read_through_a_linked_mount_leaves_the_other_hosts_row_open(self, tmp_path, monkeypatch):
        case = _indexed_case(tmp_path, monkeypatch, index=False)
        _listing(case, "ws01_mft.csv", [(40, LOGS[0], "Security.evtx", 20_971_520)])
        _mount(case, "img02", files=[(SEC, 20_971_520)])
        f = case / "mnt" / "img02" / "fs" / SEC
        _trace(case, _call(5, f"EvtxECmd -f {f} --csv {case}/analysis/sec", evidence_ref=f"/mnt/img02/fs/{SEC}"))
        assert _rows(case, "Security.evtx") == [("CORP-WS01", SEC, "listing", "open")]

    def test_without_links_a_mount_read_is_hostless_and_credits_every_row(self, tmp_path, monkeypatch):
        case = _indexed_case(tmp_path, monkeypatch, links=[], index=False)
        _listing(case, "ws01_mft.csv", [(40, LOGS[0], "Security.evtx", 20_971_520)])
        _mount(case, "img02", files=[(SEC, 20_971_520)])
        f = case / "mnt" / "img02" / "fs" / SEC
        _trace(case, _call(5, f"EvtxECmd -f {f} --csv {case}/analysis/sec"))
        assert _rows(case, "Security.evtx") == []

    def test_a_bare_name_copy_from_one_image_reads_that_volumes_file_only(self, tmp_path, monkeypatch):
        case = _indexed_case(tmp_path, monkeypatch, index=False)
        _mount(case, "img01", "img02", files=[("Windows/System32/config/SYSTEM", 4_980_736)])
        _trace(case, _call(3, "icat -o 2048 evidence/img01.raw 1234", tool="tsk_icat", evidence_ref="evidence/img01.raw",
                           stdout_excerpt="Output written to exports/SYSTEM"),
               _call(4, "RECmd -f exports/SYSTEM --csv analysis/sys", tool="ez_recmd_hive"))
        assert _rows(case, "SYSTEM") == [("CORP-WS02", "mnt/img02/fs/Windows/System32/config/SYSTEM", "mount", "open")]

    def test_a_parse_of_a_registered_copy_is_its_entrys_hosts(self, tmp_path, monkeypatch):
        from core import contents_index as ci
        case = _indexed_case(tmp_path, monkeypatch)
        _listing(case, "corp-ws02_mft.csv", [(41, ".\\Users\\john.roe", "NTUSER.DAT", 786_432)])
        _index(case, [ENTRIES[1]])
        eid = ci.find(case, name="NTUSER.DAT")["rows"][0]["id"]
        _copy(case, "exports/rec/Users/john.roe/NTUSER.DAT", 524_288)
        ci.record_copy(case, "exports/rec/Users/john.roe/NTUSER.DAT", eid, 3, 524_288)
        _trace(case, _call(4, "RECmd -f exports/rec/Users/john.roe/NTUSER.DAT --csv analysis/out", tool="ez_recmd_hive"))
        assert _rows(case, "NTUSER.DAT") == [("CORP-WS02", HIVE, "listing", "open")]


class TestAListingHostCellIsTheCasesLabel:
    """A listing's host cell goes through the index's one mapping
    (core.contents_index._HostMap): any name an argument may give the host
    (an alias row), else the one label whose name forms spell it. A cell no
    mapping names stays as written, and a mount read of its machine leaves
    its row open: the remedy is an alias row in the brief."""

    def _cell_case(self, tmp_path, monkeypatch, cell, links=LINKS, aliases=None, rows=()):
        case = _indexed_case(tmp_path, monkeypatch, links=links, aliases=aliases, index=False)
        _listing(case, "listing.csv", [(cell, LOGS[0], "Security.evtx", 20_971_520), *rows],
                 header="Host,ParentPath,FileName,FileSize")
        _mount(case, "img01", files=[(SEC, 20_971_520)])
        f = case / "mnt" / "img01" / "fs" / SEC
        _trace(case, _call(5, f"EvtxECmd -f {f} --csv {case}/analysis/sec", evidence_ref="/mnt/img01/fs/x"))
        return case

    def test_a_labels_short_form_is_the_label_and_read_by_its_mount(self, tmp_path, monkeypatch):
        case = self._cell_case(tmp_path, monkeypatch, "WS01", rows=[("CORP-WS02", LOGS[0], "Security.evtx", 20_971_520)])
        assert {v["host"] for v in av.known_artifacts(case).values()
                if v["name"] == "Security.evtx"} == {"CORP-WS01", "CORP-WS02"}
        assert _rows(case, "Security.evtx") == [("CORP-WS02", SEC, "listing", "open")]

    def test_an_alias_cell_is_the_aliased_host(self, tmp_path, monkeypatch):
        links = LINKS + [{"label": "WKS-A", "kind": "alias", "path": "", "alias_of": "CORP-WS01"}]
        case = self._cell_case(tmp_path, monkeypatch, "WKS-A", links=links, aliases={"WKS-A": "CORP-WS01"},
                               rows=[("CORP-WS02", LOGS[0], "Security.evtx", 20_971_520)])
        assert _rows(case, "Security.evtx") == [("CORP-WS02", SEC, "listing", "open")]

    def test_an_alias_settles_a_cell_two_labels_spell(self, tmp_path, monkeypatch):
        links = [{"label": "CORP-WS01", "kind": "disk", "path": "evidence/img01.raw"},
                 {"label": "LAB-WS01", "kind": "disk", "path": "evidence/img02.raw"},
                 {"label": "WS01", "kind": "alias", "path": "", "alias_of": "CORP-WS01"}]
        case = self._cell_case(tmp_path, monkeypatch, "WS01", links=links, aliases={"WS01": "CORP-WS01"})
        assert _rows(case, "Security.evtx") == []

    def test_a_cell_two_labels_spell_stays_as_written(self, tmp_path, monkeypatch):
        links = [{"label": "CORP-WS01", "kind": "disk", "path": "evidence/img01.raw"},
                 {"label": "LAB-WS01", "kind": "disk", "path": "evidence/img02.raw"}]
        case = self._cell_case(tmp_path, monkeypatch, "WS01", links=links)
        assert _rows(case, "Security.evtx") == [("WS01", SEC, "listing", "open")]

    def test_a_cell_nothing_names_stays_as_written(self, tmp_path, monkeypatch):
        case = self._cell_case(tmp_path, monkeypatch, "DESKTOP-7Q2Z")
        assert _rows(case, "Security.evtx") == [("DESKTOP-7Q2Z", SEC, "listing", "open")]

    def test_a_call_spelling_the_alias_reads_the_labels_row(self, tmp_path, monkeypatch):
        links = LINKS + [{"label": "WKS-A", "kind": "alias", "path": "", "alias_of": "CORP-WS01"}]
        case = _indexed_case(tmp_path, monkeypatch, links=links, aliases={"WKS-A": "CORP-WS01"}, index=False)
        _listing(case, "listing.csv", [("WKS-A", LOGS[0], "Security.evtx", 20_971_520)],
                 header="Host,ParentPath,FileName,FileSize")
        rel = f"evidence/WKS-A/C/{SEC}"
        _copy(case, rel, 20_971_520)
        _trace(case, _call(5, f"EvtxECmd -f {rel} --csv analysis/sec", evidence_ref=rel))
        calls, _ = av._trace_calls(case)
        av._attribute_hosts(calls, av._case_hosts(case), case)
        assert calls[0]["hosts"] == {"wks-a", "corp-ws01"}
        assert _rows(case, "Security.evtx") == []

    def test_a_listing_file_named_by_an_alias_is_the_labels(self, tmp_path, monkeypatch):
        # No host column: the file name's host goes through the same mapping
        # as a cell, so the rows meet the index's entries and the label's mount.
        links = LINKS + [{"label": "WKS-A", "kind": "alias", "path": "", "alias_of": "CORP-WS01"}]
        case = _indexed_case(tmp_path, monkeypatch, links=links, aliases={"WKS-A": "CORP-WS01"})
        _listing(case, "wks-a_mft.csv", TWO_PROFILES)
        _index(case, ENTRIES)
        assert sorted((v["host"], v["source"].split(":")[0], v.get("index_id") is not None)
                      for v in av.known_artifacts(case).values()
                      if v["name"] == "NTUSER.DAT") == [("CORP-WS01", "listing", True)] * 2
        case = _indexed_case(tmp_path / "m", monkeypatch, links=links, aliases={"WKS-A": "CORP-WS01"},
                             index=False)
        _listing(case, "wks-a_mft.csv", [(200, LOGS[0], "Security.evtx", 20_971_520)])
        _mount(case, "img01", files=[(SEC, 20_971_520)])
        f = case / "mnt" / "img01" / "fs" / SEC
        _trace(case, _call(5, f"EvtxECmd -f {f} --csv {case}/analysis/sec", evidence_ref="/mnt/img01/fs/x"))
        assert _rows(case, "Security.evtx") == []

    def test_an_absence_claimed_on_an_alias_meets_the_labels_index_rows(self, tmp_path, monkeypatch):
        links = LINKS + [{"label": "WKS-A", "kind": "alias", "path": "", "alias_of": "CORP-WS01"}]
        case = _indexed_case(tmp_path, monkeypatch, links=links, aliases={"WKS-A": "CORP-WS01"})
        _index(case, ENTRIES + [{"path": "Windows/Temp/install.log", "name": "install.log", "inode": "52-128-1",
                                 "volume": 2048, "size": 8192}])
        (case / ".atlas" / "claim_graph.json").write_text(json.dumps({
            "schema_version": "1.0", "edges": [], "nodes": {"C0001": {
                "id": "C0001", "kind": "claim", "status": "new", "host": "WKS-A",
                "statement": "No install.log is present on WKS-A"}}}), encoding="utf-8")
        clashes = av.contradicted_absence_claims(case)
        assert [c["artifact"] for c in clashes] == ["install.log"]


class TestAListingRowTheIndexHolds:
    """A listing row and the index's entry of its image at one host and
    inner path are one file: the row keeps its listing source (it is owed),
    carries the entry and the larger size, and is read by the entry or by a
    case file at its inner path on its host, never by a copy that shares
    only its name."""

    @pytest.mark.parametrize("lsize,isize", [(524_288, 786_432), (786_432, 524_288), (524_288, 524_288),
                                             (0, 524_288)])
    def test_the_row_keeps_its_source_with_the_entry_and_the_larger_size(self, tmp_path, monkeypatch, lsize, isize):
        case = _indexed_case(tmp_path, monkeypatch)
        _listing(case, "ws01_mft.csv", [(41, ".\\Users\\john.roe", "NTUSER.DAT", lsize)])
        _index(case, [{**ENTRIES[1], "size": isize}])
        rows = [v for v in av.known_artifacts(case).values() if v["name"] == "NTUSER.DAT"]
        assert [(v["source"], v.get("index_id") is not None, v["size"]) for v in rows] == [
            ("listing:ws01_mft.csv", True, max(lsize, isize))]

    def test_a_directory_and_a_volume_origin_entry_give_the_row_no_entry(self, tmp_path, monkeypatch):
        case = _indexed_case(tmp_path, monkeypatch)
        _listing(case, "ws01_mft.csv", [(41, ".\\Users\\john.roe", "NTUSER.DAT", 524_288),
                                        (50, ".\\Windows", "Prefetch", 0)])
        _index(case, [{"path": "Windows/Prefetch", "name": "Prefetch", "inode": "50-144-1", "volume": 2048,
                       "size": 0, "is_dir": 1}])
        _index(case, [ENTRIES[1]], origin="volume")
        listed = [v for v in av.known_artifacts(case).values() if v["source"].startswith("listing:")]
        assert {v["name"] for v in listed} == {"NTUSER.DAT", "Prefetch"}
        assert all(v.get("index_id") is None for v in listed)

    def test_a_registered_copy_and_an_icat_read_their_own_entrys_row(self, tmp_path, monkeypatch):
        from core import contents_index as ci
        case = _indexed_case(tmp_path, monkeypatch)
        _listing(case, "ws01_mft.csv", TWO_PROFILES)
        _index(case, ENTRIES)
        ids = {r["path"]: r["id"] for r in ci.find(case, name="NTUSER.DAT")["rows"]}
        _copy(case, "exports/NTUSER.DAT", 524_288)
        ci.record_copy(case, "exports/NTUSER.DAT", ids[HIVE], 3, 524_288)
        parse = _call(4, "RECmd -f exports/NTUSER.DAT --csv analysis/out", tool="ez_recmd_hive")
        _trace(case, parse)
        assert _rows(case, "NTUSER.DAT") == [("CORP-WS01", "Users/jane.doe/NTUSER.DAT", "listing", "open")]
        _trace(case, parse, _call(6, "icat -o 2048 evidence/img01.raw 40", tool="tsk_icat",
                                  evidence_ref="evidence/img01.raw"))
        assert _rows(case, "NTUSER.DAT") == []

    def test_a_copy_nobody_registered_reads_neither_row(self, tmp_path, monkeypatch):
        case = _indexed_case(tmp_path, monkeypatch)
        _listing(case, "ws01_mft.csv", TWO_PROFILES)
        _index(case, ENTRIES)
        _trace(case, _call(4, "RECmd -f exports/NTUSER.DAT --csv analysis/out", tool="ez_recmd_hive"))
        assert [r[3] for r in _rows(case, "NTUSER.DAT", source="listing:")] == ["open", "open"]

    def _triage_case(self, tmp_path, monkeypatch, folder="triage01", label="CORP-WS01"):
        """CORP-WS01's indexed image and listing beside a triage tree of
        ``label`` holding john's hive at the row's inner path."""
        links = [{"label": "CORP-WS01", "kind": "disk", "path": "evidence/img01.raw"},
                 {"label": label, "kind": "triage", "path": f"evidence/{folder}"}]
        case = _indexed_case(tmp_path, monkeypatch, links=links)
        rel = f"evidence/{folder}/C/{HIVE}"
        _copy(case, rel, 524_288)
        _listing(case, "corp-ws01_mft.csv", TWO_PROFILES)
        _index(case, ENTRIES)
        return case, rel

    def test_the_triage_copy_at_the_inner_path_reads_the_row(self, tmp_path, monkeypatch):
        case, rel = self._triage_case(tmp_path, monkeypatch)
        _trace(case, _call(4, f"RECmd -f {rel} --csv analysis/out", tool="ez_recmd_hive", evidence_ref=rel))
        assert _rows(case, "NTUSER.DAT", source="listing:") == [
            ("CORP-WS01", "Users/jane.doe/NTUSER.DAT", "listing", "open")]

    def test_a_failed_parse_of_the_triage_copy_settles_the_row_as_failed(self, tmp_path, monkeypatch):
        case, rel = self._triage_case(tmp_path, monkeypatch)
        _trace(case, {**_call(4, f"RECmd -f {rel} --csv analysis/out", tool="ez_recmd_hive", evidence_ref=rel),
                      "success": False, "exit_code": 1, "stderr": "the hive is dirty"})
        john = next(i for i in av.high_value_state(case)["items"] if i.get("lpath") == HIVE)
        assert (john["state"], john["call_id"], john["reason"]) == ("failed", 4, "the hive is dirty")

    def test_a_page_of_the_triage_copy_is_a_read_in_part(self, tmp_path, monkeypatch):
        case, rel = self._triage_case(tmp_path, monkeypatch)
        _trace(case, {**_call(7, f"strings_read_text -f {rel}", tool="strings_read_text", evidence_ref=rel),
                      "scan": {"done": 100, "total": 5000, "from": [0, 0], "to": [1, 100], "end": False}})
        john = next(i for i in av.high_value_state(case)["items"] if i.get("lpath") == HIVE)
        assert john["state"] == "open" and john["read_in_part"]["call_id"] == 7

    def test_another_hosts_triage_tree_at_the_same_inner_path_does_not(self, tmp_path, monkeypatch):
        case, rel = self._triage_case(tmp_path, monkeypatch, folder="triage02", label="CORP-WS02")
        _trace(case, _call(4, f"RECmd -f {rel} --csv analysis/out", tool="ez_recmd_hive", evidence_ref=rel))
        assert ("CORP-WS01", HIVE, "listing", "open") in _rows(case, "NTUSER.DAT")

    def test_a_read_through_the_other_hosts_mount_leaves_the_row_open(self, tmp_path, monkeypatch):
        case = _indexed_case(tmp_path, monkeypatch)
        for n in ("01", "02"):
            _listing(case, f"corp-ws{n}_mft.csv", [(200, LOGS[0], "Security.evtx", 20_971_520)])
            _index(case, [{"path": SEC, "name": "Security.evtx", "inode": "200-128-1", "volume": 2048,
                           "size": 20_971_520}], image=f"evidence/img{n}.raw", host=f"CORP-WS{n}")
        _mount(case, "img02", files=[(SEC, 20_971_520)])
        f = case / "mnt" / "img02" / "fs" / SEC
        _trace(case, _call(5, f"EvtxECmd -f {f} --csv {case}/analysis/sec"))
        assert _rows(case, "Security.evtx") == [("CORP-WS01", SEC, "listing", "open")]

    def test_rows_of_the_entry_in_a_joined_table_are_parsed_and_still_owed(self, tmp_path, monkeypatch):
        from core import contents_index as ci
        from core.investigation_obligations import _artifact_value_obligations
        case = _indexed_case(tmp_path, monkeypatch)
        _listing(case, "corp-ws01_mft.csv", [(200, LOGS[0], "Security.evtx", 20_971_520)])
        _index(case, [{"path": SEC, "name": "Security.evtx", "inode": "200-128-1", "volume": 2048,
                       "size": 20_971_520},
                      {"path": "Windows/System32/config/SYSTEM", "name": "SYSTEM", "inode": "90-128-1",
                       "volume": 2048, "size": 4_980_736}])
        con = ci._connect(case)
        eid = con.execute("SELECT id FROM entries WHERE name = 'Security.evtx'").fetchone()[0]
        con.execute("INSERT INTO sources (export, host, source_path, entry_id, rows, first, last, kinds, channels) "
                    "VALUES (?,?,?,?,?,?,?,?,?)", ("analysis/sec.csv", "CORP-WS01", SEC, eid, 10, "", "", "{}", "{}"))
        con.commit()
        con.close()
        row = next(i for i in av.high_value_state(case)["items"] if i["name"] == "Security.evtx")
        assert (row["state"], row["parsed_into"], row["source"]) == ("open", "analysis/sec.csv", "listing:corp-ws01_mft.csv")
        assert not any("Security.evtx" in ln and "no read was attempted" in ln for ln in av.gap_lines(case))
        duty = [o for o in _artifact_value_obligations(case) if o["id"] == "high_value_artifacts_examined"]
        assert len(duty) == 1 and not duty[0]["met"]
        assert "Security.evtx" in duty[0]["detail"] and "SYSTEM" not in duty[0]["detail"]

    def test_a_read_by_the_entry_counts_its_host_as_read_inside_the_image(self, tmp_path, monkeypatch):
        from core import contents_index as ci
        from core.artifact_value import _GAP_T, _index_gap_lines
        case = _indexed_case(tmp_path, monkeypatch)
        _listing(case, "ws01_mft.csv", [(41, ".\\Users\\john.roe", "NTUSER.DAT", 524_288)])
        _index(case, [{**ENTRIES[1], "size": 786_432}])
        eid = ci.find(case, name="NTUSER.DAT")["rows"][0]["id"]
        _copy(case, "exports/NTUSER.DAT", 786_432)
        ci.record_copy(case, "exports/NTUSER.DAT", eid, 3, 786_432)
        _trace(case, _call(4, "RECmd -f exports/NTUSER.DAT --csv analysis/out", tool="ez_recmd_hive"))
        state = av.high_value_state(case)
        assert (state["read"], state["read_hosts"]) == (1, ["CORP-WS01"])
        assert not any("no file inside it was read" in ln
                       for ln in _index_gap_lines([], state["read_hosts"], case, _GAP_T["en"], ""))

    def test_a_read_of_the_triage_copy_alone_leaves_the_image_untouched(self, tmp_path, monkeypatch):
        from core.artifact_value import _GAP_T, _index_gap_lines
        case, rel = self._triage_case(tmp_path, monkeypatch)
        _trace(case, _call(4, f"RECmd -f {rel} --csv analysis/out", tool="ez_recmd_hive", evidence_ref=rel))
        state = av.high_value_state(case)
        assert state["read_hosts"] == []
        assert any("no file inside it was read" in ln
                   for ln in _index_gap_lines([], state["read_hosts"], case, _GAP_T["en"], ""))


def test_the_srum_class_is_the_store_in_its_own_folder_not_a_binary_named_like_it():
    """The usage store and its logs sit in the service's folder; a library or
    a service binary with "srum" in its name holds no usage data and must
    not count as the class's files (it would gate the end and skew the
    yield order)."""
    srum = "per-process network byte counts — data volume moved"
    assert av.artifact_score("Windows/System32/sru/SRUDB.dat", 4096)[1] == srum
    assert av.artifact_score("Windows/System32/sru/SRU00001.log", 4096)[1] == srum
    assert av.artifact_score("SRUDB.dat", 4096)[1] == srum
    for binary in ("Windows/System32/srumsvc.dll", "Windows/System32/srumapi.dll", "srumsvc.dll"):
        assert av.artifact_score(binary, 4096)[1] != srum, binary


# ── Defender's quarantine: entries read as their Quarantine folder ─────────

QUARANTINE = "ProgramData/Microsoft/Windows Defender/Quarantine"
Q_ENTRIES = ("{80001234-0000-0000-ABCD-0123456789AB}", "{80005678-0000-0000-0123-456789ABCDEF}")


def _quarantine_case(tmp_path, calls=()):
    """A mounted volume holding a Defender quarantine with two entries and
    a GUID-named file that is none; ``calls``: (tool, arguments) of the trace."""
    from core.mount_plan import save_mount_plan
    case = _case(tmp_path)
    fs = case / "mnt" / "host" / "fs"
    entries = fs / QUARANTINE / "Entries"
    entries.mkdir(parents=True)
    for name in Q_ENTRIES:
        (entries / name).write_bytes(b"\xd3\x45" * 200)
    (entries / "{3f2b8c1e-9a4d-4e7b-8c2f-1a2b3c4d5e6f}").write_bytes(b"\x00" * 400)
    (case / "evidence").mkdir(exist_ok=True)
    (case / "evidence" / "host.E01").write_bytes(b"EVF" * 16)
    save_mount_plan(case, {"images": [{
        "path": str(case / "evidence" / "host.E01"), "stem": "host", "status": "mounted",
        "mount_result": {"success": True, "mount_point": str(fs)}}]})
    (case / "analysis" / "CASE_trace.json").write_text(json.dumps([
        {"type": "tool_call", "call_id": n, "cmd": f"<py>:{tool}", "mcp_tool": tool, "success": True,
         "args": json.dumps(args)} for n, (tool, args) in enumerate(calls, start=1)]), encoding="utf-8")
    return case


class TestDefenderQuarantineIsOneFolderToRead:
    def test_an_entry_scores_by_its_name_shape_and_folds_into_the_quarantine_folder(self):
        assert av.artifact_score(Q_ENTRIES[0])[0] == 72 and "quarantine" in av.artifact_score(Q_ENTRIES[0])[1]
        assert av.artifact_score(Q_ENTRIES[0].lower(), 4096)[0] == 72
        # A GUID of another shape, or the shape inside a longer name, is no entry.
        assert av.artifact_score("{3f2b8c1e-9a4d-4e7b-8c2f-1a2b3c4d5e6f}")[0] == 0
        assert av.artifact_score(Q_ENTRIES[0] + ".bak")[0] == 0
        unit = av._family_unit({"name": Q_ENTRIES[0], "host": "CORP-WS01", "key": "k",
                                "path": f"mnt/host/fs/{QUARANTINE}/Entries/{Q_ENTRIES[0]}"})
        assert unit["name"] == "Quarantine" and unit["path"] == f"mnt/host/fs/{QUARANTINE}"
        assert unit["kind"] == "directory" and unit["score_as"] == Q_ENTRIES[0]
        # An entry-shaped name kept in a folder of another name is read on its own.
        assert av._family_unit({"name": Q_ENTRIES[0], "path": f"mnt/host/fs/Users/jane.doe/{Q_ENTRIES[0]}"}) is None

    def test_the_volume_owes_the_folder_once_with_its_entries_counted(self, tmp_path):
        owed = [a for a in av.unexamined_high_value(_quarantine_case(tmp_path), limit=50) if a["name"] == "Quarantine"]
        assert len(owed) == 1 and owed[0]["kind"] == "directory" and owed[0]["size"] == 2
        assert owed[0]["score"] == 72 and owed[0]["path"] == f"mnt/host/fs/{QUARANTINE}"

    @pytest.mark.parametrize("given", [QUARANTINE, QUARANTINE + "/Entries", f"{QUARANTINE}/Entries/{Q_ENTRIES[1]}"])
    def test_a_read_of_the_folder_its_entries_folder_or_one_entry_credits_it(self, tmp_path, given):
        case = _quarantine_case(tmp_path, calls=[
            ("misc_defender_quarantine", {"quarantine_path": f"mnt/host/fs/{given}"})])
        assert "Quarantine" not in {a["name"] for a in av.unexamined_high_value(case, limit=50)}

    def test_a_listing_of_the_folder_does_not_credit_it(self, tmp_path):
        case = _quarantine_case(tmp_path, calls=[
            ("misc_list_evidence_dir", {"directory": f"mnt/host/fs/{QUARANTINE}/Entries"})])
        assert "Quarantine" in {a["name"] for a in av.unexamined_high_value(case, limit=50)}


class TestThumbnailCachesAndTheSearchIndex:
    EXPLORER = "Users/jane.doe/AppData/Local/Microsoft/Windows/Explorer"

    def test_the_stores_score(self):
        assert av.artifact_score("Windows.db")[0] == 68
        assert av.artifact_score("thumbcache_idx.db")[0] == 66
        assert av.artifact_score("thumbcache_wide_alternate.db")[0] == 66
        assert av.artifact_score("Windows-gather.db")[0] == 0          # not read: its layout is not known here
        assert av.artifact_score("Thumbs.db")[0] == 0

    def test_a_cache_folds_into_the_explorer_folder_and_scores_as_its_member(self):
        unit = av._family_unit({"name": "thumbcache_idx.db", "host": "CORP-WS01", "key": "k",
                                "path": f"mnt/host/fs/{self.EXPLORER}/thumbcache_idx.db"})
        assert unit["name"] == "Explorer" and unit["kind"] == "directory"
        assert unit["path"] == f"mnt/host/fs/{self.EXPLORER}"
        assert av.artifact_score(unit["score_as"])[0] == 66
        assert av._family_unit({"name": "thumbcache_256.db",
                                "path": "mnt/host/fs/Users/jane.doe/thumbcache_256.db"}) is None

    def test_the_volume_knows_the_explorer_folder_and_the_index_by_path(self, tmp_path):
        case = _win10_case(tmp_path)
        fs = case / "mnt" / "host" / "fs"
        explorer = fs / self.EXPLORER
        explorer.mkdir(parents=True)
        (explorer / "thumbcache_256.db").write_bytes(b"CMMM" + b"\x00" * 64)
        index = fs / "ProgramData" / "Microsoft" / "Search" / "Data" / "Applications" / "Windows"
        index.mkdir(parents=True)
        (index / "Windows.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * 100)
        known = av.known_artifacts(case)
        assert _by_name(known, "windows.db")["path"].endswith("Applications/Windows/Windows.db")
        assert _by_name(known, "explorer")["kind"] == "directory"
