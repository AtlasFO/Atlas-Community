"""Tests for tools/strings_tools.py."""
import pytest
from unittest.mock import patch


@pytest.fixture(autouse=True)
def mock_run(run_ok):
    with patch("tools.strings_tools.run", return_value=run_ok) as m:
        yield m


class TestStringsExtract:
    @pytest.fixture(autouse=True)
    def mock_path(self):
        with patch("tools.strings_tools.os.path.exists", return_value=True), \
             patch("core.paths.resolve_path_ci", side_effect=lambda p: (p, False)):
            yield

    def test_strings_extract_basic(self, mock_run):
        from tools.strings_tools import strings_extract
        strings_extract("/malware/sample.exe")
        cmd = mock_run.call_args[0][0]
        assert "strings" in cmd

    def test_min_length_applied(self, mock_run):
        from tools.strings_tools import strings_extract
        strings_extract("/malware/sample.exe", min_length=10)
        cmd = mock_run.call_args[0][0]
        assert "10" in cmd

    def test_output_path_evidence_blocked(self):
        from tools.strings_tools import strings_extract
        with pytest.raises(Exception):
            strings_extract("/malware/sample.exe", output_path="/cases/example/evidence/strings.txt")

    def test_output_path_safe(self, mock_run, tmp_path):
        from tools.strings_tools import strings_extract
        out = str(tmp_path / "strings.txt")
        strings_extract("/malware/sample.exe", output_path=out)
        assert mock_run.called


class TestStringsGrep:
    @pytest.fixture(autouse=True)
    def mock_path(self):
        with patch("tools.strings_tools.os.path.exists", return_value=True), \
             patch("core.paths.resolve_path_ci", side_effect=lambda p: (p, False)):
            yield

    def test_grep_pattern(self, mock_run):
        from tools.strings_tools import strings_grep
        mock_run.return_value = {**mock_run.return_value, "stdout": "http://evil.com\nftp://also.evil"}
        strings_grep("/malware/sample.exe", "http")
        assert mock_run.called

    def test_grep_runs_ascii_and_unicode_passes(self, mock_run):
        from tools.strings_tools import strings_grep
        strings_grep("/malware/sample.exe", "http")
        cmds = [c.args[0] for c in mock_run.call_args_list]
        assert len(cmds) == 2
        assert "-el" not in cmds[0]
        assert "-el" in cmds[1]

    def test_grep_matches_utf16le_only_strings(self, mock_run, run_ok):
        from tools.strings_tools import strings_grep

        def fake_run(cmd, **kw):
            if "-el" in cmd:
                return {**run_ok, "stdout": "http://utf16.evil\nnothing here"}
            return {**run_ok, "stdout": "plain ascii line"}

        mock_run.side_effect = fake_run
        result = strings_grep("/evidence/memdump.raw", "http")
        assert result["success"] is True
        assert result["match_count"] == 1
        assert result["ascii_match_count"] == 0
        assert result["unicode_match_count"] == 1
        assert result["matches"] == ["http://utf16.evil"]

    def test_grep_combines_both_encodings(self, mock_run, run_ok):
        from tools.strings_tools import strings_grep

        def fake_run(cmd, **kw):
            if "-el" in cmd:
                return {**run_ok, "stdout": "evil.com/unicode"}
            return {**run_ok, "stdout": "evil.com/ascii\nbenign"}

        mock_run.side_effect = fake_run
        result = strings_grep("/evidence/memdump.raw", r"evil\.com")
        assert result["match_count"] == 2
        assert result["ascii_match_count"] == 1
        assert result["unicode_match_count"] == 1
        assert result["matches"] == ["evil.com/ascii", "evil.com/unicode"]

    def test_grep_schema_backward_compatible(self, mock_run):
        from tools.strings_tools import strings_grep
        mock_run.return_value = {**mock_run.return_value, "stdout": "http://evil.com"}
        result = strings_grep("/malware/sample.exe", "http")
        for key in ("success", "file", "pattern", "match_count", "matches"):
            assert key in result

    def test_grep_invalid_regex(self, mock_run):
        from tools.strings_tools import strings_grep
        result = strings_grep("/malware/sample.exe", "http[")
        assert result["success"] is False
        assert "Invalid regex" in result["error"]

    def test_grep_both_passes_failed(self, mock_run, run_fail):
        from tools.strings_tools import strings_grep
        mock_run.return_value = run_fail
        mock_run.side_effect = None
        result = strings_grep("/malware/sample.exe", "http")
        assert result["success"] is False

    def test_grep_one_pass_failed_still_succeeds(self, mock_run, run_ok, run_fail):
        from tools.strings_tools import strings_grep

        def fake_run(cmd, **kw):
            if "-el" in cmd:
                return run_fail
            return {**run_ok, "stdout": "http://evil.com"}

        mock_run.side_effect = fake_run
        result = strings_grep("/malware/sample.exe", "http")
        assert result["success"] is True
        assert result["matches"] == ["http://evil.com"]


class TestFileIdentify:
    def test_file_identify(self, mock_run):
        from tools.strings_tools import file_identify
        file_identify("/malware/sample.exe")
        cmd = mock_run.call_args[0][0]
        assert "file" in cmd

    def test_file_identify_directory(self, mock_run, tmp_path):
        from tools.strings_tools import file_identify_directory
        file_identify_directory(str(tmp_path))
        cmd = mock_run.call_args[0][0]
        assert "file" in cmd


class TestHexdump:
    def test_hexdump_basic(self, mock_run):
        from tools.strings_tools import hexdump
        hexdump("/malware/sample.exe")
        cmd = mock_run.call_args[0][0]
        assert "hexdump" in cmd

    def test_hexdump_length(self, mock_run):
        from tools.strings_tools import hexdump
        hexdump("/malware/sample.exe", length=512)
        cmd = mock_run.call_args[0][0]
        assert "512" in cmd or any("512" in str(a) for a in cmd)

    def test_xxd_dump(self, mock_run):
        from tools.strings_tools import xxd_dump
        xxd_dump("/malware/sample.exe")
        cmd = mock_run.call_args[0][0]
        assert "xxd" in cmd


class TestExiftool:
    def test_exiftool_metadata(self, mock_run):
        from tools.strings_tools import exiftool_metadata
        exiftool_metadata("/evidence/document.pdf")
        cmd = mock_run.call_args[0][0]
        assert "exiftool" in cmd

    def test_exiftool_batch(self, mock_run, tmp_path):
        from tools.strings_tools import exiftool_batch
        exiftool_batch(str(tmp_path))
        assert "exiftool" in mock_run.call_args[0][0]


class TestStat:
    def test_stat_file(self, mock_run):
        from tools.strings_tools import stat_file
        stat_file("/malware/sample.exe")
        cmd = mock_run.call_args[0][0]
        assert "stat" in cmd


class TestResolvePathCI:
    def test_missing_file_returns_error(self, tmp_path):
        from tools.strings_tools import strings_extract
        result = strings_extract(str(tmp_path / "nonexistent.exe"))
        assert result["success"] is False
        assert "not found" in result["error"]
        assert "dumpfiles" in result["hint"]

    def test_case_corrected_path_used(self, tmp_path):
        real = tmp_path / "Staging" / "p.exe"
        real.parent.mkdir()
        real.write_bytes(b"MZ\x00test string here!!")
        from tools.strings_tools import strings_extract
        result = strings_extract(str(tmp_path / "staging" / "p.exe"))
        assert result["success"] is True
        assert result["path_resolved"] is not None

    def test_stderr_in_response(self, mock_run, tmp_path):
        mock_run.return_value = {**mock_run.return_value, "success": False, "stderr": "binary error"}
        real = tmp_path / "sample.exe"
        real.write_bytes(b"data")
        from tools.strings_tools import strings_extract
        result = strings_extract(str(real))
        assert "stderr" in result


class TestFlossExtract:
    def test_floss_missing_binary(self, monkeypatch):
        from tools.strings_tools import floss_extract
        monkeypatch.setattr("tools.strings_tools.shutil.which", lambda name: None)
        r = floss_extract("/tmp/x.exe")
        assert r["success"] is False
        assert "flare-floss" in r["error"]

    def test_floss_invokes_binary(self, monkeypatch):
        from tools.strings_tools import floss_extract
        monkeypatch.setattr("tools.strings_tools.shutil.which", lambda name: "/usr/local/bin/floss")
        captured = {}
        monkeypatch.setattr("tools.strings_tools.run",
                            lambda cmd, **kw: captured.setdefault("cmd", cmd) or {"success": True})
        floss_extract("/tmp/x.exe", min_length=10)
        assert captured["cmd"][0] == "/usr/local/bin/floss"
        assert "-n" in captured["cmd"]
        assert "10" in captured["cmd"]
        assert "/tmp/x.exe" in captured["cmd"]

    def test_floss_json_is_a_flag_and_the_report_is_the_runs_stdout(self, monkeypatch, tmp_path):
        """-j takes no path: with output_path the JSON on stdout is written
        by the executor; without it the plain run is unchanged."""
        from tools.strings_tools import floss_extract
        monkeypatch.setattr("tools.strings_tools.shutil.which", lambda name: "/usr/local/bin/floss")
        monkeypatch.setattr("tools.strings_tools.assert_output_safe", lambda *a, **k: None)
        seen = {}
        monkeypatch.setattr("tools.strings_tools.run_with_output_file",
                            lambda cmd, **kw: seen.update(cmd=cmd, **kw) or {"success": True})
        monkeypatch.setattr("tools.strings_tools.run", lambda cmd, **kw: seen.update(plain=cmd) or {"success": True})
        sample, report = str(tmp_path / "svc_kit.exe"), str(tmp_path / "floss.json")
        floss_extract(sample, min_length=8, output_path=report)
        assert seen["cmd"] == ["/usr/local/bin/floss", "-n", "8", "-j", sample]
        assert seen["output_path"] == report and "plain" not in seen
        floss_extract(sample, min_length=8)
        assert seen["plain"] == ["/usr/local/bin/floss", "-n", "8", sample]

    def test_floss_refuses_evidence_output_path(self):
        from tools.strings_tools import floss_extract
        with pytest.raises(ValueError):
            floss_extract("/tmp/x.exe", output_path="/mnt/host01/out.json")


def test_strings_grep_searches_many_patterns_in_one_pass(mock_run, tmp_path):
    """Extraction is the cost on a large input, so patterns share a pass.

    Three indicators over one disk image would mean six full `strings`
    runs, each killed by the fixed default timeout.
    """
    from tools.strings_tools import strings_grep

    target = tmp_path / "sample.txt"
    target.write_text("x\n", encoding="utf-8")
    mock_run.return_value = {
        "success": True, "stderr": "", "exit_code": 0, "truncated": False,
        "cmd": "strings", "stdout": (
            "OneDrive sync client\nDropbox daemon started\nunrelated line\n"
        ),
    }

    res = strings_grep(str(target), ["OneDrive", "Dropbox", "FileZilla"])
    assert res["success"]
    # Both passes see the same stubbed output, so each pattern hits twice.
    assert res["matches_by_pattern"] == {
        "OneDrive": 2, "Dropbox": 2, "FileZilla": 0,
    }
    # One call, one extraction pair — not one pair per pattern.
    assert mock_run.call_count == 2

    mock_run.reset_mock()
    single = strings_grep(str(target), "OneDrive")
    assert single["pattern"] == "OneDrive"
    # The same file again: its kept extraction answers, nothing runs.
    assert mock_run.call_count == 0 and single["matches_by_pattern"] == {"OneDrive": 2}


def test_strings_grep_timeout_scales_with_the_input(mock_run, tmp_path,
                                                    monkeypatch):
    """A fixed default killed every search over a disk image and returned
    nothing; the deadline has to follow the size of the input."""
    import core.paths as paths
    from core import DEFAULT_TIMEOUT
    from tools.strings_tools import strings_grep

    target = tmp_path / "sample.txt"
    target.write_text("x\n", encoding="utf-8")
    # Where nothing spills nothing is kept, so each call runs and shows its deadline.
    monkeypatch.setattr("core.executor._spill_target_dir", lambda: None)

    strings_grep(str(target), "x")
    assert mock_run.call_args.kwargs["timeout"] == DEFAULT_TIMEOUT

    monkeypatch.setattr(paths, "_input_size_bytes",
                        lambda _p: 40 * 1024 * 1024 * 1024)
    strings_grep(str(target), "x")
    assert mock_run.call_args.kwargs["timeout"] > DEFAULT_TIMEOUT


class TestStringsGrepKeepsOneExtractionPerFile:
    """Within a case, a strings pass over the same file state, length and
    encoding runs once: later greps read the kept extraction, and a spilled
    output is linked into it, not copied, so it is on disk once."""

    @pytest.fixture()
    def case(self, tmp_path):
        case = tmp_path / "CASE-A"
        (case / "analysis" / "tool-output").mkdir(parents=True)
        (case / "evidence").mkdir()
        image = case / "evidence" / "usb.dd"
        image.write_bytes(b"\x00" * 64)
        with patch("core.executor._spill_target_dir",
                   return_value=str(case / "analysis" / "tool-output")):
            yield case, str(image)

    def _spilling_run(self, case, run_ok):
        def fake(cmd, **kw):
            wide = "-el" in cmd
            out = case / "analysis" / "tool-output"
            spill = out / f"{len(list(out.glob('*.stdout')))}.stdout"
            spill.write_text(("wide " if wide else "") + "jane.doe@example.com\nnoise line\n", encoding="utf-8")
            return {**run_ok, "stdout": "preview", "truncated": True, "stdout_file": str(spill)}
        return fake

    def test_a_second_grep_reads_the_kept_extraction(self, case, mock_run, run_ok):
        from tools.strings_tools import strings_grep
        case_dir, image = case
        mock_run.side_effect = self._spilling_run(case_dir, run_ok)
        first = strings_grep(image, "example\\.com")
        assert mock_run.call_count == 2 and first["match_count"] == 2
        second = strings_grep(image, "noise")
        assert mock_run.call_count == 2, "the second grep ran strings again"
        assert second["match_count"] == 2 and second["extraction_reused"] is True
        kept = sorted((case_dir / "analysis" / "tool-output" / "strings-cache").iterdir())
        assert len(kept) == 2 and all(k.stat().st_nlink == 2 for k in kept)

    def test_a_changed_file_is_extracted_again_and_its_old_extraction_removed(self, case, mock_run, run_ok):
        import os
        from tools.strings_tools import strings_grep
        case_dir, image = case
        mock_run.side_effect = self._spilling_run(case_dir, run_ok)
        strings_grep(image, "example")
        os.utime(image, ns=(1_950_000_000_000_000_000, 1_950_000_000_000_000_000))
        strings_grep(image, "example")
        assert mock_run.call_count == 4
        assert len(list((case_dir / "analysis" / "tool-output" / "strings-cache").iterdir())) == 2

    def test_a_failed_pass_is_not_kept(self, case, mock_run, run_ok, run_fail):
        from tools.strings_tools import strings_grep
        case_dir, image = case
        mock_run.return_value = run_fail
        strings_grep(image, "example")
        strings_grep(image, "example")
        assert mock_run.call_count == 4

    def test_a_file_rewritten_in_place_with_its_size_and_mtime_kept_is_extracted_again(self, case, mock_run, run_ok):
        import os
        import time
        from tools.strings_tools import strings_grep
        case_dir, image = case
        mock_run.side_effect = self._spilling_run(case_dir, run_ok)
        strings_grep(image, "example")
        st = os.stat(image)
        time.sleep(0.01)
        with open(image, "r+b") as fh:          # same inode, same size
            fh.write(b"\x01" * 64)
        os.utime(image, ns=(st.st_atime_ns, st.st_mtime_ns))   # mtime put back, as cp -p does
        strings_grep(image, "example")
        assert mock_run.call_count == 4

    def test_a_link_that_fails_for_another_reason_than_another_filesystem_keeps_nothing(
            self, case, mock_run, run_ok, monkeypatch):
        import errno
        from tools import strings_tools
        case_dir, image = case
        mock_run.side_effect = self._spilling_run(case_dir, run_ok)

        def fail(code):
            def link(src, dst):
                raise OSError(code, "link")
            return link
        monkeypatch.setattr(strings_tools.os, "link", fail(errno.EEXIST))
        strings_tools.strings_grep(image, "example")
        kept = case_dir / "analysis" / "tool-output" / "strings-cache"
        assert not [p for p in kept.iterdir()] if kept.exists() else True
        monkeypatch.setattr(strings_tools.os, "link", fail(errno.EXDEV))
        strings_tools.strings_grep(image, "example")
        assert len(list(kept.iterdir())) == 2 and all(p.stat().st_nlink == 1 for p in kept.iterdir())


class TestADirectoryIsTheWrongInputKind:
    """A folder handed to a reader of one file's bytes is refused before
    the program runs, as the wrong input kind (a gate refusal). The
    program's exit 1 on a folder read as a tool failure to investigate,
    and the latch nudged turn after turn for an input of the wrong kind."""

    @pytest.mark.parametrize("name", ["strings_extract", "strings_grep", "hexdump", "xxd_dump",
                                      "floss_extract", "read_text"])
    def test_a_directory_is_refused_and_nothing_runs(self, name, mock_run, tmp_path, monkeypatch):
        import json
        import tools.strings_tools as st
        from agent.tool_investigate import classify_tool_result
        from core.middleware import _app_level_failure
        monkeypatch.setattr(st.shutil, "which", lambda _n: "/usr/bin/floss")
        folder = tmp_path / "logs"
        folder.mkdir()
        tool = getattr(st, name)
        r = tool(str(folder), "x") if name == "strings_grep" else tool(str(folder))
        assert r["success"] is False and r["gate"] == r["failure_class"] == "wrong_input_kind"
        assert "directory" in r["error"] and not mock_run.called
        # The chain the refusal rides: the trace records a refusal, not a
        # failure, and the investigate latch takes no debt from it.
        assert _app_level_failure(r)[1] == "gate_refusal"
        assert classify_tool_result(f"strings_{name}", json.dumps(r)) is None

    def test_a_file_is_not_refused(self, mock_run, tmp_path):
        from tools.strings_tools import hexdump
        f = tmp_path / "sample.bin"
        f.write_bytes(b"\x00" * 8)
        assert hexdump(str(f))["success"] is True and mock_run.called


class TestStringsGrepReportsByteOffsets:
    """strings runs with -t d and each match is "@<offset> <string>": the
    offset is where the string lies in the file; a pattern sees the string
    only."""

    @pytest.fixture(autouse=True)
    def no_kept_extraction(self, monkeypatch, tmp_path):
        monkeypatch.setattr("core.executor._spill_target_dir", lambda: None)
        self.target = tmp_path / "sample.bin"
        self.target.write_bytes(b"x")

    def test_offsets_are_split_off_and_patterns_see_the_string(self, mock_run, run_ok):
        from tools.strings_tools import strings_grep

        def fake_run(cmd, **kw):
            if "-el" in cmd:
                return {**run_ok, "stdout": "   3000   jane.doe@example.com\n"}
            return {**run_ok, "stdout": "     12 http://example.com/a\n   3500 1234 5678 ab\n"
                                        "10000000 see http://example.com/b\n     40 nothing\n"}

        mock_run.side_effect = fake_run
        out = strings_grep(str(self.target), ["^http", r"^\d{4} ", "jane"])
        assert [c.args[0][c.args[0].index("-t"):][:2] for c in mock_run.call_args_list] == [["-t", "d"]] * 2
        # "^http" anchors at the string, not at the line's offset; the string
        # that starts with digits keeps them; leading spaces of a string stay.
        assert out["matches"] == ["@12 http://example.com/a", "@3500 1234 5678 ab", "@3000   jane.doe@example.com"]
        assert out["matches_by_pattern"] == {"^http": 1, r"^\d{4} ": 1, "jane": 1}
        assert (out["ascii_match_count"], out["unicode_match_count"], out["match_count"]) == (2, 1, 3)
        assert out["line_format"].startswith("@<decimal byte offset")
        # A digit pattern never matches an offset.
        assert strings_grep(str(self.target), r"^\s*40\b")["matches"] == []

    def test_a_line_without_an_offset_is_reported_as_it_is(self, mock_run, run_ok):
        from tools.strings_tools import _offset_and_string, strings_grep
        mock_run.return_value = {**run_ok, "stdout": "plain line\nhttp://example.com/a"}
        assert strings_grep(str(self.target), "http")["matches"] == ["http://example.com/a"] * 2
        assert _offset_and_string("     12 a b") == ("12", "a b")
        assert _offset_and_string("12") == ("", "12") and _offset_and_string("x 12 y") == ("", "x 12 y")
        assert _offset_and_string("² squared") == ("", "² squared")

    def test_real_strings_gives_the_offsets_of_an_ascii_and_a_utf16_string(self, tmp_path):
        import shutil
        if not shutil.which("strings"):
            pytest.skip("binutils strings is not installed")
        from core import run as real_run
        from tools.strings_tools import strings_grep
        blob = bytearray(4096)
        blob[1000:1000 + 20] = b"http://example.com/a"
        wide = "  jane.doe@example.com".encode("utf-16-le")
        blob[3000:3000 + len(wide)] = wide
        target = tmp_path / "blob.bin"
        target.write_bytes(bytes(blob))
        with patch("tools.strings_tools.run", side_effect=real_run):
            out = strings_grep(str(target), [r"example\.com"])
        assert out["matches"] == ["@1000 http://example.com/a", "@3000   jane.doe@example.com"]


class TestStringsGrepReadsThePassLineByLine:
    @pytest.fixture()
    def case(self, tmp_path):
        case = tmp_path / "CASE-A"
        (case / "analysis" / "tool-output").mkdir(parents=True)
        (case / "evidence").mkdir()
        image = case / "evidence" / "usb.dd"
        image.write_bytes(b"\x00" * 64)
        with patch("core.executor._spill_target_dir", return_value=str(case / "analysis" / "tool-output")):
            yield case, str(image)

    def test_a_spilled_pass_is_searched_whole_and_never_read_whole(self, case, mock_run, run_ok, monkeypatch):
        """The full output is the spill, not the cut preview, and it is
        iterated: no read() of a pass, so only the matches are held."""
        import builtins
        from tools import strings_tools
        case_dir, image = case
        out_dir = case_dir / "analysis" / "tool-output"

        def fake(cmd, **kw):
            spill = out_dir / f"{len(list(out_dir.glob('*.stdout')))}.stdout"
            spill.write_text("".join(f"{i * 16:7d} line {i}\n" for i in range(5000))
                             + "  80000 jane.doe@example.com\n", encoding="utf-8")
            return {**run_ok, "stdout": "      0 line 0\n", "truncated": True, "stdout_file": str(spill)}

        mock_run.side_effect = fake
        real_open = builtins.open
        whole_reads = []

        class Watched:
            def __init__(self, fh):
                self._fh = fh
            def __enter__(self):
                self._fh.__enter__()
                return self
            def __exit__(self, *a):
                return self._fh.__exit__(*a)
            def __iter__(self):
                return iter(self._fh)
            def read(self, *a):
                whole_reads.append(a)
                return self._fh.read(*a)
            def __getattr__(self, name):
                return getattr(self._fh, name)

        watched = []

        def watching(path, mode="r", *a, **kw):
            fh = real_open(path, mode, *a, **kw)
            if "r" in mode and ("strings-cache" in str(path) or str(path).endswith(".stdout")):
                watched.append(str(path))
                return Watched(fh)
            return fh

        monkeypatch.setattr(strings_tools, "open", watching, raising=False)
        first = strings_tools.strings_grep(image, ["example", "line 4999$"])
        assert first["matches"] == ["@79984 line 4999", "@80000 jane.doe@example.com"] * 2
        assert first["matches_by_pattern"] == {"example": 2, "line 4999$": 2}
        again = strings_tools.strings_grep(image, "example")
        assert again["extraction_reused"] is True and again["match_count"] == 2 and mock_run.call_count == 2
        assert len(watched) == 4 and whole_reads == []          # two spills, then the two kept extractions

    def test_a_kept_extraction_without_offsets_is_not_reused_and_is_removed(self, case, mock_run, run_ok):
        import os
        from tools.strings_tools import _kept_path, strings_grep
        case_dir, image = case
        new_path, ident = _kept_path(image, 4, False)
        assert "-t-n4-a.txt" in new_path
        kept = case_dir / "analysis" / "tool-output" / "strings-cache"
        kept.mkdir()
        old = kept / os.path.basename(new_path).replace("-t-n4-a.txt", "-n4-a.txt")
        old.write_text("1234 5678 ab\nhttp://example.com/a\n", encoding="utf-8")
        mock_run.return_value = {**run_ok, "stdout": "     12 http://example.com/a\n"}
        out = strings_grep(image, "example")
        assert mock_run.call_count == 2 and "extraction_reused" not in out
        assert out["matches"] == ["@12 http://example.com/a"] * 2
        assert not old.exists() and sorted(p.name for p in kept.iterdir()) == sorted(
            os.path.basename(_kept_path(image, 4, w)[0]) for w in (False, True))
        assert strings_grep(image, "example")["extraction_reused"] is True and mock_run.call_count == 2
