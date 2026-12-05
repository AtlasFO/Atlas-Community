"""Tests for core/smb_share.py — the Python side of the SMB network share
feature. No real Samba/sudo involved: every privileged call to
bin/atlas-smb-share goes through subprocess.run, which is mocked here.
"""
import json
import subprocess

import pytest

from core import smb_share


def _completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(
        args=["atlas-smb-share"], returncode=returncode, stdout=stdout, stderr=stderr)


class TestStatus:
    def test_package_not_installed_short_circuits_without_subprocess(self, monkeypatch):
        monkeypatch.setattr(smb_share, "_package_installed", lambda: False)
        called = []
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: called.append(1))
        result = smb_share.status()
        assert result["installed"] is False
        assert result["error"] is None
        assert called == []  # never shells out when samba isn't even present

    def test_sudo_permission_denied_returns_dict_not_raise(self, monkeypatch):
        monkeypatch.setattr(smb_share, "_package_installed", lambda: True)
        monkeypatch.setattr(subprocess, "run",
                            lambda *a, **k: _completed(1, stderr="sudo: a password is required"))
        result = smb_share.status()
        assert result["installed"] is False
        assert "password" in result["error"]

    def test_missing_wrapper_returns_dict_not_raise(self, monkeypatch, tmp_path):
        monkeypatch.setattr(smb_share, "_package_installed", lambda: True)
        monkeypatch.setattr(smb_share, "_WRAPPER", tmp_path / "does-not-exist")
        result = smb_share.status()
        assert result["installed"] is False
        assert "missing" in result["error"]

    def test_enabled_status_parses_json(self, monkeypatch):
        monkeypatch.setattr(smb_share, "_package_installed", lambda: True)
        payload = {"installed": True, "enabled": True, "service_active": True,
                   "share_name": "atlas-cases", "share_path": "/home/x/cases",
                   "share_user": "x", "password_set": True}
        monkeypatch.setattr(subprocess, "run",
                            lambda *a, **k: _completed(0, stdout=json.dumps(payload)))
        result = smb_share.status()
        assert result["enabled"] is True
        assert result["share_path"] == "/home/x/cases"
        assert result["error"] is None

    def test_garbage_output_returns_dict_not_raise(self, monkeypatch):
        monkeypatch.setattr(smb_share, "_package_installed", lambda: True)
        monkeypatch.setattr(subprocess, "run",
                            lambda *a, **k: _completed(0, stdout="not json"))
        result = smb_share.status()
        assert result["installed"] is False
        assert "unexpected" in result["error"]


class TestEnable:
    def test_refuses_when_package_not_installed(self, monkeypatch):
        monkeypatch.setattr(smb_share, "_package_installed", lambda: False)
        with pytest.raises(smb_share.ShareError, match="not installed"):
            smb_share.enable()

    def test_refuses_when_cases_root_missing(self, monkeypatch, tmp_path):
        monkeypatch.setattr(smb_share, "_package_installed", lambda: True)
        missing = tmp_path / "does-not-exist"
        monkeypatch.setattr(smb_share, "_cases_root", lambda: str(missing))
        with pytest.raises(smb_share.ShareError, match="does not exist"):
            smb_share.enable()

    def test_calls_wrapper_with_cases_root_and_username(self, monkeypatch, tmp_path):
        monkeypatch.setattr(smb_share, "_package_installed", lambda: True)
        monkeypatch.setattr(smb_share, "_cases_root", lambda: str(tmp_path))
        monkeypatch.setattr(smb_share, "_current_username", lambda: "alice")
        # enable() calls status() again at the end to return fresh state, so
        # this needs to record every call, not just the last.
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return _completed(0, stdout=json.dumps({
                "installed": True, "enabled": True, "service_active": True,
                "share_name": "atlas-cases", "share_path": str(tmp_path),
                "share_user": "alice", "password_set": False}))

        monkeypatch.setattr(subprocess, "run", fake_run)
        result = smb_share.enable()
        assert calls[0][-3:] == ["enable", str(tmp_path), "alice"]
        assert result["enabled"] is True

    def test_wrapper_failure_raises_with_stderr(self, monkeypatch, tmp_path):
        monkeypatch.setattr(smb_share, "_package_installed", lambda: True)
        monkeypatch.setattr(smb_share, "_cases_root", lambda: str(tmp_path))
        monkeypatch.setattr(subprocess, "run",
                            lambda *a, **k: _completed(1, stderr="testparm failed"))
        with pytest.raises(smb_share.ShareError, match="testparm failed"):
            smb_share.enable()


class TestDisable:
    def test_calls_wrapper_disable(self, monkeypatch):
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            return _completed(0, stdout="disabled")

        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(smb_share, "_package_installed", lambda: False)
        smb_share.disable()
        assert captured["cmd"][-1] == "disable"

    def test_failure_raises(self, monkeypatch):
        monkeypatch.setattr(subprocess, "run",
                            lambda *a, **k: _completed(1, stderr="boom"))
        with pytest.raises(smb_share.ShareError, match="boom"):
            smb_share.disable()


class TestSetPassword:
    def test_rejects_empty_password(self):
        with pytest.raises(smb_share.ShareError, match="required"):
            smb_share.set_password("")

    def test_sends_password_twice_on_stdin(self, monkeypatch):
        monkeypatch.setattr(smb_share, "_current_username", lambda: "alice")
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["input"] = kwargs.get("input")
            return _completed(0, stdout="password set for alice")

        monkeypatch.setattr(subprocess, "run", fake_run)
        smb_share.set_password("hunter2")
        assert captured["cmd"][-2:] == ["set-password", "alice"]
        assert captured["input"] == "hunter2\nhunter2\n"

    def test_failure_raises(self, monkeypatch):
        monkeypatch.setattr(smb_share, "_current_username", lambda: "alice")
        monkeypatch.setattr(subprocess, "run",
                            lambda *a, **k: _completed(1, stderr="smbpasswd failed"))
        with pytest.raises(smb_share.ShareError, match="smbpasswd failed"):
            smb_share.set_password("hunter2")



class TestCurrentUsername:
    def test_uses_the_password_database(self, monkeypatch):
        import os
        import pwd
        for var in ("LOGNAME", "USER", "LNAME", "USERNAME"):
            monkeypatch.delenv(var, raising=False)
        assert smb_share._current_username() == pwd.getpwuid(os.geteuid()).pw_name

    def test_falls_back_to_the_login_environment(self, monkeypatch):
        def no_entry(uid):
            raise KeyError(uid)
        monkeypatch.setattr(smb_share.pwd, "getpwuid", no_entry)
        monkeypatch.setenv("LOGNAME", "user01")
        assert smb_share._current_username() == "user01"

    def test_raises_share_error_when_nothing_knows(self, monkeypatch):
        def no_entry(uid):
            raise KeyError(uid)
        monkeypatch.setattr(smb_share.pwd, "getpwuid", no_entry)
        for var in ("LOGNAME", "USER", "LNAME", "USERNAME"):
            monkeypatch.delenv(var, raising=False)
        with pytest.raises(smb_share.ShareError):
            smb_share._current_username()


# Each stub logs its name and argv, "|"-separated, one call per line.
_LOG_ARGV = 'printf "%s|" "$(basename "$0")" "$@" >> "$STUB_LOG"; echo >> "$STUB_LOG"\n'

# testparm as the script uses it: a plain -s is the syntax gate; a
# --parameter-name query prints the value of STUB_ENCRYPT or
# STUB_MIN_PROTOCOL; a global-only parameter asked for a share section exits
# 1 with no output, as Samba's own lookup refuses it; STUB_QUERY_FAIL makes
# every query exit 1.
_TESTPARM_STUB = """#!/bin/sh
""" + _LOG_ARGV + """section=global
name=
for a in "$@"; do
    case "$a" in
        --section-name=*) section="${a#--section-name=}" ;;
        --parameter-name=*) name="${a#--parameter-name=}" ;;
    esac
done
[ -z "$name" ] && exit 0
[ -n "$STUB_QUERY_FAIL" ] && exit 1
case "$name" in
    "server smb encrypt") echo "${STUB_ENCRYPT:-required}" ;;
    "server min protocol")
        [ "$section" = global ] || exit 1
        echo "${STUB_MIN_PROTOCOL:-SMB2}" ;;
    *) exit 1 ;;
esac
"""

_ENCRYPT_QUERY = "testparm|-s|--section-name=atlas-cases|--parameter-name=server smb encrypt|"
_PROTOCOL_QUERY = "testparm|-s|--parameter-name=server min protocol|"
# The reload of a running smbd, under systemd or without it (the script
# picks by whether the host runs systemd).
_RELOADS = ("systemctl|reload|smbd|", "pkill|-HUP|-x|smbd|")


class _Script:
    """The real bin/atlas-smb-share, run against a copy whose two config
    paths point into a temp dir, with the Samba and service programs stubbed
    on PATH (smbd reported running); the root-run script itself takes no
    path from the environment."""

    def __init__(self, tmp_path):
        import os
        import stat
        from pathlib import Path
        script = Path(__file__).resolve().parents[2] / "bin" / "atlas-smb-share"
        etc = tmp_path / "etc"
        etc.mkdir()
        self.smb_conf = etc / "smb.conf"
        self.smb_conf.write_text("[global]\n    workgroup = EXAMPLE\n\n[print$]\n"
                                 "    path = /var/lib/samba/printers\n", encoding="utf-8")
        self.share_conf = etc / "atlas-share.conf"
        self.include_line = f"include = {self.share_conf}"
        self.copy = tmp_path / "atlas-smb-share"
        self.copy.write_text(script.read_text(encoding="utf-8")
                             .replace("/etc/samba/atlas-share.conf", str(self.share_conf))
                             .replace("/etc/samba/smb.conf", str(self.smb_conf)),
                             encoding="utf-8")
        stubs = tmp_path / "bin"
        stubs.mkdir()
        bodies = {name: "#!/bin/sh\n" + _LOG_ARGV + "exit 0\n"
                  for name in ("smbpasswd", "systemctl", "smbd", "pgrep", "pkill")}
        bodies["testparm"] = _TESTPARM_STUB
        for name, body in bodies.items():
            stub = stubs / name
            stub.write_text(body, encoding="utf-8")
            stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
        self.log = tmp_path / "calls.log"
        self.cases = tmp_path / "cases"
        self.cases.mkdir()
        self.env = {**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}",
                    "STUB_LOG": str(self.log)}

    def run(self, *args, **stub_env):
        return subprocess.run(["bash", str(self.copy), *args], capture_output=True, check=False,
                              text=True, timeout=30, env={**self.env, **stub_env})

    def enable(self, **stub_env):
        return self.run("enable", str(self.cases), "jane.doe", **stub_env)

    def calls(self, program):
        lines = self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []
        return [line for line in lines if line.startswith(f"{program}|")]

    def reloaded(self):
        return any(line in _RELOADS for line in self.calls("systemctl") + self.calls("pkill"))


class TestTheGeneratedShareConfig:
    """The global encryption value is the requirement for every session on
    the server; in [global] it is also the default for the shares defined
    after it, and a setting read after the include can change it, so the
    Atlas share carries its own line. Both use the parameter's canonical
    name: testparm -s does not print a value set through the synonym."""

    def test_the_include_requires_encryption_by_its_canonical_name(self, tmp_path):
        import configparser
        script = _Script(tmp_path)
        done = script.enable()
        assert done.returncode == 0, done.stderr
        conf = configparser.ConfigParser(allow_no_value=True, strict=False,
                                         comment_prefixes=("#", ";"))
        conf.read_string(script.share_conf.read_text(encoding="utf-8"))
        glob, share = conf["global"], conf["atlas-cases"]
        assert glob["server smb encrypt"] == "required"
        assert share["server smb encrypt"] == "required"
        assert "smb encrypt" not in glob and "smb encrypt" not in share
        assert glob["server min protocol"] == "SMB2"
        assert glob["map to guest"] == "never"
        assert share["path"] == str(script.cases) and share["valid users"] == "jane.doe"
        assert share["guest ok"] == "no"
        assert script.include_line in script.smb_conf.read_text(encoding="utf-8")

    def test_enable_reads_both_values_by_name_and_reloads_a_running_smbd(self, tmp_path):
        script = _Script(tmp_path)
        done = script.enable()
        assert done.returncode == 0, done.stderr
        assert script.calls("testparm") == ["testparm|-s|", _ENCRYPT_QUERY, _PROTOCOL_QUERY]
        assert script.reloaded()

    @pytest.mark.parametrize("stub_env, expected", [
        ({"STUB_ENCRYPT": "default"}, ("'server smb encrypt'", "'default'", "overrides")),
        ({"STUB_MIN_PROTOCOL": "NT1"}, ("'server min protocol'", "'NT1'", "overrides")),
        ({"STUB_QUERY_FAIL": "1"}, ("'server smb encrypt'", "could not be read")),
    ])
    def test_a_value_not_in_effect_reverts_the_share(self, tmp_path, stub_env, expected):
        script = _Script(tmp_path)
        done = script.enable(**stub_env)
        assert done.returncode == 1
        for text in expected:
            assert text in done.stderr
        assert "reverting" in done.stderr
        assert not script.share_conf.exists()
        assert script.include_line not in script.smb_conf.read_text(encoding="utf-8")
        assert script.reloaded()


class TestStatusFromTheScript:
    def test_enabled_share_reports_the_configured_values(self, tmp_path):
        script = _Script(tmp_path)
        assert script.enable().returncode == 0
        data = json.loads(script.run("status").stdout)
        assert data["enabled"] is True
        assert (data["encryption"], data["min_protocol"]) == ("required", "SMB2")

    def test_disabled_share_reports_empty_values(self, tmp_path):
        data = json.loads(_Script(tmp_path).run("status").stdout)
        assert data["enabled"] is False
        assert (data["encryption"], data["min_protocol"]) == ("", "")

    def test_a_failed_query_still_gives_valid_json(self, tmp_path):
        script = _Script(tmp_path)
        assert script.enable().returncode == 0
        done = script.run("status", STUB_QUERY_FAIL="1")
        assert done.returncode == 0, done.stderr
        data = json.loads(done.stdout)
        assert data["enabled"] is True
        assert (data["encryption"], data["min_protocol"]) == ("", "")


class TestConfiguredEncryption:
    def test_status_fills_keys_the_wrapper_json_lacks(self, monkeypatch):
        monkeypatch.setattr(smb_share, "_package_installed", lambda: True)
        payload = {"installed": True, "enabled": True, "service_active": True,
                   "share_name": "atlas-cases", "share_path": "/srv/cases",
                   "share_user": "jane.doe", "password_set": True}
        monkeypatch.setattr(subprocess, "run",
                            lambda *a, **k: _completed(0, stdout=json.dumps(payload)))
        result = smb_share.status()
        assert (result["encryption"], result["min_protocol"]) == ("", "")
        assert result["error"] is None and result["share_user"] == "jane.doe"

    @pytest.mark.parametrize("encryption, expected, warns", [
        ("required", "configured encryption: required  (min protocol SMB2)", False),
        ("default", "configured encryption: default  WARNING: not 'required'", True),
        ("", "configured encryption: could not be read", True),
    ])
    def test_cli_prints_the_configured_encryption(self, monkeypatch, capsys,
                                                  encryption, expected, warns):
        from agent import cli
        monkeypatch.setattr(smb_share, "status", lambda: {
            **smb_share._EMPTY_STATUS, "installed": True, "enabled": True,
            "share_name": "atlas-cases", "share_path": "/srv/cases",
            "share_user": "jane.doe", "password_set": True,
            "encryption": encryption, "min_protocol": "SMB2", "error": None})
        cli.cmd_share_status(None)
        out = capsys.readouterr().out
        assert expected in out
        assert ("rerun: bin/atlas share enable" in out) is warns
