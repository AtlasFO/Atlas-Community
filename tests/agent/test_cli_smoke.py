"""Every CLI command answers --help, the read-only ones run on a scratch
case, the trace verifier tells a good chain from a tampered one, and the
helper scripts start from any directory and pick their interpreter in a
fixed order. Enumerated from the parser's own help so a new command is
covered the day it is added."""
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from agent import cli
from tests._edition import DEVTOOLS_SHIPPED, NO_DEVTOOLS

_ROOT = Path(__file__).resolve().parents[2]

# install.sh runs this module after every install (pytest -m install_smoke).
pytestmark = pytest.mark.install_smoke


def _run(capsys, argv) -> tuple[int, str]:
    """main() in-process; argparse and sys.exit both surface as SystemExit."""
    with patch.object(cli, "_bootstrap_env", lambda *a, **k: None):
        try:
            cli.main(argv)
            code = 0
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
            # sys.exit("message") prints through the interpreter's exit
            # handler, which capsys never sees — take it from the exception.
            exit_text = exc.code if isinstance(exc.code, str) else ""
        else:
            exit_text = ""
    out = capsys.readouterr()
    return code, out.out + out.err + exit_text


def _subcommands(capsys, prefix: list[str]) -> list[str]:
    _, text = _run(capsys, prefix + ["--help"])
    m = re.search(r"\{([a-z0-9,-]+)\}", text)
    return m.group(1).split(",") if m else []


@pytest.fixture(scope="module")
def commands():
    """Top-level commands and their sub-commands, from the parser itself."""
    class _Cap:
        def readouterr(self):
            import io
            return type("R", (), {"out": self._o.getvalue(), "err": self._e.getvalue()})()
    # capsys is function-scoped; enumerate with a private capture instead
    import contextlib, io
    def run(argv):
        o, e = io.StringIO(), io.StringIO()
        with patch.object(cli, "_bootstrap_env", lambda *a, **k: None), \
             contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
            try:
                cli.main(argv)
            except SystemExit:
                pass
        return o.getvalue() + e.getvalue()
    def subs(prefix):
        m = re.search(r"\{([a-z0-9,-]+)\}", run(prefix + ["--help"]))
        return m.group(1).split(",") if m else []
    top = subs([])
    assert len(top) >= 20, top
    return {c: subs([c]) for c in top}


class TestEveryCommandAnswersHelp:
    def test_top_level(self, commands, capsys):
        failed = [c for c in commands if _run(capsys, [c, "--help"])[0] != 0]
        assert not failed, failed

    def test_sub_commands(self, commands, capsys):
        failed = [f"{c} {s}" for c, subs in commands.items() for s in subs
                  if _run(capsys, [c, s, "--help"])[0] != 0]
        assert not failed, failed


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "SMOKE"
    (d / ".atlas").mkdir(parents=True)
    (d / "evidence").mkdir()
    (d / "CASE.md").write_text(
        "# Case: SMOKE\n\n**Case ID:** SMOKE\n\n## Investigation Requests\n- What happened?\n",
        encoding="utf-8")
    return d


class TestReadOnlyCommandsRun:
    @pytest.mark.parametrize("argv", [
        ["guide", "overview"], ["guide", "setup"], ["skin"], ["addon", "list"],
        ["provider", "list"], ["doctor"],
        ["brain", "search", "no-such-term-anywhere"],   # no matches is not a failure
    ])
    def test_without_a_case(self, capsys, argv, monkeypatch):
        monkeypatch.setenv("ATLAS_PROVIDERS", "")
        code, text = _run(capsys, argv)
        assert code == 0, text[-400:]

    @pytest.mark.parametrize("argv", [
        ["status"], ["status", "--json"], ["explain", "--section", "exec_summary"],
        ["timeline"], ["journal", "{case}", "list"],
    ])
    def test_on_a_case(self, capsys, case, argv):
        # `journal` takes --case before its sub-command; the others after.
        argv = [a for a in argv]
        if "{case}" in argv:
            argv[argv.index("{case}"):argv.index("{case}") + 1] = ["--case", str(case)]
        else:
            argv += ["--case", str(case)]
        code, text = _run(capsys, argv)
        assert code == 0, text[-400:]

    def test_guide_setup_describes_todays_setup(self, capsys):
        _, text = _run(capsys, ["guide", "setup"])
        assert "provider setup" in text and "five text roles" in text
        assert "optional vision role" in text
        assert "Claude/Opus" not in text

    def test_skin_listing_names_the_default_a_run_falls_back_to(
            self, capsys, monkeypatch, tmp_path):
        """`atlas skin` says which skin a run takes without --skin: the
        built-in one until a choice is saved, the saved one after."""
        from agent import tui
        monkeypatch.delenv("ATLAS_LIVE_SKIN", raising=False)
        monkeypatch.setattr(tui, "ui_prefs_path", lambda: tmp_path / "ui.json")
        code, text = _run(capsys, ["skin"])
        assert code == 0 and "built-in default: atlas" in text
        code, _ = _run(capsys, ["skin", "radar"])
        assert code == 0
        code, text = _run(capsys, ["skin"])
        assert code == 0
        assert "active: radar; saved default: radar" in text
        assert "built-in default" not in text
        # The environment outranks the saved choice: the listing shows both,
        # and a save under a differing variable says the save changes no run.
        monkeypatch.setenv("ATLAS_LIVE_SKIN", "wave")
        code, text = _run(capsys, ["skin"])
        assert code == 0 and "active: wave; saved default: radar" in text
        code, text = _run(capsys, ["skin", "matrix"])
        assert code == 0 and "ATLAS_LIVE_SKIN=wave" in text


class TestVerifyTrace:
    def _mirror(self, case, entries, tamper=False):
        from core.execution_log import _canonical_entry_json, _chain_hash
        (case / "analysis").mkdir(exist_ok=True)
        prev, lines = "", []
        for seq, entry in enumerate(entries, 1):
            h = _chain_hash(prev, _canonical_entry_json(entry))
            lines.append({"seq": seq, "prev_hash": prev, "entry_hash": h, "entry": entry})
            prev = h
        if tamper:
            lines[-1]["entry"]["type"] += " TAMPERED"
        (case / "analysis" / "SMOKE_trace.jsonl").write_text(
            "\n".join(json.dumps(l) for l in lines) + "\n", encoding="utf-8")

    def test_a_good_chain_verifies(self, capsys, case):
        self._mirror(case, [{"call_id": 1, "type": "system_error", "ts": "t"},
                            {"call_id": 2, "type": "narration", "ts": "t"}])
        code, text = _run(capsys, ["verify-trace", "--case", str(case)])
        assert code == 0 and "chain OK" in text

    def test_a_tampered_entry_breaks_it(self, capsys, case):
        self._mirror(case, [{"call_id": 1, "type": "system_error", "ts": "t"},
                            {"call_id": 2, "type": "narration", "ts": "t"}], tamper=True)
        code, text = _run(capsys, ["verify-trace", "--case", str(case)])
        assert code != 0 and "CHAIN BROKEN" in text


# A stand-in interpreter: it reports which candidate the launcher ran and
# what the launcher handed it.
_STUB_PYTHON = """#!/bin/sh
echo "picked={label}"
echo "args=$*"
echo "path=$PATH"
echo "pythonpath=${{PYTHONPATH:-}}"
echo "cwd=$(pwd)"
"""
# Launcher -> the module it runs.
_LAUNCHERS = [
    pytest.param("atlas", "agent.cli", id="atlas"),
    pytest.param("atlas-dashboard", "dashboard.serve", id="atlas-dashboard"),
    pytest.param("atlas-dev", "devtools.cli", id="atlas-dev",
                 marks=pytest.mark.skipif(not DEVTOOLS_SHIPPED, reason=NO_DEVTOOLS)),
]
# Variables that override a launcher's own choice of interpreter or checkout.
_LAUNCHER_OVERRIDES = ("VENV_PY", "ATLAS_DIR")


class TestHelperScripts:
    """The launchers are bash; they are tested as the operator runs them."""

    @staticmethod
    def _launcher_help(tmp_path, name):
        """Run a real launcher with --help the way a link on PATH starts it.

        No interpreter or checkout override, an empty HOME and an unrelated
        working directory, so the launcher itself has to find its checkout
        and make it importable. The first python3 on PATH is a wrapper that
        execs the interpreter running pytest, the one interpreter known to
        hold the dependencies: a checkout with its own .venv still runs from
        that, a checkout without one reaches the wrapper as the launcher's
        last resort instead of an arbitrary system python3."""
        bindir, home, cwd = (tmp_path / d for d in ("pytest-python", "home", "elsewhere"))
        for d in (bindir, home, cwd):
            d.mkdir()
        wrapper = bindir / "python3"
        wrapper.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n')
        wrapper.chmod(0o755)
        env = {k: v for k, v in os.environ.items() if k not in _LAUNCHER_OVERRIDES}
        env.update(HOME=str(home), PATH=f"{bindir}{os.pathsep}{env.get('PATH', os.defpath)}")
        return subprocess.run([str(_ROOT / "bin" / name), "--help"], cwd=cwd, env=env,
                              check=False, capture_output=True, text=True, timeout=120)

    def test_dashboard_launcher_help_exits_zero_from_another_directory(self, tmp_path):
        """bin/atlas-dashboard resolves its checkout and serves from it."""
        r = self._launcher_help(tmp_path, "atlas-dashboard")
        assert r.returncode == 0, (r.stdout + r.stderr)[-600:]
        assert "usage: atlas-dashboard" in r.stdout + r.stderr

    @pytest.mark.skipif(not DEVTOOLS_SHIPPED, reason=NO_DEVTOOLS)
    def test_atlas_dev_is_a_command(self, tmp_path):
        path = _ROOT / "bin" / "atlas-dev"
        assert os.access(path, os.X_OK), "bin/atlas-dev must be executable — its docs say run it"
        r = self._launcher_help(tmp_path, "atlas-dev")
        assert r.returncode == 0, (r.stdout + r.stderr)[-600:]
        assert "usage: atlas-dev" in r.stdout + r.stderr

    def test_atlas_launcher_help_exits_zero(self, tmp_path):
        """bin/atlas is the command every guide starts from; it resolves its
        checkout and imports the CLI from it, whatever the working directory."""
        r = self._launcher_help(tmp_path, "atlas")
        assert r.returncode == 0, (r.stdout + r.stderr)[-600:]
        assert "usage: atlas [" in r.stdout

    @staticmethod
    def _run_launcher_copy(tmp_path, launcher, venvs, *, through_link=False, venv_py=False):
        """Run a copy of a launcher in a synthetic checkout whose interpreter
        candidates are stubs, and return what the chosen stub reported.

        ``venvs`` names the venvs that exist: "repo" (<checkout>/.venv) and
        "home" (~/.venv). A python3 stub is always first on PATH."""
        base = tmp_path.resolve()  # the launchers resolve their own location
        root, home = base / "checkout", base / "home"
        places = {"repo": root / ".venv" / "bin", "home": home / ".venv" / "bin",
                  "path": base / "sysbin", "override": base / "override"}
        (root / "bin").mkdir(parents=True)
        (root / "dashboard").mkdir()
        (root / "dashboard" / "serve.py").touch()  # the dashboard launcher's checkout test
        home.mkdir()
        for label in (*venvs, "path", *(["override"] if venv_py else [])):
            places[label].mkdir(parents=True)
            for name in ("python", "python3"):
                stub = places[label] / name
                stub.write_text(_STUB_PYTHON.format(label=label))
                stub.chmod(0o755)
        script = Path(shutil.copy2(_ROOT / "bin" / launcher, root / "bin" / launcher))
        if through_link:
            link = base / "linked" / "bin" / launcher
            link.parent.mkdir(parents=True)
            link.symlink_to(script)
            script = link
        env = {k: v for k, v in os.environ.items() if k not in _LAUNCHER_OVERRIDES}
        env.update(HOME=str(home),
                   PATH=f"{places['path']}{os.pathsep}{env.get('PATH', os.defpath)}")
        if venv_py:
            env["VENV_PY"] = str(places["override"] / "python")
        r = subprocess.run([str(script), "--help"], cwd=base, env=env, check=False,
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, (r.stdout + r.stderr)[-600:]
        return dict(line.split("=", 1) for line in r.stdout.splitlines()), root, places

    @pytest.mark.parametrize("launcher, module", _LAUNCHERS)
    @pytest.mark.parametrize("venvs, through_link, expected", [
        pytest.param(("repo", "home"), False, "repo", id="checkout-venv-first"),
        pytest.param(("home",), False, "home", id="home-venv-second"),
        pytest.param((), False, "path", id="path-python3-last"),
        pytest.param(("repo", "home"), True, "repo", id="started-through-a-symlink"),
    ])
    def test_launcher_interpreter_order(self, tmp_path, launcher, module, venvs,
                                        through_link, expected):
        """Every launcher takes the checkout's own venv, then ~/.venv, then the
        python3 on PATH, also when started through a symlink in another
        directory (the installed shape). A foreign or dead ~/.venv taken ahead
        of the checkout's venv makes the launcher die at import. The chosen
        interpreter gets the module and the arguments, its own bin directory
        first on PATH (the tool wrappers look up console scripts there) and
        the checkout as the place modules are imported from."""
        out, root, places = self._run_launcher_copy(tmp_path, launcher, venvs,
                                                    through_link=through_link)
        assert out["picked"] == expected
        assert out["args"] == f"-m {module} --help"
        assert out["path"].split(os.pathsep)[0] == str(places[expected])
        if launcher == "atlas-dashboard":
            assert out["cwd"] == str(root)
        else:
            assert out["pythonpath"].split(os.pathsep)[0] == str(root)

    def test_dashboard_launcher_takes_venv_py_before_every_venv(self, tmp_path):
        """A set VENV_PY names the dashboard's interpreter outright: it is the
        head of the order, ahead of the checkout's venv."""
        out, root, places = self._run_launcher_copy(tmp_path, "atlas-dashboard",
                                                    ("repo", "home"), venv_py=True)
        assert out["picked"] == "override"
        assert out["path"].split(os.pathsep)[0] == str(places["override"])
        assert out["cwd"] == str(root)

    def test_atlas_secret_help_exits_zero(self):
        r = subprocess.run([str(_ROOT / "bin" / "atlas-secret"), "--help"],
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == 0 and "Usage: atlas-secret" in r.stdout
