"""The shell's network policy, poll loop and run pill, checked by running
dashboard/assets/shell.js under node with a stub DOM (shell_harness.js).
The pill is drawn from the cached list of live runs and the case on screen:
a case pick redraws it at once from the cache, a change on the stream
fetches the list and redraws it; the card of live runs shows every value of
the list as text."""
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_shell_network_policy_and_polling():
    proc = subprocess.run(
        ["node", str(ROOT / "tests/dashboard/shell_harness.js"),
         str(ROOT / "dashboard/assets/shell.js")],
        capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "shell harness: ok" in proc.stdout
