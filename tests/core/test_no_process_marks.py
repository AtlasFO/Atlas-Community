"""Text a commit takes in names mechanisms, never the work on the code: one
pin over everything git lists in the checkout."""
import re
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
# Marks of the work on the code instead of the code: a work-item id (the
# letter B and two numbers; two octets of a dash-written MAC, as in B8-27-EB
# or 3C-B8-27, are none), the words for a design dispute and for a second
# pass, an editor plugin's comment marker.
# Limit: these shapes only. A label of another shape (one letter and a number
# alone, a name with a number joined on) passes; review has to catch it.
PROCESS_MARKS = re.compile(r"(?<!\b[0-9A-Fa-f]{2}-)\bB\d{1,2}-\d{1,2}\b(?!-[0-9A-Fa-f]{2})"
                           r"|(?<![A-Za-z])(?i:debate|rework)(?![A-Za-z])|(?i:ponytail:)")


def test_no_text_a_commit_would_track_carries_a_work_process_mark():
    """Comments, docstrings, fixtures, scripts, configs and docs name
    mechanisms. The listing is what a commit of the working tree would take
    in: every file git tracks or lists as new, ignored files left out as a
    commit leaves them out. Each is read for the marks above; a file with a
    NUL byte in its first 4096 bytes is binary and the rest of it is not
    read. Exempt: this file alone, which spells the marks out."""
    for mark in ("B91-2", "see B90-20.", "fixed-B91-2", "back to the debate", "back_to_debate", "the Rework run",
                 "# ponytail: x"):
        assert PROCESS_MARKS.search(mark), mark
    for clean in ("B8-27-EB", "3C-B8-27", "AB91-2", "debated", "reworked"):
        assert not PROCESS_MARKS.search(clean), clean
    try:
        listing = subprocess.run(
            ["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=_ROOT, check=True, capture_output=True,
            encoding="utf-8", errors="surrogateescape", timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        pytest.skip("no git checkout to enumerate")
    own = Path(__file__).resolve().relative_to(_ROOT).as_posix()
    names = [n for n in listing.split("\0") if n and n != own]
    assert "core/plugins.py" in names and "CHANGELOG.md" in names
    hits = []
    for name in names:
        try:
            with open(_ROOT / name, "rb") as fh:
                data = fh.read(4096)
                if b"\0" in data:
                    continue
                data += fh.read()
        except OSError:                 # listed, and gone from the working tree or not a file
            continue
        text = data.decode("utf-8", "replace")
        hits += [f"{name}:{text.count(chr(10), 0, m.start()) + 1}: {m.group(0)}" for m in PROCESS_MARKS.finditer(text)]
    assert not hits, hits[:20]
