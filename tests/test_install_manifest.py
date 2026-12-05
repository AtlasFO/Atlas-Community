"""install.sh's manifest, INDXParse and ccl_chromium_reader steps, run as install.sh runs them.

uninstall.sh removes only what `.install-manifest.json` lists. The file has to
hold what every install run added — a rerun's steps find their tools present
and add nothing — and never a package that predated Atlas, which
`uninstall.sh --purge-system-packages` would otherwise remove. These tests
extract install.sh's own functions and run them in bash under `set -euo
pipefail` against a scratch directory, with shims for the system commands.
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
INSTALL_SH = (REPO / "install.sh").read_text()
VERSIONS_FILE = REPO / "install-versions.env"
STALE = "/usr/local/bin/INDXParse.py"


def _block(pattern: str) -> str:
    m = re.search(pattern, INSTALL_SH, re.S | re.M)
    assert m, f"install.sh no longer matches {pattern!r}"
    return m.group(0)


def _functions(stale: str = STALE, apt: str = "/etc/apt") -> str:
    return "\n".join([
        _block(r"^MANIFEST_NEW_PKGS=\(\).*?^MANIFEST_WRITTEN=0$"),
        _block(r"^record_pkgs\(\) \{.*?$"),
        _block(r"^record_path\(\) \{.*?$"),
        _block(r"^forget_path\(\) \{\n.*?^\}$"),
        _block(r"^entries_of\(\) \{\n.*?^\}$"),
        _block(r"^record_created\(\) \{\n.*?^\}$"),
        _block(r"^place_link\(\) \{\n.*?^\}$"),
        _block(r"^ppa_configured\(\) \{\n.*?^\}$").replace("/etc/apt", apt),
        _block(r"^pkg_installed\(\) \{\n.*?^\}$"),
        _block(r"^apt_install_new\(\) \{\n.*?^\}$"),
        # The heredoc holds a `}` at column 0 too: end at the brace after it.
        _block(r"^write_manifest\(\) \{\n.*?^PYEOF\n.*?^\}$"),
        _block(r"^_manifest_on_exit\(\) \{\n.*?^\}$"),
        _block(r"^install_indxparse\(\) \{\n.*?^\}$"),
        _block(r"^install_vinetto\(\) \{\n.*?^\}$"),
        _block(r"^remove_unrunnable_indxparse\(\) \{\n.*?^\}$").replace(STALE, stale),
        _block(r"^install_ccl_chromium_reader\(\) \{\n.*?^\}$"),
    ])


def _run(atlas_dir: Path, body: str, env: dict | None = None, stale: str = STALE,
         apt: str = "/etc/apt"):
    script = "\n".join([
        "set -euo pipefail",
        # install.sh run as root exports a `sudo` function, which this suite
        # inherits in its smoke step; it would outrank the PATH shims.
        "unset -f sudo",
        'ok() { echo "OK: $*"; }',
        'warn() { echo "WARN: $*"; }',
        'info() { echo "INFO: $*"; }',
        f'ATLAS_DIR="{atlas_dir}"',
        f'VENV_DIR="{atlas_dir}/.venv"',
        f'source "{VERSIONS_FILE}"',
        _functions(stale, apt),
        body,
    ])
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                          env=env, timeout=60)


def _manifest(atlas_dir: Path) -> dict:
    return json.loads((atlas_dir / ".install-manifest.json").read_text())


def _seed(atlas_dir: Path, **fields) -> None:
    base = {"installed_at": "2026-01-01T00:00:00+0000", "atlas_dir": str(atlas_dir),
            "venv_dir": str(atlas_dir / ".venv"), "new_apt_packages": [],
            "installed_paths": [], "gift_ppa_added": False, "zeek_repo_added": False,
            "smb_share_enabled": False, "dashboard_service_enabled": False,
            "dotnet_ppa_added": False, "sudoers_file": ""}
    base.update(fields)
    (atlas_dir / ".install-manifest.json").write_text(json.dumps(base))


def _shims(tmp_path: Path, **scripts: str) -> dict:
    """A PATH whose first directory holds the given commands."""
    shims = tmp_path / "shims"
    shims.mkdir(exist_ok=True)
    for name, text in scripts.items():
        path = shims / name.replace("_", "-")
        path.write_text(text)
        path.chmod(0o755)
    return {**os.environ, "PATH": f"{shims}:{os.environ['PATH']}"}


# ── merge ────────────────────────────────────────────────────────────────────

def test_a_rerun_merges_into_what_earlier_runs_recorded(tmp_path):
    _seed(tmp_path, new_apt_packages=["sleuthkit", "plaso-tools"],
          installed_paths=[{"type": "dir", "path": "/opt/regripper"},
                           {"type": "file", "path": "/usr/local/bin/chainsaw"}],
          gift_ppa_added=True, sudoers_file="/etc/sudoers.d/atlas-jane")
    res = _run(tmp_path, "\n".join([
        "record_pkgs samba",
        "record_path dir /opt/onedrive-odl",
        "record_path dir /opt/regripper",
        "MANIFEST_FLAG_DOTNET_PPA=1",
        "write_manifest",
    ]))
    assert res.returncode == 0, res.stderr
    m = _manifest(tmp_path)
    assert m["new_apt_packages"] == ["plaso-tools", "samba", "sleuthkit"]
    assert [p["path"] for p in m["installed_paths"]] == [
        "/opt/regripper", "/usr/local/bin/chainsaw", "/opt/onedrive-odl"], \
        "earlier paths first, each once"
    assert m["gift_ppa_added"] is True, "a flag an earlier run set stays set"
    assert m["dotnet_ppa_added"] is True
    assert m["zeek_repo_added"] is False
    assert m["sudoers_file"] == "/etc/sudoers.d/atlas-jane"
    assert m["installed_at"] == "2026-01-01T00:00:00+0000", "the first install's time"
    assert m["updated_at"] != m["installed_at"]


def test_a_first_run_writes_what_it_recorded(tmp_path):
    res = _run(tmp_path, "record_pkgs ssdeep\n"
                         "MANIFEST_SUDOERS_FILE=/etc/sudoers.d/atlas-jane\nwrite_manifest")
    assert res.returncode == 0, res.stderr
    assert "OK: Install manifest written" in res.stdout
    m = _manifest(tmp_path)
    assert m["new_apt_packages"] == ["ssdeep"]
    assert m["installed_paths"] == []
    assert m["sudoers_file"] == "/etc/sudoers.d/atlas-jane"
    assert m["venv_dir"] == str(tmp_path / ".venv")


def test_merging_the_same_records_again_changes_nothing_but_the_time(tmp_path):
    body = "record_pkgs hashdeep\nrecord_path dir /opt/didierstevens\nwrite_manifest"
    assert _run(tmp_path, body).returncode == 0
    first = _manifest(tmp_path)
    assert _run(tmp_path, body).returncode == 0
    second = _manifest(tmp_path)
    first.pop("updated_at"), second.pop("updated_at")
    assert first == second


def test_the_manifest_stays_readable_for_other_users(tmp_path):
    res = _run(tmp_path, "umask 022\nrecord_pkgs foremost\nwrite_manifest")
    assert res.returncode == 0, res.stderr
    mode = stat.S_IMODE((tmp_path / ".install-manifest.json").stat().st_mode)
    assert mode == 0o644, oct(mode)
    assert not list(tmp_path.glob("*.tmp")), "no temporary file is left behind"


def test_a_path_the_run_removed_leaves_the_manifest(tmp_path):
    _seed(tmp_path, installed_paths=[{"type": "file", "path": STALE},
                                     {"type": "dir", "path": "/opt/regripper"}])
    res = _run(tmp_path, f"forget_path {STALE}\nwrite_manifest")
    assert res.returncode == 0, res.stderr
    assert [p["path"] for p in _manifest(tmp_path)["installed_paths"]] == ["/opt/regripper"]


def test_a_path_removed_and_installed_again_in_one_run_stays(tmp_path):
    _seed(tmp_path, installed_paths=[{"type": "file", "path": "/usr/local/bin/jpseek"}])
    res = _run(tmp_path, "forget_path /usr/local/bin/jpseek\n"
                         "record_path file /usr/local/bin/jpseek\nwrite_manifest")
    assert res.returncode == 0, res.stderr
    assert _manifest(tmp_path)["installed_paths"] == [
        {"type": "file", "path": "/usr/local/bin/jpseek"}]


def test_a_path_installed_and_removed_in_one_run_is_not_recorded(tmp_path):
    res = _run(tmp_path, "record_path file /usr/local/bin/jphide\n"
                         "record_path dir /opt/didierstevens\n"
                         "forget_path /usr/local/bin/jphide\nwrite_manifest")
    assert res.returncode == 0, res.stderr
    assert [p["path"] for p in _manifest(tmp_path)["installed_paths"]] == ["/opt/didierstevens"]


def test_an_unreadable_previous_manifest_is_kept_beside_the_new_one(tmp_path):
    (tmp_path / ".install-manifest.json").write_text("{not json")
    res = _run(tmp_path, "record_pkgs hashdeep\nwrite_manifest")
    assert res.returncode == 0, res.stderr
    assert "WARN:" in res.stdout, "the operator is told"
    kept = list(tmp_path.glob(".install-manifest.json.unreadable-*"))
    assert len(kept) == 1 and kept[0].read_text() == "{not json"
    assert _manifest(tmp_path)["new_apt_packages"] == ["hashdeep"]


def test_a_previous_manifest_with_wrong_types_counts_as_unreadable(tmp_path):
    _seed(tmp_path, new_apt_packages="sleuthkit")  # a string where a list belongs
    res = _run(tmp_path, "record_pkgs hashdeep\nwrite_manifest")
    assert res.returncode == 0, res.stderr
    assert "WARN:" in res.stdout
    assert _manifest(tmp_path)["new_apt_packages"] == ["hashdeep"], \
        "not the letters of the string merged in"
    assert len(list(tmp_path.glob(".install-manifest.json.unreadable-*"))) == 1


def test_an_earlier_unreadable_copy_is_never_overwritten(tmp_path):
    manifest = tmp_path / ".install-manifest.json"
    manifest.write_text("first")
    res = _run(tmp_path, f"write_manifest\necho second > '{manifest}'\nwrite_manifest")
    assert res.returncode == 0, res.stderr
    kept = sorted(p.read_text().strip() for p in tmp_path.glob(".install-manifest.json.unreadable-*"))
    assert kept == ["first", "second"]


# ── write failures ───────────────────────────────────────────────────────────

def test_a_write_that_fails_warns_and_returns_non_zero(tmp_path):
    env = _shims(tmp_path, python3="#!/bin/sh\nexit 1\n")
    res = _run(tmp_path, 'if write_manifest; then echo "rc=0"; else echo "rc=$?"; fi', env=env)
    assert res.returncode == 0, res.stderr
    assert "WARN: Could not write" in res.stdout
    assert "OK:" not in res.stdout, "no success line for a write that did not happen"
    assert "rc=1" in res.stdout


def test_a_write_into_an_unwritable_directory_warns_and_returns_non_zero(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root writes anywhere")
    target = tmp_path / "atlas"
    target.mkdir()
    target.chmod(0o555)
    try:
        res = _run(target, 'if write_manifest; then echo "rc=0"; else echo "rc=$?"; fi')
    finally:
        target.chmod(0o755)
    assert "WARN: Could not write" in res.stdout and "rc=1" in res.stdout
    assert "OK:" not in res.stdout


# ── exit hook ────────────────────────────────────────────────────────────────

def test_a_run_that_stops_midway_still_records_what_it_installed(tmp_path):
    res = _run(tmp_path, "trap _manifest_on_exit EXIT\nrecord_pkgs foremost\nfalse\necho unreachable")
    assert res.returncode == 1, "the script's own exit status is kept"
    assert "unreachable" not in res.stdout
    assert _manifest(tmp_path)["new_apt_packages"] == ["foremost"]


@pytest.mark.parametrize("ending,status", [(":", 0), ("false", 1), ("exit 7", 7)])
@pytest.mark.parametrize("failure", ["python3 fails", "python3 absent", "directory unwritable"])
def test_a_failing_write_at_exit_leaves_the_exit_status_alone(tmp_path, ending, status, failure):
    atlas_dir, env, body = tmp_path, None, "trap _manifest_on_exit EXIT\nrecord_pkgs scalpel\n"
    if failure == "python3 fails":
        env = _shims(tmp_path, python3="#!/bin/sh\nexit 1\n")
    elif failure == "python3 absent":
        body += 'PATH="/nonexistent"\n'
    else:
        if os.geteuid() == 0:
            pytest.skip("root writes anywhere")
        atlas_dir = tmp_path / "atlas"
        atlas_dir.mkdir()
        atlas_dir.chmod(0o555)
    try:
        res = _run(atlas_dir, body + ending, env=env)
    finally:
        if atlas_dir != tmp_path:
            atlas_dir.chmod(0o755)
    assert res.returncode == status, (res.stdout, res.stderr)
    assert "OK:" not in res.stdout
    if failure == "python3 absent":
        assert "WARN" not in res.stdout, "without python3 the hook does not try to write"


def test_the_exit_hook_does_not_write_again_after_step_seven(tmp_path):
    res = _run(tmp_path, "\n".join([
        "trap _manifest_on_exit EXIT",
        "record_pkgs scalpel",
        "MANIFEST_WRITTEN=1",
        "write_manifest || true",
        "record_pkgs recorded-after-the-write",
    ]))
    assert res.returncode == 0, res.stderr
    assert _manifest(tmp_path)["new_apt_packages"] == ["scalpel"]


def test_the_exit_hook_is_set_before_anything_is_installed():
    trap = INSTALL_SH.index("\ntrap _manifest_on_exit EXIT\n")
    assert trap > INSTALL_SH.index("\nwrite_manifest() {")
    assert trap < INSTALL_SH.index('step "Checking prerequisites"')
    assert _block(r'^step "Recording install manifest"\nMANIFEST_WRITTEN=1\nwrite_manifest \|\| true$')


@pytest.mark.parametrize("args,status", [(["-h"], 0), (["--no-such-option"], 1)])
def test_help_and_an_unknown_option_write_no_manifest(tmp_path, args, status):
    shutil.copy(REPO / "install.sh", tmp_path / "install.sh")
    shutil.copy(VERSIONS_FILE, tmp_path / "install-versions.env")
    res = subprocess.run(["bash", str(tmp_path / "install.sh"), *args],
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == status, res.stdout + res.stderr
    assert not list(tmp_path.glob(".install-manifest.json*"))


# ── apt_install_new ──────────────────────────────────────────────────────────

DPKG_QUERY = """#!/bin/sh
for last; do :; done
case " $RC_PKGS " in *" $last "*) printf 'rc '; exit 0 ;; esac
case " $MULTI " in *" $last "*) printf 'ii ii '; exit 0 ;; esac
case " $PRESENT " in *" $last "*) printf 'ii '; exit 0 ;; esac
exit 1
"""


def _apt_env(tmp_path: Path, present: str = "", rc_pkgs: str = "", multi: str = "",
             apt_rc: int = 0) -> dict:
    env = _shims(tmp_path, dpkg_query=DPKG_QUERY, sudo='#!/bin/sh\nexec "$@"\n',
                 apt_get=f'#!/bin/sh\necho "$@" >> "$APT_LOG"\nexit {apt_rc}\n')
    return {**env, "PRESENT": present, "RC_PKGS": rc_pkgs, "MULTI": multi,
            "APT_LOG": str(tmp_path / "apt.log")}


def test_apt_install_new_installs_and_records_only_the_missing_packages(tmp_path):
    res = _run(tmp_path, 'apt_install_new libewf-tools libbde-tools libvshadow-tools\n'
                         'printf "rec:%s\\n" "${MANIFEST_NEW_PKGS[@]}"',
               env=_apt_env(tmp_path, present="libbde-tools"))
    assert res.returncode == 0, res.stderr
    assert (tmp_path / "apt.log").read_text().split() == [
        "install", "-y", "libewf-tools", "libvshadow-tools"]
    assert res.stdout.split() == ["rec:libewf-tools", "rec:libvshadow-tools"], \
        "a package that was already installed is never recorded"


def test_apt_install_new_does_nothing_when_everything_is_present(tmp_path):
    res = _run(tmp_path, 'apt_install_new xmount\necho "count=${#MANIFEST_NEW_PKGS[@]}"',
               env=_apt_env(tmp_path, present="xmount"))
    assert res.returncode == 0, res.stderr
    assert not (tmp_path / "apt.log").exists()
    assert "count=0" in res.stdout


def test_apt_install_new_records_nothing_when_apt_fails(tmp_path):
    res = _run(tmp_path, 'if apt_install_new ewf-tools; then echo installed; else echo failed; fi\n'
                         'echo "count=${#MANIFEST_NEW_PKGS[@]}"',
               env=_apt_env(tmp_path, apt_rc=100))
    assert res.returncode == 0, res.stderr
    assert "failed" in res.stdout and "count=0" in res.stdout


def test_a_package_removed_with_its_conffiles_counts_as_missing(tmp_path):
    res = _run(tmp_path, 'apt_install_new libesedb-tools\nprintf "rec:%s\\n" "${MANIFEST_NEW_PKGS[@]}"',
               env=_apt_env(tmp_path, rc_pkgs="libesedb-tools"))
    assert res.returncode == 0, res.stderr
    assert res.stdout.split() == ["rec:libesedb-tools"]


def test_a_package_installed_for_two_architectures_counts_as_installed(tmp_path):
    res = _run(tmp_path, 'apt_install_new libc6\necho "count=${#MANIFEST_NEW_PKGS[@]}"',
               env=_apt_env(tmp_path, multi="libc6"))
    assert res.returncode == 0, res.stderr
    assert "count=0" in res.stdout and not (tmp_path / "apt.log").exists()


def test_steps_that_may_meet_preinstalled_packages_record_only_what_they_add():
    """These steps install without a presence check of their own; recording
    what they name would claim a SIFT host's or the GIFT PPA's packages."""
    assert not re.search(r'record_pkgs (libewf-tools|ewf-tools|xmount|"\$\{LIBYAL_PKGS'
                         r'|"python\$\{PYV\}-venv"|python3-venv|packages-microsoft-prod dotnet)',
                         INSTALL_SH)
    for call in ("apt_install_new libewf-tools libbde-tools libvshadow-tools",
                 "apt_install_new ewf-tools libbde-utils libvshadow-utils xmount",
                 'apt_install_new "${LIBYAL_PKGS[@]}"',
                 'apt_install_new "python${PYV}-venv" python3-pip',
                 '[ "$MS_PROD_PRESENT" = 1 ] || record_pkgs packages-microsoft-prod',
                 '[ "$DOTNET_PKG_PRESENT" = 1 ] || record_pkgs dotnet-runtime-9.0'):
        assert call in INSTALL_SH, call


# ── INDXParse ────────────────────────────────────────────────────────────────

def _pin() -> str:
    m = re.search(r"^INDXPARSE_REF=([0-9a-f]{40})$", VERSIONS_FILE.read_text(), re.M)
    assert m, "install-versions.env pins INDXParse to a full commit"
    return m.group(1)


PIP = """#!/bin/sh
echo "$*" >> "$PIP_LOG"
case "$*" in *--force-reinstall*) rc=${PIP_RC1:-0} ;; *) rc=${PIP_RC2:-0} ;; esac
if [ "$rc" = 0 ] && [ ! -e "$(dirname "$0")/INDXParse.py" ]; then
    printf '#!/bin/sh\\nexit 0\\n' > "$(dirname "$0")/INDXParse.py"
    chmod +x "$(dirname "$0")/INDXParse.py"
fi
exit $rc
"""


def _venv(tmp_path: Path, installed_commit: str, script: str | None = "#!/bin/sh\nexit 0\n") -> dict:
    """A venv whose python reports `installed_commit` and whose pip logs its calls."""
    bin_dir = tmp_path / ".venv" / "bin"
    bin_dir.mkdir(parents=True)
    for name, text in (("python", '#!/bin/sh\necho "$AT"\n'), ("pip", PIP)):
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    if script is not None:
        (bin_dir / "INDXParse.py").write_text(script)
        (bin_dir / "INDXParse.py").chmod(0o755)
    return {**os.environ, "AT": installed_commit, "PIP_LOG": str(tmp_path / "pip.log")}


def _pip_calls(tmp_path: Path) -> list[str]:
    log = tmp_path / "pip.log"
    return log.read_text().splitlines() if log.exists() else []


RUN_STEP = 'if install_indxparse; then echo "step=0"; else echo "step=1"; fi'
OTHER_COMMIT = "1" * 40  # synthetic: any commit that is not the pin


def test_indxparse_at_another_commit_is_forced_to_the_pin(tmp_path):
    env = _venv(tmp_path, installed_commit=OTHER_COMMIT)
    res = _run(tmp_path, RUN_STEP, env=env)
    assert "step=0" in res.stdout, res.stdout
    spec = f"indxparse @ git+https://github.com/williballenthin/INDXParse@{_pin()}"
    assert _pip_calls(tmp_path) == [f"install --force-reinstall --no-deps {spec}",
                                    f"install {spec}"]


def test_indxparse_at_the_pin_without_its_script_is_installed_again(tmp_path):
    env = _venv(tmp_path, installed_commit=_pin(), script=None)
    res = _run(tmp_path, RUN_STEP, env=env)
    assert "step=0" in res.stdout, res.stdout
    assert [c.split(" indxparse")[0] for c in _pip_calls(tmp_path)] == [
        "install --force-reinstall --no-deps", "install"]


def test_a_failed_dependency_install_keeps_the_tool(tmp_path):
    env = {**_venv(tmp_path, installed_commit=OTHER_COMMIT), "PIP_RC2": "1"}
    res = _run(tmp_path, RUN_STEP, env=env)
    assert "step=0" in res.stdout, "INDXParse.py itself does not need jinja2"
    assert "WARN:" in res.stdout and "dependencies" in res.stdout
    assert len(_pip_calls(tmp_path)) == 2


def _dist(site: Path, commit: str) -> None:
    """What pip leaves for a VCS install: a dist-info with direct_url.json."""
    info = site / "indxparse-1.1.9.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: indxparse\nVersion: 1.1.9\n")
    (info / "direct_url.json").write_text(json.dumps({
        "url": "https://github.com/williballenthin/INDXParse",
        "vcs_info": {"vcs": "git", "commit_id": commit, "requested_revision": commit}}))


def test_the_pin_check_reads_the_commit_pip_recorded(tmp_path):
    """The step's own python one-liner, run for real against a dist-info."""
    env = _venv(tmp_path, installed_commit="")
    (tmp_path / ".venv" / "bin" / "python").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    site = tmp_path / "site"
    env = {**env, "PYTHONPATH": str(site)}
    _dist(site, _pin())
    res = _run(tmp_path, RUN_STEP, env=env)
    assert "already installed" in res.stdout and _pip_calls(tmp_path) == [], res.stdout
    shutil.rmtree(site)
    _dist(site, OTHER_COMMIT)
    res = _run(tmp_path, RUN_STEP, env=env)
    assert _pip_calls(tmp_path)[0].startswith("install --force-reinstall --no-deps"), res.stdout


def test_indxparse_at_the_pin_runs_pip_not_at_all(tmp_path):
    env = _venv(tmp_path, installed_commit=_pin())
    res = _run(tmp_path, RUN_STEP, env=env)
    assert "step=0" in res.stdout and "already installed" in res.stdout
    assert _pip_calls(tmp_path) == []


def test_a_failed_indxparse_fetch_stops_before_the_second_call(tmp_path):
    env = {**_venv(tmp_path, installed_commit="", script=None), "PIP_RC1": "1"}
    res = _run(tmp_path, RUN_STEP, env=env)
    assert "step=1" in res.stdout
    assert "WARN: Could not install INDXParse" in res.stdout and "reports it missing" in res.stdout
    assert len(_pip_calls(tmp_path)) == 1


def test_an_indxparse_that_does_not_start_fails_the_step(tmp_path):
    env = _venv(tmp_path, installed_commit=_pin(), script="#!/bin/sh\nexit 3\n")
    res = _run(tmp_path, RUN_STEP, env=env)
    assert "step=1" in res.stdout and "does not start" in res.stdout


def test_the_unrunnable_copy_goes_only_after_the_venv_copy_started():
    assert _block(r"^if install_indxparse; then\n    remove_unrunnable_indxparse\nfi$")
    spec = INSTALL_SH.index('git+https://github.com/williballenthin/INDXParse@${INDXPARSE_REF}')
    step = INSTALL_SH.index("\nif install_indxparse; then\n")
    requirements = INSTALL_SH.index('"$VENV_DIR/bin/pip" install -r "$ATLAS_DIR/requirements.txt"')
    assert requirements < step and spec < step, "installed into the venv once it exists"
    assert not re.search(r'install -m 0755 "\$INDX_SRC"', INSTALL_SH), \
        "the package module is no command: it is not copied to /usr/local/bin"


def test_a_module_copied_as_indxparse_is_removed_and_forgotten(tmp_path):
    target = tmp_path / "INDXParse.py"
    target.write_text("#    This file is part of a package.\nimport argparse\n")
    target.chmod(0o755)
    res = _run(tmp_path, 'remove_unrunnable_indxparse\nprintf "forgot:%s\\n" "${MANIFEST_FORGET_PATHS[@]}"',
               env=_shims(tmp_path, sudo='#!/bin/sh\nexec "$@"\n'), stale=str(target))
    assert res.returncode == 0, res.stderr
    assert not target.exists()
    assert f"forgot:{target}" in res.stdout.split()
    assert "INFO: Removed" in res.stdout


def test_a_working_indxparse_with_an_interpreter_line_stays(tmp_path):
    target = tmp_path / "INDXParse.py"
    target.write_text("#!/usr/bin/env python3\nprint('ok')\n")
    target.chmod(0o755)
    res = _run(tmp_path, 'remove_unrunnable_indxparse\necho "forgotten=${#MANIFEST_FORGET_PATHS[@]}"',
               env=_shims(tmp_path, sudo='#!/bin/sh\nexec "$@"\n'), stale=str(target))
    assert res.returncode == 0, res.stderr
    assert target.exists() and "forgotten=0" in res.stdout


def test_a_copy_that_cannot_be_removed_is_reported_and_stays_recorded(tmp_path):
    target = tmp_path / "INDXParse.py"
    target.write_text("# a package module\n")
    res = _run(tmp_path, 'remove_unrunnable_indxparse\necho "forgotten=${#MANIFEST_FORGET_PATHS[@]}"',
               env=_shims(tmp_path, sudo="#!/bin/sh\nexit 1\n"), stale=str(target))
    assert res.returncode == 0, res.stderr
    assert target.exists() and "forgotten=0" in res.stdout
    assert "WARN: Could not remove" in res.stdout


def test_no_copy_in_usr_local_bin_is_nothing_to_do(tmp_path):
    res = _run(tmp_path, 'remove_unrunnable_indxparse\necho "forgotten=${#MANIFEST_FORGET_PATHS[@]}"',
               stale=str(tmp_path / "absent" / "INDXParse.py"))
    assert res.returncode == 0, res.stderr
    assert res.stdout.split() == ["forgotten=0"]


def test_the_dotnet_step_looks_before_it_installs():
    """The snapshot of what was installed has to precede the attempts,
    or the step would record the packages it had just installed as present."""
    snapshot = INSTALL_SH.index("DOTNET_PKG_PRESENT=0; pkg_installed dotnet-runtime-9.0")
    assert INSTALL_SH.index("MS_PROD_PRESENT=0; pkg_installed packages-microsoft-prod") > snapshot
    assert INSTALL_SH.index("\npkg_installed() {") < snapshot
    ppa = INSTALL_SH.index("DOTNET_PPA_PRESENT=0; ppa_configured dotnet/backports")
    assert INSTALL_SH.index("\nppa_configured() {") < snapshot < ppa
    for attempt in ("if _install_dotnet9_ubuntu24 &>", "if _install_dotnet9_msrepo &>"):
        assert INSTALL_SH.index(attempt) > ppa, attempt


# ── ccl_chromium_reader (the library pyhindsight imports at start) ───────────

def _ccl_pins() -> tuple[str, str]:
    text = VERSIONS_FILE.read_text()
    refs = [re.search(rf"^{name}=([0-9a-f]{{40}})$", text, re.M)
            for name in ("CCL_CHROMIUM_READER_REF", "CCL_SIMPLESNAPPY_REF")]
    assert all(refs), "install-versions.env pins both ccl packages to a full commit"
    return refs[0].group(1), refs[1].group(1)


CCL_PIP = """#!/bin/sh
echo "$*" >> "$PIP_LOG"
case "$*" in *--no-deps*) exit ${PIP_RC1:-0} ;; *) exit ${PIP_RC2:-0} ;; esac
"""

# The venv python answers the two questions the step asks: which commits pip
# recorded (the direct_url one-liner) and whether pyhindsight's Chrome module
# imports.
CCL_PYTHON = """#!/bin/sh
case "$*" in
  *direct_url*) echo "$AT" ;;
  *pyhindsight*) exit ${IMPORT_RC:-0} ;;
esac
"""


def _ccl_venv(tmp_path: Path, **env) -> dict:
    bin_dir = tmp_path / ".venv" / "bin"
    bin_dir.mkdir(parents=True)
    for name, text in (("python", CCL_PYTHON), ("pip", CCL_PIP)):
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    return {**os.environ, "PIP_LOG": str(tmp_path / "pip.log"), **env}


CCL_STEP = 'if install_ccl_chromium_reader; then echo "step=0"; else echo "step=1"; fi'


def test_the_ccl_pins_are_installed_without_dependencies_then_the_pypi_libraries(tmp_path):
    reader, snappy = _ccl_pins()
    res = _run(tmp_path, CCL_STEP, env=_ccl_venv(tmp_path, AT=f"{OTHER_COMMIT} {OTHER_COMMIT}"))
    assert "step=0" in res.stdout and "OK: Installed ccl_chromium_reader" in res.stdout, res.stdout
    base = "git+https://github.com/cclgroupltd"
    assert _pip_calls(tmp_path) == [
        f"install --force-reinstall --no-deps ccl_simplesnappy @ {base}/ccl_simplesnappy@{snappy} "
        f"ccl_chromium_reader @ {base}/ccl_chromium_reader@{reader}",
        "install Brotli>=1.0.9,<=1.2.0 zstd==1.5.7.2"]


def test_ccl_at_the_pins_that_imports_runs_pip_not_at_all(tmp_path):
    reader, snappy = _ccl_pins()
    res = _run(tmp_path, CCL_STEP, env=_ccl_venv(tmp_path, AT=f"{reader} {snappy}"))
    assert "step=0" in res.stdout and "already installed" in res.stdout
    assert _pip_calls(tmp_path) == []


def test_ccl_at_the_pins_that_does_not_import_is_installed_again(tmp_path):
    reader, snappy = _ccl_pins()
    res = _run(tmp_path, CCL_STEP, env=_ccl_venv(tmp_path, AT=f"{reader} {snappy}", IMPORT_RC="1"))
    assert len(_pip_calls(tmp_path)) == 2
    assert "step=1" in res.stdout and "does not import" in res.stdout


def test_a_failed_ccl_fetch_is_a_warning_and_stops_before_the_pypi_libraries(tmp_path):
    res = _run(tmp_path, CCL_STEP, env=_ccl_venv(tmp_path, AT="", PIP_RC1="1"))
    assert "step=1" in res.stdout and "WARN: Could not install ccl_chromium_reader" in res.stdout
    assert "misc.hindsight_chrome reports the missing module" in res.stdout
    assert len(_pip_calls(tmp_path)) == 1


def test_failed_pypi_libraries_are_a_warning_too(tmp_path):
    res = _run(tmp_path, CCL_STEP, env=_ccl_venv(tmp_path, AT="", PIP_RC2="1"))
    assert "step=1" in res.stdout and "WARN: Could not install ccl_chromium_reader" in res.stdout
    assert len(_pip_calls(tmp_path)) == 2


def test_the_ccl_pin_check_reads_the_commits_pip_recorded(tmp_path):
    """The step's own python one-liner, run for real against two dist-infos."""
    reader, snappy = _ccl_pins()
    env = _ccl_venv(tmp_path)
    site = tmp_path / "site"
    for name, version, commit in (("ccl_chromium_reader", "0.3.18", reader),
                                  ("ccl_simplesnappy", "0.4", snappy)):
        info = site / f"{name}-{version}.dist-info"
        info.mkdir(parents=True)
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        (info / "direct_url.json").write_text(json.dumps({
            "url": f"https://github.com/cclgroupltd/{name}",
            "vcs_info": {"vcs": "git", "commit_id": commit, "requested_revision": commit}}))
    # pyhindsight's Chrome module only has to import.
    chrome = site / "pyhindsight" / "browsers"
    chrome.mkdir(parents=True)
    for init in (site / "pyhindsight" / "__init__.py", chrome / "__init__.py", chrome / "chrome.py"):
        init.write_text("")
    (tmp_path / ".venv" / "bin" / "python").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    env = {**env, "PYTHONPATH": str(site)}
    res = _run(tmp_path, CCL_STEP, env=env)
    assert "already installed" in res.stdout and _pip_calls(tmp_path) == [], res.stdout
    shutil.rmtree(site / "ccl_simplesnappy-0.4.dist-info")
    _run(tmp_path, CCL_STEP, env=env)
    assert _pip_calls(tmp_path)[0].startswith("install --force-reinstall --no-deps"), \
        "one distribution off its pin installs both again"


def test_the_ccl_step_runs_after_the_requirements_and_is_optional():
    step = INSTALL_SH.index("\ninstall_ccl_chromium_reader || true\n")
    requirements = INSTALL_SH.index('"$VENV_DIR/bin/pip" install -r "$ATLAS_DIR/requirements.txt"')
    assert requirements < step, "pyhindsight is installed before the library it imports"


# ── what a step created: record_created, place_link, ppa_configured ──────────
# A record is taken from what a step changed, never from what is there after
# it. The step tests run install.sh's own step text with its gate opened and
# its system paths moved under tmp_path, so what the host has installed never
# decides which branch runs.

SUDO = '#!/bin/sh\nexec "$@"\n'

# curl -fsSL <url> [-o <file>]: with -o, writes $FETCH/<last part of the url>
# (exit 22 when there is none); without, prints an empty release listing.
CURL = """#!/bin/sh
out=""; url=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift ;;
        --max-time) shift ;;
        -*) ;;
        *) url="$1" ;;
    esac
    shift
done
echo "$url" >> "$FETCH_LOG"
[ -n "$out" ] || { echo '{}'; exit 0; }
[ -f "$FETCH/${url##*/}" ] || exit 22
cat "$FETCH/${url##*/}" > "$out"
"""

def _step_env(tmp_path: Path, **scripts: str) -> dict:
    for name in ("fetch", "tmp"):
        (tmp_path / name).mkdir(exist_ok=True)
    env = _shims(tmp_path, sudo=SUDO, curl=CURL, **scripts)
    return {**env, "FETCH": str(tmp_path / "fetch"), "FETCH_LOG": str(tmp_path / "fetch.log"),
            "TMPDIR": str(tmp_path / "tmp")}

def _zip(path: Path, members: dict[str, str]) -> None:
    with zipfile.ZipFile(path, "w") as z:
        for name, text in members.items():
            z.writestr(name, text)

def _version(name: str) -> str:
    return re.search(rf'^{name}="?([^"\s]+)', VERSIONS_FILE.read_text(), re.M).group(1)

def _paths(atlas_dir: Path) -> set[tuple[str, str]]:
    return {(p["type"], p["path"]) for p in _manifest(atlas_dir)["installed_paths"]}

def test_a_folder_the_step_made_is_recorded_whole(tmp_path):
    d = tmp_path / "tools"
    res = _run(tmp_path, f'B=$(entries_of "{d}")\nmkdir -p "{d}/RECmd"\ntouch "{d}/MFTECmd.dll"\n'
                         f'record_created "{d}" "$B"\nwrite_manifest')
    assert res.returncode == 0, res.stderr
    assert _paths(tmp_path) == {("dir", str(d))}

def test_a_preseeded_folder_records_only_what_the_step_added(tmp_path):
    """Neither the folder nor what it held is Atlas's: uninstall.sh removes
    only the entries recorded here."""
    d, empty = tmp_path / "tools", tmp_path / "empty"
    (d / "PECmd").mkdir(parents=True)
    (d / "PECmd.dll").write_text("seeded")
    empty.mkdir()
    res = _run(tmp_path, "\n".join([
        f'B=$(entries_of "{d}"); E=$(entries_of "{empty}")',
        f'mkdir "{d}/EvtxeCmd"; touch "{d}/MFTECmd.dll" "{d}/.hidden"; ln -s PECmd.dll "{d}/alias"',
        f'touch "{empty}/pdfid.py"',
        f'record_created "{d}" "$B"; record_created "{empty}" "$E"',
        "write_manifest"]))
    assert res.returncode == 0, res.stderr
    assert _paths(tmp_path) == {
        ("dir", f"{d}/EvtxeCmd"), ("file", f"{d}/MFTECmd.dll"), ("file", f"{d}/.hidden"),
        ("symlink", f"{d}/alias"), ("file", f"{empty}/pdfid.py")}

def test_a_step_that_added_nothing_records_nothing(tmp_path):
    held, absent = tmp_path / "held", tmp_path / "absent"
    held.mkdir()
    (held / "README").write_text("theirs")
    res = _run(tmp_path, f'B=$(entries_of "{held}"); A=$(entries_of "{absent}")\n'
                         f'record_created "{held}" "$B"; record_created "{absent}" "$A"\n'
                         'echo "absent=$A count=${#MANIFEST_PATHS[@]}"')
    assert res.returncode == 0, res.stderr
    assert "absent=/ count=0" in res.stdout

def test_a_folder_that_could_not_be_listed_records_nothing(tmp_path):
    """Unreadable before and readable after: an empty "before" would claim
    every entry the folder already held."""
    if os.geteuid() == 0:
        pytest.skip("root lists any folder")
    d = tmp_path / "locked"
    d.mkdir()
    (d / "PECmd.dll").write_text("seeded")
    d.chmod(0)
    try:
        res = _run(tmp_path, f'B=$(entries_of "{d}")\nchmod 755 "{d}"\nrecord_created "{d}" "$B"\n'
                             'echo "before=$B count=${#MANIFEST_PATHS[@]}"')
    finally:
        d.chmod(0o755)
    assert res.returncode == 0, res.stderr
    assert "before=// count=0" in res.stdout

def test_place_link_links_a_free_path_and_a_link_that_leads_nowhere(tmp_path):
    target, free, dangling = tmp_path / "vol", tmp_path / "free", tmp_path / "dangling"
    target.write_text("#!/bin/sh\n")
    dangling.symlink_to(tmp_path / "nowhere")
    res = _run(tmp_path, "\n".join([
        f'rc=0; place_link "{target}" "{free}" || rc=$?; echo "free=$rc"',
        f'rc=0; place_link "{target}" "{dangling}" || rc=$?; echo "dangling=$rc"',
        "write_manifest"]), env=_shims(tmp_path, sudo=SUDO))
    assert res.returncode == 0, res.stderr
    assert "free=0" in res.stdout and "dangling=0" in res.stdout
    assert os.readlink(free) == os.readlink(dangling) == str(target)
    assert _paths(tmp_path) == {("symlink", str(free)), ("symlink", str(dangling))}

def test_place_link_leaves_a_link_already_at_its_target(tmp_path):
    target, link = tmp_path / "vol", tmp_path / "link"
    target.write_text("#!/bin/sh\n")
    link.symlink_to(target)
    res = _run(tmp_path, f'rc=0; place_link "{target}" "{link}" || rc=$?\n'
                         'echo "rc=$rc count=${#MANIFEST_PATHS[@]}"', env=_shims(tmp_path, sudo=SUDO))
    assert "rc=0 count=0" in res.stdout, res.stderr

@pytest.mark.parametrize("kind", ["file", "working link"])
def test_place_link_leaves_what_is_not_atlass_and_drops_its_record(tmp_path, kind):
    target, other, link = tmp_path / "vol", tmp_path / "their-vol", tmp_path / "link"
    target.write_text("#!/bin/sh\n")
    other.write_text("#!/bin/sh\necho theirs\n")
    if kind == "file":
        link.write_text("#!/bin/sh\necho theirs\n")
    else:
        link.symlink_to(other)
    _seed(tmp_path, installed_paths=[{"type": "symlink", "path": str(link)}])
    res = _run(tmp_path, f'rc=0; place_link "{target}" "{link}" || rc=$?; echo "rc=$rc"\nwrite_manifest',
               env=_shims(tmp_path, sudo=SUDO))
    assert res.returncode == 0, res.stderr
    assert "rc=2" in res.stdout and "WARN:" not in res.stdout, "its caller words what stays"
    if kind == "file":
        assert not link.is_symlink() and link.read_text() == "#!/bin/sh\necho theirs\n"
    else:
        assert os.readlink(link) == str(other)
    assert _paths(tmp_path) == set(), "an earlier run's claim on it leaves the manifest"

GIFT_DEB822 = ("Types: deb\nURIs: https://ppa.launchpadcontent.net/gift/stable/ubuntu/\n"
               "Suites: noble\nComponents: main\n")

def _apt_tree(tmp_path: Path, name: str = "", text: str = "", sources_list: str = "") -> Path:
    root = tmp_path / "apt"
    (root / "sources.list.d").mkdir(parents=True, exist_ok=True)
    (root / "sources.list").write_text(sources_list)
    if name:
        (root / "sources.list.d" / name).write_text(text)
    return root

@pytest.mark.parametrize("name,text,sources_list,query,expected", [
    ("gift-ubuntu-stable-noble.sources", GIFT_DEB822, "", "gift/stable", True),
    ("gift-ubuntu-stable-noble.list",
     "deb https://ppa.launchpadcontent.net/gift/stable/ubuntu noble main\n", "", "gift/stable", True),
    ("", "", "deb http://ppa.launchpad.net/gift/stable/ubuntu jammy main\n", "gift/stable", True),
    ("gift.list", "# deb http://ppa.launchpadcontent.net/gift/stable/ubuntu noble main\n", "",
     "gift/stable", True),
    ("dotnet-ubuntu-backports-noble.sources", GIFT_DEB822.replace("gift/stable", "dotnet/backports"),
     "", "gift/stable", False),
    ("gift-ubuntu-stable-noble.sources.save", GIFT_DEB822, "", "gift/stable", False),
    ("gift-ubuntu-stable-noble.sources", GIFT_DEB822, "", "gift/stab", False),
])
def test_ppa_configured_reads_both_source_formats(tmp_path, name, text, sources_list, query, expected):
    apt = _apt_tree(tmp_path, name, text, sources_list)
    res = _run(tmp_path, f"if ppa_configured {query}; then echo yes; else echo no; fi", apt=str(apt))
    assert res.stdout.split() == ["yes" if expected else "no"], res.stderr

def test_ppa_configured_reads_a_source_file_linked_into_the_folder(tmp_path):
    apt = _apt_tree(tmp_path)
    kept = tmp_path / "kept.sources"
    kept.write_text(GIFT_DEB822)
    (apt / "sources.list.d" / "gift.sources").symlink_to(kept)
    res = _run(tmp_path, "if ppa_configured gift/stable; then echo yes; else echo no; fi", apt=str(apt))
    assert res.stdout.split() == ["yes"], res.stderr

@pytest.mark.skipif(not shutil.which("unzip"), reason="the EZ step extracts with unzip")
@pytest.mark.parametrize("preseeded", [True, False])
def test_the_ez_step_records_only_the_tools_it_added(tmp_path, preseeded):
    ez = tmp_path / "ez"
    env = {**_step_env(tmp_path), "ATLAS_EZ_TOOLS": str(ez)}
    _zip(tmp_path / "fetch" / "MFTECmd.zip", {"MFTECmd.dll": "x", "MFTECmd.runtimeconfig.json": "{}"})
    _zip(tmp_path / "fetch" / "RECmd.zip", {"RECmd/RECmd.dll": "x"})
    if preseeded:   # every other tool in place, as SIFT leaves it
        listed = _run(tmp_path, "\n".join([_block(r"^EZ_TOOLS=\(\n.*?^\)$"),
                                           _block(r"^ez_dll\(\) \{\n.*?^\}$"),
                                           'for t in "${EZ_TOOLS[@]}"; do ez_dll "$t"; done']))
        for rel in listed.stdout.split():
            if rel not in ("MFTECmd.dll", "RECmd/RECmd.dll"):
                (ez / rel).parent.mkdir(parents=True, exist_ok=True)
                (ez / rel).write_text("seeded")
    step = _block(r'^EZ_DIR="\$\{ATLAS_EZ_TOOLS:-/opt/zimmermantools\}"$.*?^EZ_MISSING=\(\)$.*?^fi$')
    res = _run(tmp_path, step + "\nwrite_manifest", env=env)
    assert res.returncode == 0, res.stdout + res.stderr
    if preseeded:
        assert "OK: Installed 2 EZ Tools" in res.stdout
        assert _paths(tmp_path) == {("file", f"{ez}/MFTECmd.dll"), ("dir", f"{ez}/RECmd"),
                                    ("file", f"{ez}/MFTECmd.runtimeconfig.json")}
    else:
        assert "EZ Tools partially installed" in res.stdout   # two archives exist
        assert _paths(tmp_path) == {("dir", str(ez))}

@pytest.mark.parametrize("present", [False, True])
def test_the_vol_step_never_replaces_a_program_already_there(tmp_path, present):
    vol, link = tmp_path / ".venv" / "bin" / "vol", tmp_path / "usr-local-bin-vol"
    vol.parent.mkdir(parents=True)
    vol.write_text("#!/bin/sh\n")
    vol.chmod(0o755)
    if present:
        link.write_text("#!/bin/sh\necho theirs\n")
    step = _block(r'^if \[ -x "\$VENV_DIR/bin/vol" \]; then$.*?^fi$').replace("/usr/local/bin/vol", str(link))
    res = _run(tmp_path, step + "\nwrite_manifest", env=_shims(tmp_path, sudo=SUDO))
    assert res.returncode == 0, res.stdout + res.stderr
    if present:
        assert f"the program at {link} stays" in res.stdout and "WARN:" not in res.stdout
        assert link.read_text() == "#!/bin/sh\necho theirs\n" and _paths(tmp_path) == set()
    else:
        assert "symlinked from venv" in res.stdout and os.readlink(link) == str(vol)
        assert _paths(tmp_path) == {("symlink", str(link))}

DIDIER_GATE = "if command -v pdfid.py &>/dev/null && command -v pdf-parser.py &>/dev/null; then"

# git clone … <dir>: logs the call; CLONE=1 makes <dir> with both tools,
# otherwise it fails, as a clone into a folder that is not empty does.
GIT_CLONE = """#!/bin/sh
echo "$@" >> "$GIT_LOG"
for last; do :; done
[ "$CLONE" = 1 ] || exit 128
mkdir -p "$last" && echo x > "$last/pdfid.py" && echo x > "$last/pdf-parser.py"
"""

def _didier_run(tmp_path: Path, suite: Path, bindir: Path, clone: bool):
    step = (_block(r"^" + re.escape(DIDIER_GATE) + r"$.*?^fi$")
            .replace(DIDIER_GATE, "if false; then")
            .replace('DS_SUITE_DIR="/opt/didierstevens"', f'DS_SUITE_DIR="{suite}"')
            .replace("/usr/local/bin/", f"{bindir}/"))
    env = {**_step_env(tmp_path, git=GIT_CLONE), "GIT_LOG": str(tmp_path / "git.log"),
           "CLONE": "1" if clone else "0"}
    return _run(tmp_path, step + "\nwrite_manifest", env=env)

def test_the_didier_step_words_a_program_it_leaves_in_place_once(tmp_path):
    """place_link prints nothing, so a state its caller finds fine never
    reaches the install summary; a caller that is left degraded says so in
    one warning naming the program that stays and the tool left unlinked."""
    suite, bindir = tmp_path / "didierstevens", tmp_path / "bin"
    bindir.mkdir()
    (bindir / "pdfid.py").write_text("theirs")
    res = _didier_run(tmp_path, suite, bindir, clone=True)
    assert res.returncode == 0, res.stdout + res.stderr
    warns = [line for line in res.stdout.splitlines() if line.startswith("WARN:")]
    assert len(warns) == 1 and f"{bindir}/pdfid.py" in warns[0] and f"{suite}/pdfid.py" in warns[0], warns
    assert (bindir / "pdfid.py").read_text() == "theirs"
    assert _paths(tmp_path) == {("dir", str(suite)), ("symlink", f"{bindir}/pdf-parser.py")}

@pytest.mark.parametrize("existing", [True, False])
def test_the_didier_step_records_the_suite_folder_only_when_it_made_it(tmp_path, existing):
    suite, bindir = tmp_path / "didierstevens", tmp_path / "bin"
    bindir.mkdir()
    if existing:
        suite.mkdir()
        for tool in ("pdfid.py", "pdf-parser.py"):
            (suite / tool).write_text("theirs")
    res = _didier_run(tmp_path, suite, bindir, clone=not existing)
    assert res.returncode == 0, res.stdout + res.stderr
    assert (tmp_path / "git.log").read_text().startswith("clone "), "the step ran its clone"
    links = {("symlink", f"{bindir}/pdfid.py"), ("symlink", f"{bindir}/pdf-parser.py")}
    assert _paths(tmp_path) == (links if existing else links | {("dir", str(suite))})
    assert os.readlink(bindir / "pdfid.py") == str(suite / "pdfid.py")

# add-apt-repository -y ppa:<owner/name>: logs the call; WRITES=1 writes that
# PPA's source into the scratch tree first; exits ADD_RC either way.
ADD_APT_REPOSITORY = """#!/bin/sh
echo "$@" >> "$ADD_LOG"
if [ "$WRITES" = 1 ]; then
    printf 'Types: deb\\nURIs: https://ppa.launchpadcontent.net/%s/ubuntu/\\n' "${2#ppa:}" \\
        > "$APT_ROOT/sources.list.d/added.sources"
fi
exit "$ADD_RC"
"""

# writes a source, the add's status, configured before -> flag
PPA_CASES = [(True, 0, False, "1"), (True, 1, False, "1"), (False, 0, False, "0"), (True, 0, True, "0")]

def _ppa_env(tmp_path: Path, ppa: str, writes: bool, add_rc: int, configured: bool) -> tuple[dict, Path]:
    apt = _apt_tree(tmp_path, *(("before.sources", GIFT_DEB822.replace("gift/stable", ppa))
                                if configured else ()))
    env = _step_env(tmp_path, add_apt_repository=ADD_APT_REPOSITORY, dpkg_query=DPKG_QUERY,
                    apt_get='#!/bin/sh\necho "$@" >> "$APT_LOG"\n[ "$1" = update ]\n')
    return {**env, "ADD_LOG": str(tmp_path / "add.log"), "WRITES": "1" if writes else "0",
            "ADD_RC": str(add_rc), "APT_ROOT": str(apt), "APT_LOG": str(tmp_path / "apt.log"),
            "PRESENT": "", "RC_PKGS": "", "MULTI": ""}, apt

PLASO_GATE = "if command -v log2timeline.py &>/dev/null; then"

@pytest.mark.parametrize("writes,add_rc,configured,flag", PPA_CASES)
def test_the_gift_ppa_is_flagged_only_when_the_plaso_step_brought_it_in(
        tmp_path, writes, add_rc, configured, flag):
    env, apt = _ppa_env(tmp_path, "gift/stable", writes, add_rc, configured)
    step = _block(r"^" + re.escape(PLASO_GATE) + r"$.*?^fi$").replace(PLASO_GATE, "if false; then")
    res = _run(tmp_path, f'OS_ID=ubuntu\n{step}\necho "flag=$MANIFEST_FLAG_GIFT_PPA"', env=env, apt=str(apt))
    assert res.returncode == 0, res.stdout + res.stderr
    assert (tmp_path / "add.log").read_text().split() == ["-y", "ppa:gift/stable"], "the add ran"
    assert f"flag={flag}" in res.stdout

@pytest.mark.parametrize("writes,add_rc,configured,flag", PPA_CASES)
def test_the_dotnet_ppa_is_flagged_only_when_the_step_brought_it_in(
        tmp_path, writes, add_rc, configured, flag):
    """The runtime install fails after the add in every case: a PPA the add
    wrote stays on the system, so its flag cannot wait for the runtime."""
    env, apt = _ppa_env(tmp_path, "dotnet/backports", writes, add_rc, configured)
    step = _block(r'^    DOTNET_PKG_PRESENT=0; pkg_installed dotnet-runtime-9\.0.*?^    rm -f "\$DOTNET_INSTALL_LOG"$')
    res = _run(tmp_path, f'OS_ID=ubuntu; OS_VERSION=24.04; DOTNET9_OK=0; DOTNET_RUNTIME=""\n{step}\n'
                         'echo "flag=$MANIFEST_FLAG_DOTNET_PPA ok=$DOTNET9_OK"', env=env, apt=str(apt))
    assert res.returncode == 0, res.stdout + res.stderr
    assert (tmp_path / "add.log").read_text().count("ppa:dotnet/backports") == 2, "both attempts ran"
    assert f"flag={flag} ok=0" in res.stdout

DIE_GATE = "if command -v diec &>/dev/null || command -v die &>/dev/null; then"

@pytest.mark.parametrize("installed_before", [False, True])
def test_detect_it_easy_is_recorded_as_its_package_not_as_a_file(tmp_path, installed_before):
    state = tmp_path / "dpkg"
    state.mkdir()
    if installed_before:
        (state / "example-die").touch()
    env = {**_step_env(tmp_path,
                       dpkg_deb='#!/bin/sh\n[ "$1" = -f ] && [ "$3" = Package ] && echo example-die\n',
                       dpkg_query='#!/bin/sh\nfor last; do :; done\n[ -f "$STATE/$last" ] || exit 1\n'
                                  'printf "ii "\n',
                       apt_get='#!/bin/sh\necho "$@" >> "$APT_LOG"\ntouch "$STATE/example-die"\n'),
           "STATE": str(state), "APT_LOG": str(tmp_path / "apt.log")}
    (tmp_path / "fetch" / f"die_{_version('DIE_VERSION')}_Ubuntu_24.04_amd64.deb").write_text("deb")
    step = _block(r"^" + re.escape(DIE_GATE) + r"$.*?^fi$").replace(DIE_GATE, "if false; then")
    res = _run(tmp_path, f"OS_ID=ubuntu; OS_VERSION=24.04\n{step}\nwrite_manifest", env=env)
    assert res.returncode == 0, res.stdout + res.stderr
    assert (tmp_path / "apt.log").read_text().startswith("install -y "), "the package install ran"
    m = _manifest(tmp_path)
    assert m["new_apt_packages"] == ([] if installed_before else ["example-die"])
    assert m["installed_paths"] == [], "a package's file is never recorded as a path"

@pytest.mark.skipif(not shutil.which("unzip"), reason="the Hayabusa step extracts with unzip")
def test_a_hayabusa_copy_that_stops_the_run_leaves_the_folder_it_made_recorded(tmp_path):
    home, version = tmp_path / "hayabusa", _version("HAYABUSA_VERSION")
    env = _step_env(tmp_path, cp="#!/bin/sh\nexit 1\n")
    _zip(tmp_path / "fetch" / f"hayabusa-{version}-all-platforms.zip",
         {f"hayabusa-{version}-lin-x64-musl": "x", "rules/a.yml": "x"})
    step = _block(r"^HAYABUSA_HOME=.*?^fi$").replace(
        'HAYABUSA_HOME="$HOME/.local/share/atlas/hayabusa"', f'HAYABUSA_HOME="{home}"')
    res = _run(tmp_path, f"trap _manifest_on_exit EXIT\n{step}\necho unreachable", env=env)
    assert res.returncode != 0 and "unreachable" not in res.stdout, "the failing copy stops the run"
    assert ("dir", str(home)) in _paths(tmp_path)

def _rip_repo(tmp_path: Path) -> tuple[str, str]:
    """A local repository standing in for RegRipper's, with rip.pl in it."""
    src = tmp_path / "rr-src"
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
           "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false"]
    subprocess.run([*git, "init", "-q", str(src)], check=True)
    subprocess.run(["git", "-C", str(src), "config", "uploadpack.allowAnySHA1InWant", "true"], check=True)
    (src / "rip.pl").write_text("print 1;\n")
    subprocess.run([*git, "-C", str(src), "add", "rip.pl"], check=True)
    subprocess.run([*git, "-C", str(src), "commit", "-qm", "rip"], check=True)
    sha = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], check=True,
                         capture_output=True, text=True).stdout.strip()
    return f"file://{src}", sha

def _regripper_step(tmp_path: Path, url: str) -> str:
    return (_block(r'^REGRIPPER_DIR="/opt/regripper"$.*?^fi$')
            .replace('REGRIPPER_DIR="/opt/regripper"', f'REGRIPPER_DIR="{tmp_path}/regripper"')
            .replace('RIP_WRAPPER="/usr/local/bin/rip.pl"', f'RIP_WRAPPER="{tmp_path}/rip-wrapper"')
            .replace("https://github.com/keydet89/RegRipper4.0.git", url))

@pytest.mark.parametrize("ref_ok", [True, False])
def test_regripper_is_fetched_aside_and_moved_into_an_absent_folder(tmp_path, ref_ok):
    url, sha = _rip_repo(tmp_path)
    ref, rr = (sha if ref_ok else "0" * 40), tmp_path / "regripper"
    res = _run(tmp_path, f"REGRIPPER_REF={ref}\n{_regripper_step(tmp_path, url)}\nwrite_manifest",
               env=_step_env(tmp_path))
    assert res.returncode == 0, res.stdout + res.stderr
    if ref_ok:
        assert (rr / "rip.pl").is_file()
        assert _paths(tmp_path) == {("dir", str(rr)), ("file", f"{tmp_path}/rip-wrapper")}
    else:
        assert "WARN: Could not fetch RegRipper" in res.stdout
        assert not rr.exists() and _paths(tmp_path) == set()
    assert not list((tmp_path / "tmp").iterdir()), "the scratch checkout is gone"

@pytest.mark.parametrize("left", ["an interrupted attempt's .git", "the analyst's file"])
def test_a_regripper_folder_already_there_is_never_written_into(tmp_path, left):
    """The next run is not blocked by what a stopped attempt left either: it
    names the folder to move aside, and installs once it is gone."""
    url, sha = _rip_repo(tmp_path)
    rr = tmp_path / "regripper"
    if left.endswith(".git"):
        subprocess.run(["git", "init", "-q", str(rr)], check=True)
        subprocess.run(["git", "-C", str(rr), "remote", "add", "origin", url], check=True)
    else:
        rr.mkdir()
        (rr / "notes.txt").write_text("theirs")
    before = sorted(p.name for p in rr.iterdir())
    res = _run(tmp_path, f"REGRIPPER_REF={sha}\n{_regripper_step(tmp_path, url)}\nwrite_manifest",
               env=_step_env(tmp_path))
    assert res.returncode == 0, res.stdout + res.stderr
    assert f"WARN: {rr} is there without rip.pl" in res.stdout
    assert sorted(p.name for p in rr.iterdir()) == before and _paths(tmp_path) == set()

def test_uninstall_keeps_a_recorded_file_that_a_package_owns(tmp_path):
    """An earlier install recorded a package's own file as a path; removing it
    would break the package. A file no package owns is removed as before."""
    shutil.copy(REPO / "uninstall.sh", tmp_path / "uninstall.sh")
    owned, own = tmp_path / "usr-bin-diec", tmp_path / "chainsaw"
    owned.write_text("x")
    own.write_text("x")
    _seed(tmp_path, installed_paths=[{"type": "file", "path": str(owned)},
                                     {"type": "file", "path": str(own)}])
    env = {**_shims(tmp_path, sudo=SUDO, dpkg_query=f'#!/bin/sh\n[ "$1" = -S ] && [ "$2" = "{owned}" ]\n'),
           "HOME": str(tmp_path / "home")}
    res = subprocess.run(["bash", str(tmp_path / "uninstall.sh"), "-y"], capture_output=True,
                         text=True, env=env, timeout=60)
    assert res.returncode == 0, res.stdout + res.stderr
    assert f"not removed, a package owns it: {owned}" in res.stdout
    assert owned.exists() and not own.exists()

def test_every_folder_record_comes_from_what_its_step_created():
    """Outside record_created a folder is recorded only by a step that made
    it at a path empty at that moment: bulk_extractor's clone, RegRipper's
    move into an absent path, the chainsaw rules folders behind their own
    absence checks."""
    allowed = {'"$dir"', '"$dir/$entry"', '"$BE_DIR"', '"$REGRIPPER_DIR"',
               "/usr/local/share/chainsaw/rules", "/usr/local/share/chainsaw/rules/mft"}
    found = set(re.findall(r"record_path dir ([^\s;]+)", INSTALL_SH))
    assert found <= allowed, sorted(found - allowed)

def test_the_chainsaw_share_is_recorded_after_its_mkdir_and_after_its_last_copy():
    """The folder is recorded before any copy can abort the run, and what the
    copies added to a folder already there after the last of them."""
    call = 'record_created /usr/local/share/chainsaw "$CHAINSAW_SHARE_BEFORE"\n'
    assert INSTALL_SH.count(call) == 2
    first = INSTALL_SH.index(call)
    second = INSTALL_SH.index(call, first + 1)
    mkdir = INSTALL_SH.index("sudo mkdir -p /usr/local/share/chainsaw\n")
    first_copy = INSTALL_SH.index('sudo cp -r "$CHAINSAW_TMP/')
    last_copy = INSTALL_SH.rindex('sudo cp -r "$CHAINSAW_TMP/')
    done = INSTALL_SH.index('ok "Installed chainsaw v')
    assert mkdir < first < first_copy and last_copy < second < done

def test_every_link_outside_place_link_is_in_the_users_own_space():
    """Any other link goes through place_link, which never replaces a program
    that is already there."""
    rest = INSTALL_SH.replace(_block(r"^place_link\(\) \{\n.*?^\}$"), "")
    links = sorted(line.strip() for line in re.findall(r"^\s*(?:sudo )?ln -s.*$", rest, re.M))
    assert links == ['ln -sfn "$HOME/cases" "$ATLAS_DIR/cases"', 'ln -sfn "$VENV_DIR" "$HOME/.venv"']


# ── Vinetto ──────────────────────────────────────────────────────────────────

def _vinetto_pin() -> str:
    m = re.search(r"^VINETTO_REF=([0-9a-f]{40})$", VERSIONS_FILE.read_text(), re.M)
    assert m, "install-versions.env pins Vinetto to a full commit"
    return m.group(1)


VINETTO_STEP = 'if install_vinetto; then echo "step=0"; else echo "step=1"; fi'
VINETTO_SPEC = "vinetto @ git+https://github.com/AtesComp/Vinetto@{}"


def _vinetto_venv(tmp_path: Path, installed_commit: str, script: str | None = "#!/bin/sh\nexit 0\n") -> dict:
    env = _venv(tmp_path, installed_commit, script=None)
    pip = tmp_path / ".venv" / "bin" / "pip"
    pip.write_text(PIP.replace("INDXParse.py", "vinetto"))
    if script is not None:
        (tmp_path / ".venv" / "bin" / "vinetto").write_text(script)
        (tmp_path / ".venv" / "bin" / "vinetto").chmod(0o755)
    return env


def test_vinetto_at_another_commit_is_forced_to_the_pin(tmp_path):
    res = _run(tmp_path, VINETTO_STEP, env=_vinetto_venv(tmp_path, installed_commit=OTHER_COMMIT))
    assert "step=0" in res.stdout, res.stdout
    spec = VINETTO_SPEC.format(_vinetto_pin())
    assert _pip_calls(tmp_path) == [f"install --force-reinstall --no-deps {spec}", f"install {spec}"]


def test_vinetto_at_the_pin_runs_pip_not_at_all(tmp_path):
    res = _run(tmp_path, VINETTO_STEP, env=_vinetto_venv(tmp_path, installed_commit=_vinetto_pin()))
    assert "step=0" in res.stdout and "already installed" in res.stdout
    assert _pip_calls(tmp_path) == []


def test_a_failed_vinetto_fetch_is_a_warning_naming_the_tool_that_goes_missing(tmp_path):
    env = {**_vinetto_venv(tmp_path, installed_commit="", script=None), "PIP_RC1": "1"}
    res = _run(tmp_path, VINETTO_STEP, env=env)
    assert "step=1" in res.stdout and "thumbcache.extract reports it missing" in res.stdout
    assert len(_pip_calls(tmp_path)) == 1


def test_a_vinetto_that_does_not_start_fails_the_step(tmp_path):
    env = _vinetto_venv(tmp_path, installed_commit=_vinetto_pin(), script="#!/bin/sh\nexit 3\n")
    res = _run(tmp_path, VINETTO_STEP, env=env)
    assert "step=1" in res.stdout and "does not start" in res.stdout


def test_vinetto_is_installed_after_the_requirements_and_its_failure_never_aborts():
    step = INSTALL_SH.index("\ninstall_vinetto || true\n")
    requirements = INSTALL_SH.index('"$VENV_DIR/bin/pip" install -r "$ATLAS_DIR/requirements.txt"')
    assert requirements < step
