"""`atlas` — command-line frontend for the Atlas analyst agent.

    atlas run   --case ~/Atlas/demo-cases/nitroba --question "who sent the email?"
    atlas train --case DIR -q "..."  fresh full run + independent run review
    atlas review --live [--trace P]  review an in-flight (stuck?) investigation
    atlas review [--case DIR]    grade a run as it stands, as train's reviewer does
    atlas chat  [--case DIR]     interactive analyst session
    atlas models                 list model ids available on the LLM Hub
    atlas doctor                 show resolved backend configuration
    atlas rerun                  continue from what changed (evidence, questions, facts)
    atlas rerun --no-agent       record the changes only (evidence diff, brief, no AI)
    atlas rerun -q "..."         add a fact to the brief's 'What you already know', then continue
    atlas serve                  run the MCP server on stdio (for MCP clients)
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import time
from pathlib import Path

from dotenv import load_dotenv

# Whether a case was run before is one fact for the CLI and the dashboard
# alike; the private names stay for the run-isolation callers below.
from core.run_state import (
    own_process as _own_process,
    prior_process_artifacts_present as _prior_process_artifacts_present,
    prior_run_is_terminal as _prior_run_is_terminal,
)


def _bootstrap_env() -> None:
    # Same precedence as server.py: repo .env first, then (optionally) GNOME
    # Keyring for anything still unset. Keyring is skipped when a primary LLM
    # key is already present — probing optional vault keys unlocks a GUI
    # “Unlock Keyring” dialog on WSL/desktop. Opt in with ATLAS_USE_KEYRING=1.
    from agent.prompts import REPO_ROOT
    load_dotenv(REPO_ROOT / ".env")
    load_dotenv()  # a case-local .env may add overrides for unset vars
    try:
        from core.secrets import load_into_environ
        filled = load_into_environ()
        if filled:
            print(f"[atlas] loaded from GNOME Keyring: {', '.join(filled)}",
                  file=sys.stderr)
    except Exception:
        pass


def _resolve_case(arg: str | None) -> Path | None:
    if arg:
        case = Path(arg).expanduser().resolve()
        if not case.is_dir():
            sys.exit(f"atlas: case directory not found: {case}")
        return case
    cwd = Path.cwd()
    markers = ("CASE.md", "CLAUDE.md", "evidence", "analysis")
    return cwd if any((cwd / m).exists() for m in markers) else None


CASE_OUTPUT_SUBDIRS = ("analysis", "exports", "reports")


def _ensure_case_layout(case_dir: Path) -> None:
    """Create the output subdirectories a run writes into.

    Only the case template ships them; a case reset to evidence/ and CASE.md,
    or one created by hand, has none, and the first tool that writes there
    fails for a reason the model cannot see in the evidence.
    """
    for sub in CASE_OUTPUT_SUBDIRS:
        try:
            (Path(case_dir) / sub).mkdir(parents=True, exist_ok=True)
        except OSError:
            pass


def _prepare_output_dir(real_case: Path, out_dir: str) -> Path:
    """Set up an alternate output root so a run's analysis/exports/reports land
    outside the case directory while evidence stays read-only in place.

    The directory is turned into a self-contained "mirror case": the three
    output subdirs are created, and the real case's evidence/ and brief are
    symlinked in so cwd-relative tool resolution and the system prompt work
    unchanged. Evidence is reached through the symlink, whose realpath still
    resolves inside the protected evidence tree — so the read-only contract
    (core.paths.is_evidence_path) holds. Returns the effective case dir.
    """
    # The real case's grading file(s) must stay blocked even though the mirror
    # omits them: the mirror's evidence symlink can still resolve back to a key
    # under evidence/, and a determined path can point at the real case dir.
    from core import paths as _paths
    _paths.register_answer_keys(real_case)

    out = Path(out_dir).expanduser().resolve()
    if out == real_case.resolve():
        return real_case
    # A mirror run of a case under a handling stop would handle the same
    # evidence, through the symlink, outside the stop: the tool gates read
    # the stop from the mirror. A linked stop file would not hold either,
    # because the stop is rewritten atomically and a replace cuts the link.
    from core.handling_stop import STOP_FILE, state as _stop_state
    _stop = _stop_state(real_case)
    if _stop:
        sys.exit(f"atlas: a handling stop for {_stop.get('class')} material stands on "
                 f"{real_case} since {_stop.get('asserted_at')}: a run in another output "
                 "directory would handle that evidence outside the stop. Work on the case "
                 f"itself with --resume, or have the examiner lift the stop by removing {STOP_FILE}.")
    out.mkdir(parents=True, exist_ok=True)
    for sub in ("analysis", "exports", "reports"):
        (out / sub).mkdir(exist_ok=True)
    # Which case this mirror stands for: a handling stop asserted here must
    # also stand there (core.handling_stop.assert_stop).
    from core.handling_stop import MIRROR_MARKER
    (out / ".atlas").mkdir(exist_ok=True)
    (out / ".atlas" / MIRROR_MARKER).write_text(
        json.dumps({"real_case": str(real_case.resolve())}) + "\n", encoding="utf-8")
    ev = real_case / "evidence"
    link = out / "evidence"
    if ev.exists() and not link.exists():
        try:
            link.symlink_to(ev.resolve(), target_is_directory=True)
        except OSError:
            pass
    # engagement.yaml carries the client identity Tier-D brain injection keys
    # on — without the mirror the tier silently dies under --output-dir. It is
    # mirrored only for ungraded cases: ground_truth.json is deliberately not
    # mirrored (below), so in the mirror the Tier-D ground-truth gate cannot
    # see a grading key — mirroring the client identity anyway would let a
    # graded case bypass the gate.
    briefs = ["CASE.md", "CLAUDE.md"]
    from core.brain.answer_key import has_ground_truth
    if not has_ground_truth(real_case):
        briefs.append("engagement.yaml")
    for brief in briefs:
        src, dst = real_case / brief, out / brief
        if src.exists() and not dst.exists():
            try:
                dst.symlink_to(src.resolve())
            except OSError:
                try:
                    dst.write_text(src.read_text(encoding="utf-8"),
                                   encoding="utf-8")
                except OSError:
                    pass
    # Deliberately NOT mirrored: ground_truth.json. The analyst chdirs into
    # the mirror and can read files there — linking the answer key in would
    # let the model under review grade-inflate itself. The post-run reviewer
    # reads it from the real case instead (Reviewer gt_dir).
    return out


def _arm_exit_signals() -> None:
    """From here on a further stop signal must not abort the exit path: a
    second SIGTERM once interrupted the report projection mid-write and
    the run ended with no report. It now asks for a hurried report — the
    deterministic sections instead of the narrative ones."""
    try:
        import signal as _signal

        def _hurry(_signum, _frame):
            try:
                from core.report_projection import HURRY
                HURRY.set()
            except Exception:  # noqa: BLE001
                pass
        for sig in (_signal.SIGTERM, _signal.SIGINT):
            _signal.signal(sig, _hurry)
    except (ValueError, OSError):
        pass


def _stop_tool_children() -> None:
    """End tool subprocesses still running when the run stops, so the loop
    unblocks and the exit record and report get written."""
    try:
        from core.executor import terminate_active_children
        terminate_active_children()
    except Exception:  # noqa: BLE001
        pass


# Set once this process has received SIGTERM: the dashboard's Stop, or a stop
# an operator sent. The interrupt the signal raises is then recorded as a
# requested stop, not as a Ctrl+C at the terminal (_interrupt_reason).
_STOP_REQUESTED = False
# The reports/ folder of the case this process first routed a stop for, with
# the stamps of the report deliverables it held then (_report_stamps; None
# when they could not be read). The ending of a requested stop compares the
# folder against it (_end_requested_stop).
_STOP_REFERENCE: tuple[Path, dict[str, int] | None] | None = None


def _interrupt_reason() -> str:
    """The stopped_reason an interrupt is recorded with: "stop_requested"
    after SIGTERM, "keyboard_interrupt" for a Ctrl+C."""
    return "stop_requested" if _STOP_REQUESTED else "keyboard_interrupt"


def _report_stamps(reports: Path) -> dict[str, int]:
    """name -> st_mtime_ns of the report deliverables at the root of a
    reports/ folder; a folder that does not exist holds none. An OSError of
    the listing or of a stat is the caller's."""
    from core.report_snapshots import is_report_deliverable
    if not reports.is_dir():
        return {}
    return {p.name: p.stat().st_mtime_ns for p in reports.iterdir()
            if is_report_deliverable(p.name) and p.is_file()}


def _route_sigterm(case_dir: Path) -> None:
    """Route SIGTERM through KeyboardInterrupt. The dashboard's Stop sends
    SIGTERM (then SIGKILL after its grace period,
    dashboard.run_manager.STOP_GRACE_SECONDS); Python's default for it kills
    the process with no exit record and no report. Raised as an interrupt,
    the stop reaches the code that records it: the session's finally, or
    the evidence stage's settle (_IntakeStatus) before any session exists,
    and both record it as a requested stop; the interrupt then ends in
    main (_end_requested_stop).

    The first routing of the process also takes the reference that ending
    reads (_STOP_REFERENCE): the report deliverables of `case_dir`, the
    directory the command writes to (the mirror under --output-dir), as
    they stand before this process writes one. A later routing (the
    session's) never replaces it."""
    global _STOP_REFERENCE
    if _STOP_REFERENCE is None:
        reports = Path(case_dir) / "reports"
        try:
            _STOP_REFERENCE = (reports, _report_stamps(reports))
        except OSError:
            _STOP_REFERENCE = (reports, None)   # unreadable: the ending claims no report
    try:
        import signal as _signal

        def _on_sigterm(_signum, _frame):
            global _STOP_REQUESTED
            _STOP_REQUESTED = True
            _stop_tool_children()
            raise KeyboardInterrupt
        _signal.signal(_signal.SIGTERM, _on_sigterm)
    except (ValueError, OSError):
        pass    # not the main thread / unsupported platform: keep the default


def _end_requested_stop() -> None:
    """The ending of a requested stop, the same for every command that
    routes one (_route_sigterm): one line on stderr, never a traceback, and
    exit code 2, the documented code of a run stopped before it finished,
    so a shell's `atlas run && next` does not carry on.

    The line says "report written" when a report deliverable of the routed
    case is new or was rewritten since the first routing. That a deliverable
    exists says nothing: reports/ of a continued case holds earlier runs'
    reports. The trace copy an ending leaves there
    (report_exit.export_case_trace) is no deliverable. Nothing here raises:
    with no routed case or an unreadable folder the line comes bare, and
    with stderr gone the exit code still comes. Limit: a rewrite within the
    filesystem's timestamp step of the routing reads as untouched."""
    _arm_exit_signals()     # a repeated stop signal must not abort the ending
    written = False
    try:
        reports, before = _STOP_REFERENCE or (None, None)
        if before is not None:
            written = any(before.get(name) != stamp
                          for name, stamp in _report_stamps(reports).items())
    except Exception:  # noqa: BLE001 - the line and the exit code come either way
        pass
    try:
        print("Run stopped on request" + ("; report written" if written else ""), file=sys.stderr)
    except (OSError, ValueError):
        pass
    sys.exit(2)


def _analyst_client(args, *, log=None, warn=None):
    """The analyst's model client, checked: a known provider, a model id that
    is not a role or user name, an API key, and a model the provider's
    catalogue serves (GET /models; a network failure passes, a miss does
    not). Exits with the reason when one fails.

    It writes nothing and leaves the working directory alone, so a run calls
    it before any step that changes the case (the clear of a fresh start
    among them) and hands the client on to _make_agent, which then sends no
    second probe. ``log`` and ``warn`` receive the probe's lines; stderr by
    default, ``log`` silent under --quiet / --json."""
    from agent.llm import LLMHubClient, LLMError
    from core import providers
    quiet = getattr(args, "quiet", False) or getattr(args, "json", False)
    log = log or (lambda m: None if quiet else print(f"atlas: {m}", file=sys.stderr))
    warn = warn or (lambda m: print(f"atlas: {m}", file=sys.stderr))
    # ATLAS_AGENT_PROVIDER names the analyst backend; empty is "not configured",
    # not a silent fall-through to the LLM hub.
    client = LLMHubClient(provider=providers.role_name("ATLAS_AGENT_PROVIDER"),
                          model=getattr(args, "model", None)
                          or os.environ.get("ATLAS_AGENT_MODEL") or "")
    # A misconfigured provider is a config error, not a traceback.
    try:
        provider = client.provider
        model = client.model
    except (providers.UnknownProvider, LLMError) as e:
        sys.exit(f"atlas: {e}")
    if not model:
        sys.exit(
            f"atlas: no model configured for provider {provider.name!r}. "
            f"Set the provider's MODEL var or pass --model."
        )
    from core.llm_setup import is_identity_model_id
    if is_identity_model_id(model):
        sys.exit(
            f"atlas: model {model!r} looks like a dashboard role or username, "
            f"not a model id. Set ATLAS_PROVIDER_*_MODEL / LLMHUB_MODEL to a "
            f"catalogue id (e.g. openai/gpt-4o-mini, GLM-5.2)."
        )
    if client.key_missing:
        key_var = providers.var(provider.name, "API_KEY")
        sys.exit(f"atlas: no API key for provider {provider.name!r}. Set "
                 f"{key_var} (env, .env, or `bin/atlas-secret set {key_var}`).")
    # Short GET /models probe — adapt context window + char budget to the
    # live model metadata (no local LLM catalogue). Network failures are
    # fail-open; a catalogue miss (wrong model id) is a config error.
    try:
        from core.model_context import probe_and_apply
        result = probe_and_apply(provider, model, log=log, warn=warn)
        if getattr(result, "source", "") == "unknown_model":
            sys.exit(f"atlas: {result.error}")
    except Exception as _probe_exc:
        warn(f"model context probe skipped: {_probe_exc}")
    return client


def _enter_case(case_dir: Path) -> None:
    """Enter the session's case: tool modules and the execution log resolve
    the case from the working directory, and the process is bound to it
    (core.paths.bind_case), so no tool call of the session reaches another
    case."""
    from core.paths import bind_case
    os.chdir(case_dir)
    bind_case(case_dir)


def _make_agent(args, case_dir: Path | None, command: str = "run", client=None):
    """The investigator for one session. ``client`` is the analyst client a
    caller already checked (_analyst_client); without one it is checked
    here."""
    from core.paths import ensure_venv_on_path
    ensure_venv_on_path()
    from agent.toolbox import Toolbox
    from agent.loop import Agent
    from agent.tui import UI

    if case_dir:
        _enter_case(case_dir)
    ui = UI(quiet=getattr(args, "quiet", False),
            skin=getattr(args, "skin", None))
    if client is None:
        client = _analyst_client(args, log=ui.info, warn=ui.warn)
    provider, model = client.provider, client.model
    # The run reads the provider profiles once, at its start; a process it
    # starts is told when it reads files edited after that.
    from core import provider_profiles
    provider_profiles.pin_for_children()
    # A tool list this model has already shown it cannot answer with a
    # function call is not sent again: the toolbox packs under what was
    # learned, and the rest loads on demand.
    from agent import toolbox as _toolbox_mod
    _toolbox_mod.set_learned_tool_ceiling(client.learned_max_tools())
    # The provider's own tool budget (its profile's max_tools) applies to an
    # analysis run; a chat keeps the common cap and its switching list.
    _toolbox_mod.set_declared_tool_cap(_tool_budget_for(command, provider, model))
    ui.info("starting MCP server in-process (tool discovery)…")
    loaded = None
    if case_dir:
        try:
            from core.evidence_profile import ensure_evidence_profile
            from tools.evidence_compat import suggested_core_namespaces
            profile = ensure_evidence_profile(case_dir)
            loaded = suggested_core_namespaces(profile)
            present = ", ".join(profile.get("present_classes") or []) or "(none)"
            ui.info(f"evidence profile: {profile.get('file_count', 0)} files; "
                    f"classes=[{present}]; core namespaces={list(loaded)}")
        except Exception as exc:
            ui.warn(f"evidence profile unavailable ({exc}); using default core "
                    f"namespaces")
    toolbox = Toolbox(loaded=loaded) if loaded else Toolbox()
    left_out = [ns for ns in (loaded or ()) if ns not in toolbox.loaded]
    if left_out:
        from agent.toolbox import max_openai_tools
        ui.warn(f"tool-schema budget ({toolbox.schema_count()}/"
                f"{max_openai_tools()}) left these suggested namespaces out "
                f"of the opening list: {', '.join(left_out)}; they load on "
                f"demand")
    # When the budget holds every namespace, an analysis run lists them all
    # from the first turn and the list never changes (a provider caches the
    # tools ahead of everything else).
    toolbox.allow_stable(command)
    print(f"atlas: tool list: {toolbox.list_mode()}", file=sys.stderr)
    if getattr(args, "all_tools", False):
        from agent.toolbox import MAX_OPENAI_TOOLS
        budget = toolbox.load_with_budget(toolbox.namespaces)
        if budget.get("refused"):
            refused_ns = ", ".join(item["namespace"] for item in budget["refused"])
            ui.warn(
                f"--all-tools hit the tool-schema budget "
                f"({budget['schema_count']}/{MAX_OPENAI_TOOLS}); "
                f"not loaded: {refused_ns}. "
                f"Override with ATLAS_AGENT_MAX_OPENAI_TOOLS if the provider "
                f"allows more than {MAX_OPENAI_TOOLS}."
            )
    ui.banner(model, client.base_url, case_dir,
              tools=len(toolbox.tools), namespaces=len(toolbox.namespaces),
              loaded=len(toolbox.loaded))
    # chat is always interactive; run gains it via --interactive.
    interactive = getattr(args, "interactive", False) or command == "chat"
    # Every model request of this process, and of the learner it spawns,
    # is recorded under this case, run and user; the transcript is named
    # after that run id, so a ledger run names its transcript.
    run_id = _agent_run(case_dir, command)
    return Agent(client, toolbox, case_dir,
                 quiet=getattr(args, "quiet", False), ui=ui, command=command,
                 interactive=interactive, stamp=run_id)


def _tool_budget_for(command: str, provider, model: str) -> int | None:
    """The tool schemas the provider's profile says one request may carry
    for ``model``, for an analysis run (agent.toolbox.STABLE_COMMANDS); None
    for any other session, a profile that says nothing, or no profile."""
    from agent.toolbox import STABLE_COMMANDS
    if command not in STABLE_COMMANDS:
        return None
    try:
        from core import provider_profiles
        pid = getattr(provider, "profile", "") or ""
        return provider_profiles.get(pid).for_model(model).max_tools if pid else None
    except Exception:  # noqa: BLE001 - no usable profile, no declaration
        return None


def _stable_tool_list(agent) -> bool:
    """Whether the agent's toolbox lists every tool for the whole run."""
    fn = getattr(getattr(agent, "toolbox", None), "stable", None)
    try:
        return callable(fn) and fn() is True
    except Exception:  # noqa: BLE001 - a stand-in toolbox is no stable list
        return False


def _agent_run(case_dir: Path | None, command: str) -> str:
    """Configure the usage ledger for an agent and return the run id its
    transcript is named after (the history import keys a run on that stamp).
    The id this process configured for this command in this case, as a rerun
    does before its agent starts, is kept unless a transcript already carries
    it; an id inherited from a parent process never is. Else a fresh one."""
    from core import usage_ledger
    own = usage_ledger.own_context()
    fields = usage_ledger.case_fields(case_dir)
    same = all(own.get(k) == v for k, v in fields.items()) and own.get("command") == command
    run_id = own.get("run_id", "") if same else ""
    if run_id and case_dir and any((case_dir / "analysis").glob(f"*_transcript_{run_id}.jsonl")):
        run_id = ""
    return _configure_usage(case_dir, command, run_id, keep=False)


def _configure_usage(case_dir: Path | None, command: str, run_id: str = "", *,
                     keep: bool = True) -> str:
    """The usage ledger's context for this process: the brief's case id and
    the folder's real path, one run id per command (with ``keep``, a context
    of the same case folder already in place keeps its id), the command and
    the user. Returns the run id."""
    import getpass
    from datetime import datetime, timezone
    from core import usage_ledger
    fields = usage_ledger.case_fields(case_dir)
    current = usage_ledger.current()
    if keep and current.get("run_id") and all(current.get(k) == v for k, v in fields.items()):
        run_id = current["run_id"]
    try:
        user = getpass.getuser()
    except Exception:  # noqa: BLE001 - a uid without a name records none
        user = ""
    return usage_ledger.configure(
        **fields,
        run_id=run_id or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
        command=command,
        started_by=os.environ.get("ATLAS_RUN_USER") or user)["run_id"]


def _add_run_args(parser: argparse.ArgumentParser) -> None:
    """The flags `atlas run` and `atlas interactive` share, from one place so
    the two cannot drift: interactive is a run the agent may pause in.
    --quiet, --json and --interactive are run's alone: a dialogue is neither
    quiet nor read by a machine."""
    parser.add_argument("--case", help="case directory (default: cwd if it "
                                       "looks like a case)")
    parser.add_argument("--question", "-q",
                        help="optional override of CASE.md investigation "
                             "requests for this run")
    parser.add_argument("--model", help="override the analyst provider's model")
    parser.add_argument("--case-id", help="override the case ID (from CASE.md) "
                                          "used for the trace filename + anchor "
                                          "of a fresh run (a resumed run keeps "
                                          "its trace's)")
    parser.add_argument("--output-dir", help="write analysis/exports/reports to "
                                            "this dir instead of inside the case "
                                            "(evidence stays read-only in place)")
    parser.add_argument("--remote", metavar="HOST",
                        help="run all forensic tools on an external SIFT VM "
                             "(host key in ~/cases/.common/live_hosts.json); "
                             "the CLI/agent/LLM stay local — see docs/cli.md")
    parser.add_argument("--remote-mode", choices=["resident", "copy"],
                        default="resident",
                        help="evidence on the VM already (resident) or rsynced "
                             "up from the client, outputs synced back after "
                             "the run (copy); default resident")
    parser.add_argument("--remote-workspace", metavar="DIR",
                        help="remote workspace base dir for --remote-mode copy "
                             "(default ~/atlas-workspace on the VM)")
    parser.add_argument("--all-tools", action="store_true",
                        help="load tool namespaces up front until the schema "
                             "budget is full (it follows the model's context "
                             "window; ATLAS_AGENT_MAX_OPENAI_TOOLS or the "
                             "provider profile's max_tools can change it); "
                             "the rest still load on demand")
    parser.add_argument(
        "--fresh", action="store_true",
        help="start fresh: move reports/ and the trace to .atlas/run_history/, "
             "delete analysis/ and exports/, reset ledger statuses and the "
             "session (claims/tasks under .atlas/ kept). Implied when a "
             "prior run ended (finished, stopped or failed) or left its "
             "trace in analysis/, unless --resume is set.",
    )
    parser.add_argument(
        "--resume", action="store_true",
        help="continue appending to the existing execution trace and DAIR "
             "phase stack (the default only when no prior run ended or left "
             "its trace).",
    )
    parser.add_argument(
        "--skip-sudo-check", action="store_true",
        help="skip passwordless-sudo preflight (tests/CI only; privileged "
             "tools will still fail with sudo_auth at runtime). "
             "Also: ATLAS_SKIP_SUDO_CHECK=1.",
    )
    _add_skin_arg(parser)
    parser.add_argument("--no-brain", action="store_true",
                        help="disable Brain injection and post-run learning "
                             "for this investigation")
    parser.add_argument("--no-capture-brain", action="store_true",
                        help="skip legacy review-bullet capture even when "
                             "ATLAS_CAPTURE_BRAIN is set (background learn "
                             "still runs unless --no-brain)")
    parser.add_argument("--capture-brain", action="store_true",
                        help="also stage legacy review/self-correction "
                             "candidates (background investigation learn "
                             "already runs by default after a finished run)")
    parser.add_argument(
        "--language", "-L", choices=("en", "de"), default=None,
        help="report language (en|de); persisted in .atlas/case_config.json",
    )


def _add_skin_arg(parser: argparse.ArgumentParser) -> None:
    """Attach --skin to commands that show the animated LIVE dashboard."""
    from agent.tui import LIVE_SKINS
    parser.add_argument(
        "--skin", metavar="NAME", choices=sorted(LIVE_SKINS),
        default=None,
        help="LIVE dashboard animation skin (atlas|matrix|radar|wave|aquarium); "
             "overrides ATLAS_LIVE_SKIN and ~/.atlas/ui.json — "
             "set a default with `atlas skin NAME`",
    )


def cmd_skin(args) -> None:
    """List or persist the LIVE dashboard animation skin."""
    from agent.tui import (
        LIVE_SKINS, DEFAULT_LIVE_SKIN, load_ui_prefs, resolve_live_skin,
        save_ui_prefs, ui_prefs_path, UI,
    )
    name = (getattr(args, "name", None) or "").strip().lower() or None
    if name:
        if name not in LIVE_SKINS:
            sys.exit(f"atlas skin: unknown skin {name!r}; choose from: "
                     + ", ".join(sorted(LIVE_SKINS)))
        path = save_ui_prefs({"live_skin": name})
        print(f"LIVE skin → {name}")
        print(f"saved in {path}")
        print(f"one-shot override: atlas run --skin {name} …")
        # The environment outranks the saved choice (resolve_live_skin), so
        # a save under a differing ATLAS_LIVE_SKIN changes no run.
        env = (os.environ.get("ATLAS_LIVE_SKIN") or "").strip().lower()
        if env in LIVE_SKINS and env != name:
            print(f"note: ATLAS_LIVE_SKIN={env} is set and outranks the saved "
                  f"skin; runs keep using {env} until it is unset")
    else:
        current = resolve_live_skin()
        # The default a run falls back to without --skin / ATLAS_LIVE_SKIN:
        # the saved choice when there is one, else the built-in skin.
        saved = (load_ui_prefs().get("live_skin") or "").strip().lower()
        if saved in LIVE_SKINS:
            default_line = f"saved default: {saved}"
        else:
            default_line = f"built-in default: {DEFAULT_LIVE_SKIN}"
        print("LIVE dashboard skins")
        print(f"(active: {current}; {default_line})\n")
        for key, desc in LIVE_SKINS.items():
            mark = "*" if key == current else " "
            print(f" {mark} {key:10}  {desc}")
        print("\nSet default:  atlas skin NAME")
        print("One-shot:     atlas run --skin NAME …")
        print("Env:          ATLAS_LIVE_SKIN=NAME")
        print(f"Prefs file:   {ui_prefs_path()}")
    if getattr(args, "preview", False):
        preview = name or resolve_live_skin()
        from rich.console import Console
        c = Console(force_terminal=True)
        ui = UI(console=c, skin=preview)
        ui.set_run_state(command="run", turn=3, tools=12, findings=2,
                         errors=0, infos=1, tokens=45678,
                         run_start=ui._clock() - 125.0,
                         activity="Following the USN trail")
        print()
        for i in range(6):
            c.print(ui._render_dashboard(frame=i * 3))
            if i < 5:
                print()



def _resolve_case_question(args, case_dir: Path, *, weak_block: bool = True) -> str:
    """Resolve investigation objectives: CLI -q override, else CASE.md tasks,
    else the standard objective.

    Never returns empty. A case with no stated question ("here is a disk,
    look at it") gets the question that case is actually asking instead of
    an error. `question_was_defaulted()` says whether it happened, so a run can
    say so rather than pretend an objective was given.

    A -q text is returned as given. Every other objective carries, after
    its questions, the answered requests whose answer rests below the
    answer floor (investigation_tasks.weak_answer_block); ``weak_block``
    false leaves them out, for a reader that compares the objective.
    """
    q = (getattr(args, "question", None) or "").strip()
    if q:
        return q
    from core.investigation_tasks import DEFAULT_OBJECTIVE, objectives_from_tasks, weak_answer_block
    block = weak_answer_block(case_dir) if weak_block else ""
    derived = objectives_from_tasks(case_dir)
    if derived:
        return derived + block
    # Last resort: parse CASE.md without requiring a prior Plane A persist
    from core.investigation_tasks import brief_request_items, read_case_markdown
    reqs = [i["text"] for i in brief_request_items(read_case_markdown(case_dir))]
    if reqs:
        if len(reqs) == 1:
            return reqs[0] + block
        return "Investigate the following open requests:\n- " + "\n- ".join(reqs) + block
    return DEFAULT_OBJECTIVE + block


def question_was_defaulted(args, case_dir: Path) -> bool:
    """True when neither -q nor the case named an objective."""
    from core.investigation_tasks import DEFAULT_OBJECTIVE
    return _resolve_case_question(args, case_dir, weak_block=False) == DEFAULT_OBJECTIVE and not (
        getattr(args, "question", None) or "").strip()


def _objective_source(args, case_dir: Path) -> str:
    """Where the run's objective came from, as core.run_state records it:
    "question" for -q, "default" for the standard objective, "tasks" for
    the case's own requests."""
    if (getattr(args, "question", None) or "").strip():
        return "question"
    if question_was_defaulted(args, case_dir):
        return "default"
    return "tasks"


def _check_brief_fences(args, case_dir: Path, *, refuse: bool) -> None:
    """A ``` line that is never closed turns the rest of CASE.md into code:
    say where and what it hides. With ``refuse``, a start whose requests it
    hides stops here, before anything is cleared, unless -q names the
    objective: otherwise the run would spend its hours on the standard
    objective while the brief's own questions sit unread."""
    try:
        from core.investigation_tasks import read_case_markdown, unclosed_fence
        fence = unclosed_fence(read_case_markdown(case_dir))
    except Exception:  # noqa: BLE001 - the parsers' own reading stands
        return
    if not fence:
        return
    shown = "; ".join(fence["hidden"][:4]) + (" …" if len(fence["hidden"]) > 4 else "")
    message = (f"CASE.md line {fence['line']} opens a code block (```) that is never "
               f"closed, so everything after it reads as code and is not read: {shown}. "
               "Close the block with a ``` line of its own.")
    if (refuse and fence.get("hidden_requests")
            and not (getattr(args, "question", None) or "").strip()):
        sys.exit(f"atlas: {message} {fence['hidden_requests']} investigation request(s) "
                 "are hidden by it; nothing was started.")
    print(f"atlas: warning: {message}", file=sys.stderr)


def _run_investigation(args, case_dir: Path, command: str = "run",
                       lock_fd: int | None = None, client=None):
    """Shared body of `run` and `train`: build the agent, run the full
    investigation, and return the finished Agent (stats populated). An
    interrupt (a Ctrl+C, or a requested stop routed through one) is recorded
    by the stage it reached and leaves as the interrupt; main gives a
    requested stop its ending (_end_requested_stop)."""
    from agent.prompts import build_system_prompt, initial_user_message

    if getattr(args, "json", False):
        args.quiet = True

    # Answer-key protection is anchored to the REAL case dir, resolved before
    # the mirror swap below. An --output-dir run works in a mirror
    # that already omits the key; a plain `atlas train` works in the case dir
    # where the key sits, so it also gets the filesystem stash.
    real_case = case_dir
    using_mirror = bool(getattr(args, "output_dir", None))

    # The command that passed a lock holds and releases it; a caller that
    # passed none gets one here, released when the session settles.
    from core import run_lock
    _run_lock_fd = None
    if lock_fd is None:
        try:
            _run_lock_fd = run_lock.acquire(real_case)
        except run_lock.RunLockedError as e:
            sys.exit(f"atlas: {e}")
    _install_stack_dump_signal(real_case)

    if getattr(args, "output_dir", None):
        case_dir = _prepare_output_dir(case_dir, args.output_dir)
    _ensure_case_layout(case_dir)
    try:
        from tools.tool_capabilities import missing_binaries
        _missing = missing_binaries()
        if _missing:
            print("atlas: programs missing or unable to start — their tools will fail when called: "
                  + ", ".join(f"{b} ({ns})" for ns, b in _missing), file=sys.stderr)
        from tools.tool_capabilities import missing_modules
        _mods = missing_modules()
        if _mods:
            print("atlas: Python modules not installed — their tools will fail when called: "
                  + ", ".join(f"{m} ({ns})" for ns, m in _mods), file=sys.stderr)
        _unset = _unconfigured_line()
        if _unset:
            print(_unset, file=sys.stderr)
    except Exception:  # noqa: BLE001
        pass

    # Plane A first: evidence catalog, CASE.md→tasks, investigation plan.
    # Continuity entry point for every atlas run / train analyst phase.
    # Its disk-image auto-mount goes through the same run() every tool
    # uses, and run() records each call in the trace or refuses to go on,
    # so the trace is opened here, at the path the analyst is told to use;
    # the analyst's start_execution_log then resumes this file.
    # One case id for the whole run: the trace Plane A records into is the
    # one the analyst is told to continue (_run_case_id).
    run_case_id = _run_case_id(args, case_dir)
    _trace_path = _open_trace_before_plane_a(case_dir, case_id=run_case_id)
    from core.incremental import plane_a_scan
    _route_sigterm(case_dir)    # a Stop during the evidence stage is recorded as one
    intake = _IntakeStatus(case_dir)
    # The record is settled by whatever ends the process before the session
    # takes it over (_IntakeStatus); a session's own record always stands.
    with intake:
        plane = plane_a_scan(
            case_dir,
            persist=True,
            trigger=f"cli-{command}",
            write_journal=True,
            no_agent=True,
            progress=intake.progress,
            stage=intake.stage,
        )
        if not plane.get("success"):
            intake.settle(error=f"Plane A failed: {plane.get('error')}")
            sys.exit(f"atlas: Plane A failed: {plane.get('error')}")

        # What the analyst already knows earns the first precautions before the
        # first tool runs — recorded as prior knowledge, never as findings.
        try:
            from core.ir_playbook import seed_from_intake
            seeded = seed_from_intake(case_dir)
            if seeded.get("seeded"):
                print(f"atlas: {len(seeded['seeded'])} precaution(s) from the case intake "
                      f"({', '.join(seeded['classes']) or 'general'}) recorded for the "
                      f"Response view", file=sys.stderr)
        except Exception as exc:  # noqa: BLE001 — a precaution must not stop a run
            print(f"atlas: intake precautions not seeded: {exc!r}", file=sys.stderr)

        # Every agent session must re-inventory evidence before parsers
        # (hard gate in middleware). Plane A may leave a prior stamp if
        # evidence did not change — clear so the latch fires again.
        try:
            from core.evidence_inventory_gate import clear_inventory_stamp
            clear_inventory_stamp(case_dir)
        except Exception:
            pass

        question = _resolve_case_question(args, case_dir)
        if question_was_defaulted(args, case_dir):
            print(f"atlas: no objective in CASE.md and no --question — "
                  f"investigating the standard objective: {question!r}",
                  file=sys.stderr)
        # The report gate reads this record to know which question the run was
        # given instead of finding it in the model's own words.
        try:
            from core.run_state import record_objective
            record_objective(case_dir, text=question, source=_objective_source(args, case_dir),
                             trace_path=_trace_path or "")
        except Exception as exc:  # noqa: BLE001 - the gate falls back to the marker
            print(f"atlas: run objective not recorded: {exc!r}", file=sys.stderr)

        remote_cfg = _configure_remote(args, case_dir)
        agent = _make_agent(args, case_dir, command=command, client=client)
        system = build_system_prompt(case_dir, interactive=agent.interactive,
                                     stable_tools=_stable_tool_list(agent))
        user = initial_user_message(
            question,
            agent.toolbox.namespace_summary(),
            case_id=run_case_id,
            case_dir=case_dir,
        )

        # Positive-identifier gate: block the case's real grading file(s) by
        # realpath however they are later referenced (symlink, relative, mount).
        # Runs in the analyst's own process, so the in-process MCP server, executor
        # and jobs runner all consult the same registry.
        from core import paths as _paths
        from core.brain.answer_key import has_ground_truth
        _paths.register_answer_keys(real_case)
        if using_mirror:
            _paths.register_answer_keys(case_dir)  # key reachable via evidence link
        # Filesystem belt for the graded `train` context specifically: move the
        # key out of the analyst's tree for the analyst phase, restore it in the
        # finally below (before the reviewer/grader read it in cmd_train). Scoped
        # to train — an --output-dir run already works in a mirror that
        # omits the key, and interactive run/chat sessions leave the file in place
        # (the realpath gate still guards it). Self-heal a prior crash-interrupted
        # stash for this case first.
        stashed: list[dict] = []
        if command == "train" and not using_mirror and has_ground_truth(real_case):
            _paths.recover_stashed_answer_keys(real_case)
            stashed = _paths.stash_answer_keys(real_case)
            if stashed:
                agent.ui.info(f"answer-key guard: {len(stashed)} grading file(s) "
                              "moved out of the analyst tree for this run")

        if remote_cfg is not None:
            _remote_sync_up(remote_cfg, agent.ui)

        def _settle() -> None:
            try:
                run_lock.release(_run_lock_fd)
                if remote_cfg is not None:
                    _remote_sync_down(remote_cfg, agent.ui)
                else:
                    # Local runs only: remote mounts live on the VM, not under this
                    # case dir. Unmount anything the run left mounted so it neither
                    # leaks across runs nor trips a later clear_case_run.
                    _teardown_local_mounts(case_dir, agent.ui)
            finally:
                # Restore the answer key so the reviewer/grader (and the next run) see
                # it. Guaranteed on the normal path, on LLMError (sys.exit runs the
                # finally), on any other exception, and when the teardown
                # above raised.
                _paths.restore_answer_keys(stashed)

        return _run_agent_session(args, case_dir, agent, system, user, cleanup=_settle)


def _run_agent_session(args, case_dir: Path, agent, system: str, user: str, *,
                       cleanup=None):
    """Run one investigator session and settle its ending the same way for
    every command that starts one: the dashboard's SIGTERM is routed through
    the interrupt path, a provider failure or a crash is recorded rather
    than lost, the report the findings support is written when the analyst
    did not write one, the final status is persisted and the finished
    notification sent. ``cleanup`` runs first in the finally, whatever the
    ending: lock release, mounts, remote sync.

    The stop record of the session before this one is retired first, inside
    the try: it states how that session ended, and this session's own stop
    writes its own record in the finally, whatever happened in between.

    Returns the agent on a clean ending; re-raises KeyboardInterrupt after
    settling; exits 1 after a provider failure.
    """
    from agent.llm import LLMError
    from core.investigation_exit import drop_stop_record
    interrupted = False
    # A stop mid-turn goes through the interrupt path, which persists the
    # status and writes the report.
    _route_sigterm(case_dir)
    llm_error: Exception | None = None
    try:
        drop_stop_record(case_dir)
        agent.run(system, user)
    except LLMError as e:
        # Persisted in the finally below. A provider failure (LLMError covers
        # any, e.g. a context-limit rejection) must still write
        # run_status.json, or the file stays at its last live snapshot
        # ("running") and the dashboard shows a run that silently stopped.
        llm_error = e
    except KeyboardInterrupt:
        # Persisted in the finally below, so Ctrl+C does not leave
        # .atlas/run_status.json at "starting" or missing.
        interrupted = True
    finally:
        # Anything else propagating out of agent.run() (an unexpected bug,
        # not LLMError/KeyboardInterrupt) hits this finally too and gets the
        # same write, keyed off whichever exception is in flight rather than
        # a broad `except Exception` that would swallow the traceback.
        _exc_type, _exc_val, _ = sys.exc_info()
        _arm_exit_signals()
        _stop_tool_children()
        if cleanup is not None:
            # A teardown that raises is said and the ending goes on: the
            # exit report, the record and the notification are owed
            # whatever the teardown did. Its steps catch their own
            # failures (an unmount, a remote sync), so what raises is a
            # ui line on a stream with no reader, or a bug. An interrupt
            # or an exit raised in it is not caught; the line itself may
            # find stderr closed.
            try:
                cleanup()
            except Exception as exc:  # noqa: BLE001
                with contextlib.suppress(OSError, ValueError):
                    print(f"atlas: the run's teardown failed ({exc!r}); "
                          "its ending is recorded all the same", file=sys.stderr)
        if interrupted or llm_error is not None or _exc_val is not None:
            stats = dict(getattr(agent, "stats", None) or {})
            if interrupted:
                stats["finish_status"] = "interrupted"
                stats["stopped_reason"] = _interrupt_reason()
            elif llm_error is not None:
                stats["finish_status"] = "error"
                stats["stopped_reason"] = "llm_error"
                stats["error"] = str(llm_error)
            else:
                stats["finish_status"] = "error"
                stats["stopped_reason"] = "crashed"
                stats["error"] = f"{_exc_type.__name__}: {_exc_val}"
            # The reasons of a label the run's own end set do not describe
            # an interrupt or an error.
            stats.pop("finish_reasons", None)
            # A stop is still an end: every abnormal branch owes the report
            # the findings support (the dashboard Stop button lands here too).
            # No model call on this path: whatever ended the run may be
            # the provider itself, and an exit path must not wait on it.
            try:
                agent.stats = stats
            except Exception:  # noqa: BLE001 - a half-dead agent still reports
                pass
            _reports_at_exit(case_dir, agent, stats, interrupted)
            stats = dict(getattr(agent, "stats", None) or stats)
            # The live snapshot from Agent.run should already carry turns /
            # duration_seconds; keep non-null fallbacks for early interrupts.
            if stats.get("turns") is None:
                stats["turns"] = 0
            if stats.get("duration_seconds") is None:
                stats["duration_seconds"] = 0.0
            agent.stats = stats
            _persist_run_status(case_dir, stats)
            _notify_run_finished(case_dir, stats)
    if interrupted:
        raise KeyboardInterrupt
    if llm_error is not None:
        if getattr(args, "json", False):
            print(json.dumps({"stopped_reason": "llm_error",
                              "error": str(llm_error)}))
        sys.exit(1)
    # Clean return: the run ended on its own terms, so the narrative upgrade
    # over the deterministic report is worth its model calls.
    try:
        _ensure_report_on_exit(case_dir, agent, allow_llm=True)
        _settle_finish_status(case_dir, agent)
    except KeyboardInterrupt:
        # An interrupt inside the final assembly ends the run interrupted:
        # the clean end's label and its reasons are not this ending's.
        stats = dict(getattr(agent, "stats", None) or {})
        stats.update(finish_status="interrupted", stopped_reason=_interrupt_reason())
        stats.pop("finish_reasons", None)
        agent.stats = stats
        _persist_run_status(case_dir, stats)
        _notify_run_finished(case_dir, stats)
        raise
    _persist_run_status(case_dir, agent.stats)
    _notify_run_finished(case_dir, agent.stats)
    return agent


def _settle_finish_status(case_dir: Path, agent) -> None:
    """After the final assembly: the part of the label a report decides is
    read again from the record that assembly wrote
    (core.investigation_exit.settle_after_report), before the status is
    persisted, the notification sent and the caller reads the label (brain
    gate, exit code). A change is logged and said once. Never fails the
    exit."""
    try:
        from core.investigation_exit import settle_after_report
        stats = getattr(agent, "stats", None)
        change = settle_after_report(case_dir, stats) if isinstance(stats, dict) else None
        if not change:
            return
        agent._log({"event": "finish_status_settled", **change})
        agent.ui.info(f"finish status after the final report: {change['from']} -> {change['to']}"
                      + (f" ({', '.join(sorted(change['reasons']))})" if change["reasons"] else ""))
    except Exception as e:  # noqa: BLE001 - never mask the run's own exit
        print(f"atlas: could not settle the finish status after the report: {e}", file=sys.stderr)


def _reports_at_exit(case_dir: Path, agent, stats: dict, interrupted: bool) -> None:
    """The abnormal branches' report. A graceful stop writes the
    deterministic report first, so a kill that follows the stop's grace
    period still finds one; the composed answers then replace it through
    the same atomic exit-report write."""
    if interrupted:
        _record_stop_pending(case_dir, stats)
    _ensure_report_on_exit(case_dir, agent, allow_llm=False)
    if interrupted:
        _compose_at_stop(case_dir, stats)
        _ensure_report_on_exit(case_dir, agent, allow_llm=False, again=True)


def _record_stop_pending(case_dir: Path, stats: dict) -> None:
    """The stop record before the composition: the first report says its
    answers are projections until the composed one replaces it."""
    try:
        from core.investigation_exit import record_stop
        record_stop(case_dir, str(stats.get("stopped_reason") or "stopped"), None)
    except Exception as e:  # noqa: BLE001
        print(f"atlas: could not record the stop ({e})", file=sys.stderr)


def _compose_at_stop(case_dir: Path, stats: dict) -> None:
    """A graceful stop (the Stop button, a TERM) still answers the
    questions: the composer runs for each after the first report is
    written and before it is rewritten, as
    the close-out would, with its own per-call deadlines and breaker; the
    stop and the items still due are recorded for the report, and when the
    composer cannot be reached the report says its answers are
    projections. A provider failure or a crash takes the other branches
    and makes no call."""
    composed: dict = {}
    try:
        _persist_run_status(case_dir, dict(stats, activity="composing the answers before the report"))
        from core.report_assemble import compose_at_stop
        composed = compose_at_stop(case_dir)
    except BaseException as e:  # noqa: BLE001 - a second stop or a dead provider leaves the projections
        print(f"atlas: the answers were not composed at the stop ({type(e).__name__})", file=sys.stderr)
        composed = {"reached": False}
    try:
        from core.investigation_exit import record_stop
        record_stop(case_dir, str(stats.get("stopped_reason") or "stopped"), composed)
    except Exception as e:  # noqa: BLE001
        print(f"atlas: could not record the stop ({e})", file=sys.stderr)


def _ensure_report_on_exit(case_dir: Path, agent, *,
                           allow_llm: bool = True, again: bool = False) -> None:
    """A run that stops before the analyst writes the report — turn cap,
    wall clock, stall, provider failure, crash — still owes one.

    The work itself lives in ``core.report_exit``: the deterministic report
    from the claim graph is written first and registered as the deliverable,
    marked as written on exit so nobody mistakes it for the reviewed report.
    ``allow_llm`` decides whether the narrative projection is then attempted
    over it — off on the abnormal branches, where the exit path must not make
    a network call it cannot cancel. ``again``: the second write of a stop,
    after the answers were composed; it says what changed instead of
    repeating the first write's lines.
    """
    try:
        from core.report_exit import write_exit_report
        stats = getattr(agent, "stats", None) or {}
        reason = str(stats.get("stopped_reason") or "ended")
        _persist_run_status(case_dir, dict(stats,
                                           activity="writing the final report"))
        res = write_exit_report(case_dir, reason, allow_llm=allow_llm,
                                agent=agent)
        if not res.get("written"):
            return
        try:
            agent.stats["auto_report"] = res["path"]
        except Exception:  # noqa: BLE001 - a half-dead agent still gets the file
            pass
        if again:
            print(f"atlas: rewrote {res['path']} with the answers composed at the stop", file=sys.stderr)
            return
        print(f"atlas: no final report was written ({reason}) — wrote "
              f"{res['path']} from {res['findings']} finding(s) "
              f"({res['source']})", file=sys.stderr)
        if not res.get("upgraded"):
            print(f"atlas: its narrative sections were not written; `atlas write-report "
                  f"--case {case_dir}` adds them from the recorded findings without "
                  "reading the evidence again", file=sys.stderr)
    except Exception as e:  # noqa: BLE001 - never mask the run's own exit
        print(f"atlas: could not auto-assemble a report: {e}", file=sys.stderr)


def _notify_run_finished(case_dir: Path, stats: dict) -> None:
    """Mail the run's outcome when ATLAS_RUN_NOTIFY_EMAIL names a recipient.

    This is how a run started from the terminal reports its own ending. A run
    the dashboard started is announced by the dashboard instead — it watches
    the process and therefore also sees the endings this process cannot
    report, a crash or a kill — so it sets ATLAS_RUN_NOTIFY_HANDLED in the
    child environment and this stays quiet. Best-effort throughout: a
    notification must never affect the run that earned it.
    """
    to_addr = (os.environ.get("ATLAS_RUN_NOTIFY_EMAIL") or "").strip()
    handled = (os.environ.get("ATLAS_RUN_NOTIFY_HANDLED") or "").strip()
    if not to_addr or handled:
        return
    try:
        from core import mail
        if not mail.is_configured():
            return
        mail.send_run_finished_email(to_addr, case_dir.name, dict(stats or {}))
    except Exception as exc:  # noqa: BLE001 — the run already succeeded
        print(f"atlas: could not send the run notification: {exc!r}",
              file=sys.stderr)


def _persist_run_status(case_dir: Path, stats: dict) -> None:
    """Persist the run's completion classification to .atlas/run_status.json.

    finish_status (complete / incomplete_coverage / exited_degraded_incomplete)
    is stored so status, dashboard and rerun consumers have a durable record
    of whether the last run was truthfully complete. Best-effort — never
    fails the run.
    """
    try:
        import json as _json
        from datetime import datetime, timezone
        p = Path(case_dir) / ".atlas" / "run_status.json"
        # Merge onto whatever the in-run live snapshot last wrote
        # (agent/loop.py's _persist_live_status: pid, input/output tokens,
        # tool_calls, recent_errors, activity, ...) instead of replacing the
        # whole file — a plain overwrite here wiped all of that the instant
        # a run finished, so the dashboard's completed-run view showed none
        # of it.
        existing: dict = {}
        if p.is_file():
            try:
                loaded = _json.loads(p.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except (OSError, ValueError):
                pass
        existing.update({
            "finish_status": str(stats.get("finish_status") or ""),
            "stopped_reason": str(stats.get("stopped_reason") or ""),
            "turns": stats.get("turns"),
            "duration_seconds": stats.get("duration_seconds"),
            # Non-empty only for an abnormal stop (llm_error / crashed) —
            # see cmd_run's finally block. The dashboard shows this instead
            # of silently falling back to "No active run" with no
            # explanation of why a run actually ended.
            "error": str(stats.get("error") or ""),
            "updated_at": datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
        })
        # Why the label is not complete, and what is disclosed beside it
        # (the dashboard reads the disclosure). The reasons belong to the
        # label written with them: stats that carry none (an interrupt, an
        # error, a complete run) remove an earlier write's from the file.
        if stats.get("finish_reasons"):
            existing["finish_reasons"] = stats["finish_reasons"]
        else:
            existing.pop("finish_reasons", None)
        if isinstance(stats.get("coverage_disclosure"), dict):
            existing["coverage_disclosure"] = stats["coverage_disclosure"]
        # The last report assembly's answer counts (composed, cached,
        # fallback with reasons, when), written beside the report by
        # core.report_assemble, so the dashboard and the audit see them
        # without the trace.
        try:
            from core.report_projection import projection_dir
            answers = _json.loads((projection_dir(case_dir) / "answers.json").read_text(encoding="utf-8"))
            if isinstance(answers, dict):
                existing["answers"] = answers
        except (OSError, ValueError, ImportError):
            pass
        # The host reports an ending left behind the recorded state, each
        # with the reason its stamp holds (core.report_exit): a report that
        # is not current is in the run's record, not only on the console.
        from core.report_exit import host_reports_behind
        behind = host_reports_behind(case_dir)
        if behind:
            existing["host_reports_behind"] = behind
        else:
            existing.pop("host_reports_behind", None)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".json.tmp")
        tmp.write_text(
            _json.dumps(existing, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        os.replace(tmp, p)
    except Exception:
        pass


class _IntakeStatus:
    """The run's record while the evidence is fingerprinted, before any
    session writes one. The dashboard reads .atlas/run_status.json for
    whether a run is alive (its process: pid and start time,
    core.run_state.own_process) and what it is doing (``activity``), and
    the first fingerprinting of a large case takes many minutes. ``progress``
    is the scan's listener (core.evidence_catalog.scan_evidence), ``stage``
    hears the later steps (core.incremental.plane_a_scan); ``settle``
    records why the run ended, or puts the previous record back when no
    session followed, unless a session has written its own record since.

    Held as a context manager from the intake until the session has started:
    whatever ends the process in between (a configuration error, a failed
    prompt build, an interrupt) settles the record with that reason, so the
    case never keeps a "running" record for a dead process. A normal exit
    from the block leaves the record to the session that follows."""

    def __init__(self, case_dir: Path):
        self.path = Path(case_dir) / ".atlas" / "run_status.json"
        try:
            self.prior: str | None = self.path.read_text(encoding="utf-8")
        except OSError:
            self.prior = None
        self.written = ""
        self.said_at = 0.0
        self.settled = False
        self._write("Intake: listing the evidence")

    def _write(self, activity: str, **ending) -> None:
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        record = {"stopped_reason": "running", "finish_status": "", "turns": 0,
                  "activity": activity, **ending, **_own_process(),
                  "started_at": os.environ.get("ATLAS_RUN_STARTED_AT") or now,
                  "updated_at": now}
        self._put(json.dumps(record, indent=2, ensure_ascii=False) + "\n")

    def _put(self, text: str | None) -> None:
        try:
            if text is None:
                self.path.unlink(missing_ok=True)
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".json.tmp")
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, self.path)
            self.written = text
        except OSError:
            pass

    def progress(self, done: int, total: int, done_bytes: int, total_bytes: int) -> None:
        line = (f"Intake: fingerprinting evidence {done}/{total} "
                f"({done_bytes / 1e9:.1f} of {total_bytes / 1e9:.1f} GB)")
        self._write(line)
        now = time.monotonic()
        if done in (0, total) or now - self.said_at >= 30:
            self.said_at = now
            print(f"atlas: {line}", file=sys.stderr)

    def stage(self, text: str) -> None:
        """A later intake step (the mount plan, a volume the contents
        index lists, the baseline) says what runs now: the record changes
        with each, the terminal hears at most one line in 30 s."""
        line = f"Intake: {text}"
        self._write(line)
        now = time.monotonic()
        if now - self.said_at >= 30:
            self.said_at = now
            print(f"atlas: {line}", file=sys.stderr)

    def __enter__(self) -> "_IntakeStatus":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc is not None and not self.settled:
            if isinstance(exc, SystemExit):
                code = exc.code
                if code in (None, 0):
                    self.settle()
                else:
                    self.settle(exc, error=code if isinstance(code, str) else f"exit {code}")
            else:
                self.settle(exc)
        return False

    def settle(self, exc: BaseException | None = None, error: str = "") -> None:
        self.settled = True
        try:
            current = self.path.read_text(encoding="utf-8")
        except OSError:
            current = None
        if not self.written or current != self.written:
            return                      # a session's record stands
        if exc is None and not error:
            self._put(self.prior)
            return
        interrupted = isinstance(exc, KeyboardInterrupt)
        self._write("Intake", stopped_reason=_interrupt_reason() if interrupted else "crashed",
                    finish_status="interrupted" if interrupted else "error",
                    duration_seconds=0.0,
                    error=error or f"{type(exc).__name__}: {exc}")


def _teardown_local_mounts(case_dir: Path, ui) -> None:
    """Unmount forensic mounts a run left under the case dir (ewfmount/ntfs/
    loop at <case>/mnt/..., raw views). A background job outlives the run;
    the mounts it reads stay until a later teardown. Best-effort: failures
    are warned, never raised."""
    from core import mounts
    try:
        from core.raw_views import held_by_running_jobs
        held = held_by_running_jobs(case_dir)
    except Exception:  # noqa: BLE001 - nothing spared
        held = set()
    try:
        result = mounts.unmount_all_under(str(case_dir), spare=held)
    except Exception as e:  # teardown must never mask the run's own outcome
        ui.warn(f"teardown: mount cleanup failed: {e}")
        return
    for mp in result["unmounted"]:
        ui.info(f"teardown: unmounted {mp}")
    for f in result["failed"]:
        ui.warn(f"teardown: could not unmount {f['mount']}: {f['error']}")


def _configure_remote(args, case_dir: Path):
    """Translate --remote flags into the env vars core.remote reads, and return
    the active remote config (or None when not requested). Case dir becomes the
    local root that maps to the VM workspace in copy mode."""
    host = getattr(args, "remote", None)
    if not host:
        return None
    os.environ["ATLAS_REMOTE_SIFT"] = host
    os.environ["ATLAS_REMOTE_MODE"] = getattr(args, "remote_mode", None) \
        or "resident"
    if getattr(args, "remote_workspace", None):
        os.environ["ATLAS_REMOTE_WORKSPACE"] = args.remote_workspace
    os.environ["ATLAS_REMOTE_LOCAL_ROOT"] = str(case_dir)
    from core import remote
    return remote.remote_config()


def _remote_sync_up(cfg: dict, ui) -> None:
    from core import remote
    if cfg["mode"] != "copy":
        ui.info(f"remote-SIFT: tools run on {cfg['host']} (resident evidence)")
        return
    ui.info(f"remote-SIFT: copying evidence up to {cfg['host']}:{cfg['workspace']}…")
    r = remote.sync_evidence_up(cfg)
    if not r.get("success"):
        ui.warn(f"remote evidence sync failed: {r.get('error') or r.get('stderr')}")


def _remote_sync_down(cfg: dict, ui) -> None:
    from core import remote
    if cfg["mode"] != "copy":
        return
    ui.info("remote-SIFT: syncing analysis/exports/reports back from the VM…")
    r = remote.sync_outputs_back(cfg)
    if not r.get("success"):
        ui.warn(f"remote output sync failed: {r}")


def _apply_report_language(args, case_dir) -> None:
    """Persist ``--language`` / ``-L`` into ``.atlas/case_config.json`` when set."""
    lang = getattr(args, "language", None)
    if not lang:
        return
    from core.case_config import set_report_language
    try:
        set_report_language(case_dir, lang)
    except ValueError as e:
        sys.exit(f"atlas: {e}")


def _prepare_run_isolation(args, case_dir: Path) -> None:
    """Enforce fresh vs resume for process (transient) run state.

    Persistent CIS under .atlas/ (claims, tasks, plan, ledger unit list) is
    kept by clear_case_run. Transient process state (analysis/exports/reports
    traces, ledger statuses, session beacon) is wiped on --fresh, or
    automatically when a prior run already finished / left process artifacts
    and --resume was not requested — preventing silent Scan@depth=7 append.
    """
    resume = bool(getattr(args, "resume", False))
    fresh = bool(getattr(args, "fresh", False))
    if resume and fresh:
        sys.exit("atlas: pass only one of --fresh / --resume")
    if resume:
        print("atlas: resuming prior execution trace (--resume)",
              file=sys.stderr)
        return
    terminal = _prior_run_is_terminal(case_dir)
    leftover = _prior_process_artifacts_present(case_dir)
    should_clear = fresh or terminal or leftover
    if not should_clear:
        return
    from tools.misc import clear_case_run
    try:
        from core.handling_stop import refuse_fresh_start as _refuse_fresh_start
        _refuse = _refuse_fresh_start(str(case_dir))
    except Exception:  # noqa: BLE001
        _refuse = None
    if _refuse:
        sys.exit(f"atlas: {_refuse}")
    result = clear_case_run(str(case_dir), clear_memory=False)
    _exit_on_clear_failure(result)
    # Drop the prior finish classification so a crash mid-run does not keep
    # looking "terminal" — isolation is process-scoped until the next finish.
    isolation = (
        "fresh" if fresh
        else ("auto_fresh_after_terminal" if terminal
              else "auto_fresh_after_leftover_trace")
    )
    try:
        import json as _json
        from datetime import datetime, timezone
        status_path = case_dir / ".atlas" / "run_status.json"
        status_path.parent.mkdir(parents=True, exist_ok=True)
        status_path.write_text(_json.dumps({
            "stopped_reason": "starting",
            "finish_status": "",
            "cleared_at": datetime.now(timezone.utc).isoformat(),
            "isolation": isolation,
        }, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass
    if fresh:
        reason = "--fresh"
    elif terminal:
        reason = ("prior run finished — starting a new process run "
                  "(pass --resume to continue the old trace)")
    else:
        reason = ("prior process artifacts found — starting a new process "
                  "run (pass --resume to continue the old trace)")
    print(f"atlas: cleared process state for a fresh run ({reason}; "
          f"{result.get('cleared_count', 0)} items removed). "
          f"{_archive_note(result)}Claims/tasks under .atlas/ are retained.",
          file=sys.stderr)


def _exit_on_clear_failure(result: dict) -> None:
    """Stop the start when the clear refused or left something behind: a run
    would start on top of what the clear could not remove, so it is said now
    rather than a run reported as fresh that is not. A refusal names its
    reason in ``error`` (a gate) or ``errors`` (the case-root, mount and
    archive checks)."""
    errors = list(result.get("errors") or [])
    if result.get("success") is False and not errors:
        sys.exit(f"atlas: {result.get('error') or 'the case clear was refused'}")
    if errors:
        sys.exit("atlas: case clear failed: " + "; ".join(errors))


def _archive_note(result: dict) -> str:
    """What a clear kept and what it deleted, for the start message."""
    archive = result.get("archive") or ""
    kept = (f"The previous reports and trace were moved to {archive}; "
            if archive else "")
    return kept + "analysis/ and exports/ were deleted. "


def _needs_root(case_dir) -> bool:
    """Whether this case can need root at all: only mounting disk images
    and loop devices does. A case of exports and logs alone never uses
    passwordless sudo, so refusing it for lacking one would answer a
    question the evidence already answers."""
    if not case_dir:
        return True
    try:
        from core.evidence_profile import build_evidence_profile
        present = set(build_evidence_profile(case_dir).get("present_classes") or [])
    except Exception:  # noqa: BLE001
        return True
    return bool(present & {"disk", "memory"})


def _require_sudo_preflight(args, case_dir=None) -> None:
    """Abort before Plane A / clear when passwordless sudo is unavailable."""
    from core.sudo_preflight import require_passwordless_sudo
    if (not getattr(args, "all_tools", False) and case_dir is not None
            and not _needs_root(case_dir)):
        print("atlas: no disk or memory evidence in this case — passwordless "
              "sudo not required, preflight skipped", file=sys.stderr)
        return
    require_passwordless_sudo(
        skip=bool(getattr(args, "skip_sudo_check", False)),
    )


_STACK_DUMP_HANDLE = None


def _install_stack_dump_signal(case_dir) -> None:
    """``kill -USR1 <pid>`` writes every thread's stack to
    ``analysis/run_stacks.log`` of the case.

    A run that stops moving with no error and no heartbeat leaves nothing to
    read: the process sleeps in a system call, and attaching a debugger is
    not permitted on most hosts. The dump comes from the standard library's
    fault handler, which works from inside a blocking call, costs nothing
    until asked for, and names the frame the run is waiting in.
    """
    global _STACK_DUMP_HANDLE
    import faulthandler
    import signal
    try:
        path = Path(case_dir) / "analysis" / "run_stacks.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(path, "a", encoding="utf-8")  # noqa: SIM115 - kept open for the handler
        faulthandler.register(signal.SIGUSR1, file=handle, all_threads=True,
                              chain=False)
        _STACK_DUMP_HANDLE = handle
    except Exception:  # noqa: BLE001 - a diagnostic must never stop a run
        _STACK_DUMP_HANDLE = None


@contextlib.contextmanager
def _held_run_lock(case_dir: Path):
    """The case's run lock for the whole command. A second start of a live
    case fails here, before it changes the report language or clears the
    case under the running investigation, and the lock stays until the
    run's last write (exit report, status, notification, learn spawn,
    review) is done."""
    from core import run_lock
    try:
        fd = run_lock.acquire(case_dir)
    except run_lock.RunLockedError as e:
        sys.exit(f"atlas: {e}")
    try:
        yield fd
    finally:
        run_lock.release(fd)


def _stamp_run_start() -> None:
    """When this run started, for everything that reports its elapsed time:
    set once, here, before isolation and the evidence stage. A run the
    dashboard started carries the moment Start was pressed instead."""
    os.environ.setdefault("ATLAS_RUN_STARTED_AT",
                          time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


def cmd_run(args) -> None:
    _stamp_run_start()
    # Review-bullet capture is opt-in via --capture-brain or
    # ATLAS_CAPTURE_BRAIN. Background investigation *learning* runs by
    # default after a finished run — that is the primary Brain growth path.
    if getattr(args, "no_capture_brain", False):
        args.capture_brain = False
    elif (os.environ.get("ATLAS_CAPTURE_BRAIN") or "").strip().lower() in (
            "1", "true", "yes", "on"):
        args.capture_brain = True
    # Apply brain flags for run as well (injection kill switch).
    _apply_brain_flags(args)
    case_dir = _resolve_case(args.case)
    if case_dir is None:
        sys.exit("atlas: not inside a case directory — pass --case DIR "
                 "(see case-template/).")
    with _held_run_lock(case_dir) as lock_fd:
        _run_locked(args, case_dir, lock_fd)


def _run_locked(args, case_dir: Path, lock_fd: int) -> None:
    _require_sudo_preflight(args, case_dir)
    _check_brief_fences(args, case_dir, refuse=True)
    # The model configuration is checked before the first write to the case:
    # a provider, model or key the run cannot use must not cost the case its
    # previous outputs, which the isolation below clears.
    client = _analyst_client(args)
    # With --output-dir the isolation clears the mirror, never the real case;
    # _run_investigation resolves the same mirror again (the call is idempotent).
    effective_dir = case_dir
    if getattr(args, "output_dir", None):
        effective_dir = _prepare_output_dir(case_dir, args.output_dir)
    _prepare_run_isolation(args, effective_dir)
    _apply_report_language(args, case_dir)
    agent = _run_investigation(args, case_dir, lock_fd=lock_fd, client=client)

    from core.investigation_exit import ended_through_a_completion_path
    finish_status = str(agent.stats.get("finish_status") or "")
    # Truthful completion: finish_status says whether coverage + beliefs
    # actually support calling the investigation complete, and is the only
    # owner of that verdict. Reading stopped_reason for it instead counted
    # a run the loop closed out itself as unfinished, although its reports
    # were written and its gate had passed. Empty finish_status must NOT
    # count as complete or as an ending (fail-closed).
    finished = ended_through_a_completion_path(finish_status)
    complete = finish_status == "complete"
    captured = None
    # Optional staging (review bullets / self-corrections). Same
    # complete-gate as primary learn — hollow runs must not seed the brain.
    if getattr(args, "capture_brain", False):
        if not complete:
            agent.ui.warn(
                f"brain: legacy capture skipped — finish status "
                f"'{finish_status or 'unset'}' (only complete runs feed "
                f"the brain)")
        else:
            try:
                from core.brain.capture import capture_case
                captured = capture_case(case_dir, command="run")
                agent.ui.info(
                    f"brain: staged {captured['candidates']} legacy "
                    f"candidate(s); run summary: {captured['run_summary']}")
            except Exception as e:
                agent.ui.warn(f"brain capture skipped: {e}")

    # Primary learning: only after a truthfully COMPLETE investigation
    # (unless disabled). Degraded / incomplete-coverage runs must not feed
    # the brain — it would learn from exactly the runs that failed.
    if finished and not getattr(args, "no_brain", False):
        if not complete:
            agent.ui.warn(
                f"brain: learning skipped — finish status "
                f"'{finish_status}' (only complete runs feed the brain)")
        else:
            try:
                from core.brain.background import spawn_investigation_learn
                spawned = spawn_investigation_learn(
                    case_dir, case_id=case_dir.name,
                    question=getattr(args, "question", "") or "",
                    command="run", source_dir=effective_dir)
                if spawned.get("spawned"):
                    agent.ui.info(
                        f"brain: background learn started "
                        f"(pid {spawned.get('pid')}); "
                        f"review later at Dashboard → Brain → Inbox")
                elif spawned.get("reason") and spawned.get("reason") != "disabled":
                    agent.ui.warn(
                        f"brain learn not spawned: {spawned.get('reason')}")
            except Exception as e:
                agent.ui.warn(f"brain learn spawn skipped: {e}")

    if getattr(args, "json", False):
        import json
        out = dict(agent.stats)
        out["brain"] = {
            "legacy_capture": bool(getattr(args, "capture_brain", False)),
            "candidates": (captured or {}).get("candidates"),
            "learn_queued": complete and not getattr(args, "no_brain", False),
        }
        print(json.dumps(out, ensure_ascii=False))
    if not finished:
        sys.exit(2)
    if not complete:
        # The loop ended via atlas_finish but coverage/beliefs do not support
        # "complete" — exit distinctly so scripts and CI see the difference.
        sys.exit(4)


def _build_reviewer_client(args, analyst_model: str = "", ui=None):
    """Construct the independent reviewer's LLM client (distinct model where
    configured). Warns when it shares the analyst's model."""
    from agent.llm import LLMHubClient, LLMError
    from agent.review import reviewer_model, reviewer_provider
    from core import providers
    model = getattr(args, "review_model", "") or reviewer_model()
    client = LLMHubClient(provider=reviewer_provider(), model=model)
    try:
        provider = client.provider
        resolved_model = client.model
    except (providers.UnknownProvider, LLMError) as e:
        sys.exit(f"atlas: {e}")
    if client.key_missing:
        key_var = providers.var(provider.name, "API_KEY")
        sys.exit(f"atlas: no API key for provider {provider.name!r}. Set "
                 f"{key_var} (env, .env, or `bin/atlas-secret set {key_var}`).")
    if ui is not None and analyst_model and resolved_model == analyst_model:
        ui.warn(f"reviewer shares the analyst model ({resolved_model}) — set "
                "ATLAS_REVIEW_MODEL for a distinct reviewer; the review still "
                "runs with a fresh, independent context")
    return client


def _reviewer_or_none(args, ui):
    """The reviewer client for a live review, or None with a warning when the
    configuration cannot give one: the stall verdict stands without it."""
    try:
        return _build_reviewer_client(args, ui=ui)
    except SystemExit as e:
        ui.warn(f"{e.code} — the stall report is written without the unstick steps")
        return None


def _case_of_trace(trace: Path) -> Path | None:
    """The case a trace belongs to: the directory above the analysis/,
    exports/ or reports/ folder holding it, or the folder holding it when
    that is a case (a brief or .atlas/). None for a trace copied anywhere
    else, and for the Atlas source tree, which is no case."""
    from core.execution_log import case_dir_for_trace
    path = Path(trace).expanduser().resolve()
    case = Path(case_dir_for_trace(str(path)))
    in_layout = path.parent.name in CASE_OUTPUT_SUBDIRS
    if not (in_layout or any((case / m).exists() for m in ("CASE.md", "CLAUDE.md", ".atlas"))):
        return None
    if case.resolve() == Path(__file__).resolve().parents[1]:
        return None
    return case


def cmd_review(args) -> None:
    """Independent, read-only review of an investigation from its on-disk
    trace; it never mutates the trace and never binds the process log.

    --live: is the run stuck? A deterministic stall pre-check, then unstick
    steps in reports/<CASE_ID>_live_review.md. Exit 0 healthy, 3 stalled.
    Without --live: the grade `atlas train` gives, for the run as it stands,
    in reports/<CASE_ID>_run_review.md (replacing one a train run wrote).
    Exit 0, 3 NEEDS WORK. The review goes to the case the trace belongs to;
    --case names it."""
    from agent.llm import LLMError
    from agent.review import (Reviewer, load_trace_from_disk, resolve_review_trace,
                              run_stats_from_disk)
    from agent.tui import UI

    named = _resolve_case(args.case) if args.case else None
    ui = UI(quiet=getattr(args, "json", False))
    if args.trace:
        trace = Path(args.trace).expanduser()
    else:
        if named is None:
            # The session beacon names only the run started last, and a run
            # that has since finished can still hold it while another case's
            # run is live: the one live run is the one to review.
            from core.run_state import live_runs
            live = live_runs()
            if len(live) > 1:
                sys.exit(f"atlas: {len(live)} runs are live on this host ({', '.join(live)}): "
                         "name the one to review with --case DIR.")
            if len(live) == 1:
                named = Path(live[0])
                print(f"atlas: reviewing the live run of {named}", file=sys.stderr)
        trace, warn = resolve_review_trace(named or Path.cwd(),
                                           case_explicit=named is not None)
        if warn:
            ui.warn(warn)
    if trace is None:
        sys.exit("atlas: no active investigation trace found — pass --trace "
                 "PATH (or start one so ~/.cache/atlas/session.json points at "
                 "it).")
    # The case is the trace's, never the directory the command ran in.
    case_dir = named or _case_of_trace(trace)
    if case_dir is None:
        sys.exit(f"atlas: cannot tell which case the trace {trace} belongs to — "
                 "pass --case DIR.")
    if named is not None and named.resolve() not in Path(trace).expanduser().resolve().parents:
        ui.warn(f"the trace {trace} lies outside --case {named}; the review is "
                f"written to {named}/reports/")
    # Name the trace up front — a review of the wrong case must be obvious
    # before the reviewer spends minutes on it, not after.
    print(f"atlas: reviewing trace: {trace}", file=sys.stderr)
    _configure_usage(case_dir, "review")
    question = getattr(args, "question", "") or ""
    if not args.live:
        client = _build_reviewer_client(args, ui=ui)
        try:
            _case_id, entries = load_trace_from_disk(Path(trace))
            graded = Reviewer(client, case_dir, ui).review(
                run_stats_from_disk(case_dir, entries), question=question,
                trace_path=Path(trace))
        except (OSError, ValueError) as e:
            sys.exit(f"atlas: cannot read the trace {trace}: {e}")
        except LLMError as e:
            sys.exit(f"atlas: reviewer failed: {e}")
        ui.info(f"run review ({graded['verdict']}): {graded['path']}")
        ui.markdown(graded["review"])
        if getattr(args, "json", False):
            import json
            print(json.dumps({k: graded[k] for k in
                              ("verdict", "needs_work", "path", "reviewer_model")},
                             ensure_ascii=False))
        if graded["needs_work"]:
            sys.exit(3)
        return
    # The stall check is free and decides the exit code; the reviewer model
    # is built and asked only for a run the check calls stalled.
    try:
        review = Reviewer(None, case_dir, ui).review_live(
            trace_path=trace, question=question,
            client_factory=lambda: _reviewer_or_none(args, ui))
    except LLMError as e:
        sys.exit(f"atlas: live reviewer failed: {e}")
    if review.get("error"):
        sys.exit(f"atlas: {review['error']}")

    ui.info(f"live review ({review['status']}, stall={review['severity']}): "
            f"{review['path']}")
    ui.markdown(review["review"])
    if getattr(args, "json", False):
        import json
        print(json.dumps({k: review[k] for k in
                          ("status", "stalled", "severity", "hits", "path",
                           "reviewer_model", "trace_path")},
                         ensure_ascii=False))
    if review["stalled"]:
        sys.exit(3)


def _apply_brain_flags(args) -> None:
    """--no-brain means no brain at all. The injection kill switch is the
    ATLAS_NO_BRAIN env var agent.prompts._brain_context reads at prompt-build
    time, so it must be set before _run_investigation builds the system
    prompt (post-run candidate staging is gated separately in cmd_train)."""
    if getattr(args, "no_brain", False):
        os.environ["ATLAS_NO_BRAIN"] = "1"


def cmd_train(args) -> None:
    """A fresh, complete run, then an independent reviewer grades it and
    writes reports/<CASE_ID>_run_review.md (recommendations only if the run
    needs them). Exit: 0 ok, 2 run didn't finish, 3 review says NEEDS WORK,
    4 incomplete finish_status / cross-case review refused. Brain capture
    and learn run only when finish_status == complete."""
    _stamp_run_start()
    _apply_brain_flags(args)
    case_dir = _resolve_case(args.case)
    if case_dir is None:
        sys.exit("atlas: not inside a case directory — pass --case DIR "
                 "(see case-template/).")
    with _held_run_lock(case_dir) as lock_fd:
        _train_locked(args, case_dir, lock_fd)


def _train_locked(args, case_dir: Path, lock_fd: int) -> None:
    # Before clear — do not wipe the case if sudoers is missing.
    _require_sudo_preflight(args, case_dir)
    _check_brief_fences(args, case_dir, refuse=True)
    # Both model clients are checked before the first write to the case: a
    # configuration the run or its review cannot use must not cost the case
    # its previous outputs, which the clear below removes.
    client = _analyst_client(args)
    _build_reviewer_client(args, analyst_model=client.model)

    # An objective always resolves now (the standard one when the case names
    # none), so there is nothing to fail fast on here — the notice is printed
    # once, where the run actually starts.

    # With --output-dir the whole run — clear, outputs, review — happens in a
    # mirror case (--output-dir isolation); the real case is never touched.
    effective_dir = case_dir
    if getattr(args, "output_dir", None):
        effective_dir = _prepare_output_dir(case_dir, args.output_dir)

    if not args.no_clear:
        from tools.misc import clear_case_run
        # A mirror has no case memory of its own, so leave memory alone.
        try:
            from core.handling_stop import refuse_fresh_start as _refuse_fresh_start
            _refuse = _refuse_fresh_start(str(effective_dir))
        except Exception:  # noqa: BLE001
            _refuse = None
        if _refuse:
            sys.exit(f"atlas: {_refuse}")
        result = clear_case_run(str(effective_dir),
                                clear_memory=effective_dir == case_dir)
        _exit_on_clear_failure(result)
        cleared = result.get("cleared_count", 0)
        print(f"atlas: cleared case for a fresh run "
              f"({cleared} items removed; --no-clear to keep prior state). "
              f"{_archive_note(result).strip()}",
              file=sys.stderr)
        if result.get("memory_skipped_reason"):
            print(f"atlas: assistant memory preserved "
                  f"({result['memory_skipped_reason']})", file=sys.stderr)

    _apply_report_language(args, case_dir)
    agent = _run_investigation(args, case_dir, command="train", lock_fd=lock_fd,
                               client=client)

    from agent.llm import LLMError
    from agent.review import CrossCaseTraceError, Reviewer
    client = _build_reviewer_client(args, analyst_model=agent.client.model,
                                    ui=agent.ui)
    try:
        review = Reviewer(client, effective_dir, agent.ui,
                          gt_dir=case_dir).review(
            agent.stats, question=args.question)
    except CrossCaseTraceError as e:
        # The execution-log singleton drifted to another case mid-run — the
        # review would grade the wrong trace. Refuse loudly rather than emit a
        # report naming the foreign case.
        agent.ui.error(f"review refused (cross-case bleed): {e}")
        sys.exit(4)
    except LLMError as e:
        if getattr(args, "json", False):
            import json
            print(json.dumps({"run": agent.stats,
                              "review": {"error": str(e)}},
                             ensure_ascii=False))
        else:
            agent.ui.error(f"reviewer failed: {e}")
        sys.exit(1)

    agent.ui.info(f"run review ({review['verdict']}): {review['path']}")
    agent.ui.markdown(review["review"])

    from core.investigation_exit import ended_through_a_completion_path
    finish_status = str(agent.stats.get("finish_status") or "")
    # Same truthful-completion gate as cmd_run: finish_status owns the
    # verdict and an empty one is fail-closed. Train must not feed the
    # brain from hollow runs.
    finished = ended_through_a_completion_path(finish_status)
    complete = finish_status == "complete"
    brain_skipped = bool(
        getattr(args, "no_brain", False)
        or getattr(args, "no_brain_capture", False)
    )

    # Second brain: write the run summary (+ legacy candidate staging), then
    # spawn non-blocking investigation learning so reports are never delayed.
    if not brain_skipped:
        if not complete:
            agent.ui.warn(
                f"brain: capture/learn skipped — finish status "
                f"'{finish_status or 'unset'}' (only complete runs feed "
                f"the brain)")
        else:
            try:
                from core.brain.capture import capture_run
                summary = capture_run(
                    effective_dir, _trace_case_id(effective_dir),
                    question=args.question,
                    review_text=review["review"],
                    verdict=review["verdict"], command="train")
                agent.ui.info(
                    f"brain: staged {summary['candidates']} memory "
                    f"candidate(s) ({summary['sensitive_flagged']} flagged "
                    f"sensitive, "
                    f"{summary.get('dropped_case_residue', 0)} case-residue "
                    f"dropped); run summary: {summary['run_summary']}")
            except Exception as e:
                agent.ui.warn(f"brain capture skipped: {e}")
            try:
                from core.brain.background import spawn_investigation_learn
                spawned = spawn_investigation_learn(
                    case_dir,
                    case_id=_trace_case_id(effective_dir),
                    question=args.question,
                    review_text=review["review"],
                    verdict=review["verdict"],
                    command="train", source_dir=effective_dir)
                if spawned.get("spawned"):
                    agent.ui.info(
                        f"brain: background learn started "
                        f"(pid {spawned.get('pid')}); "
                        f"status → {spawned.get('status_file')}")
                elif (spawned.get("reason")
                      and spawned.get("reason") != "disabled"):
                    agent.ui.warn(
                        f"brain learn not spawned: {spawned.get('reason')}")
            except Exception as e:
                agent.ui.warn(f"brain learn spawn skipped: {e}")

    if getattr(args, "json", False):
        import json
        print(json.dumps({
            "run": agent.stats,
            "review": {k: review[k] for k in
                       ("verdict", "needs_work", "path", "reviewer_model")},
            "metrics": review.get("metrics"),
            "models": {
                "analyst": agent.client.model,
                "reviewer": review["reviewer_model"],
                # what the child's tool modules imported at startup
                "reason": os.environ.get("REASON_MODEL") or "(default)",
                "dair": os.environ.get("DAIR_MODEL") or "(default)",
            },
            "brain": {
                "injection_disabled":
                    bool(os.environ.get("ATLAS_NO_BRAIN")),
                "capture_skipped": brain_skipped or not complete,
                "learn_queued": complete and not brain_skipped,
                "finish_status": finish_status,
            },
        }, ensure_ascii=False))
    if not finished:
        sys.exit(2)
    if review["needs_work"]:
        sys.exit(3)
    # Finished + review OK but coverage/beliefs incomplete — distinguish from
    # truthful train success (aligned with cmd_run exit 4).
    if not complete:
        sys.exit(4)


def _run_case_id(args, case_dir: Path) -> str:
    """The case id a run's trace is named after and the analyst is told to
    use: --case-id for a fresh run, else the brief's (core.paths
    .detect_case_id). A resumed run (run --resume, train --no-clear) keeps
    the id of the trace it resumes:
    --case-id does not rename a run in progress, whose document every reader
    finds by the brief's id (core.execution_log.case_trace_document)."""
    from core.paths import detect_case_id
    case_dir = Path(case_dir)
    brief_id = detect_case_id(case_dir) or case_dir.name
    wanted = (getattr(args, "case_id", "") or "").strip()
    if not wanted or wanted == brief_id:
        return brief_id
    if getattr(args, "resume", False) or getattr(args, "no_clear", False):
        from core.execution_log import case_trace_document
        doc = case_trace_document(case_dir)
        if doc:
            kept = os.path.basename(doc)[:-len("_trace.json")]
            print(f"atlas: --case-id {wanted} does not rename a run in progress; "
                  f"resuming the trace of {kept}", file=sys.stderr)
            return kept
    return wanted


def _open_trace_before_plane_a(case_dir: Path, *, save_session: bool = True,
                               case_id: str = "") -> str | None:
    """Configure the execution log at analysis/<case_id>_trace.json so the
    pre-run stage can record its tool calls (the mounts it makes). Returns
    the path, or None when the log could not be opened — the run goes on
    and Plane A then reports the calls it could not record. ``case_id`` is
    the run's (_run_case_id); the brief's id by default."""
    from core.execution_log import log
    from core.paths import detect_case_id
    case_dir = Path(case_dir)
    case_id = case_id or detect_case_id(case_dir) or case_dir.name
    analysis = case_dir / "analysis"
    path = analysis / f"{case_id}_trace.json"
    try:
        analysis.mkdir(parents=True, exist_ok=True)
        log.configure(case_id, str(path), save_session=save_session)
    except Exception as e:  # noqa: BLE001
        print(f"atlas: could not open the trace before Plane A: {e}",
              file=sys.stderr)
        return None
    return str(path)


def _trace_case_id(case_dir: Path) -> str:
    """The case ID as the execution log knows it, falling back to the case's
    trace document (core.execution_log.case_trace_document), then the
    directory name."""
    try:
        from core.execution_log import case_trace_document, log
        if log._case_id:
            return log._case_id
        doc = case_trace_document(case_dir)
        if doc:
            return os.path.basename(doc)[:-len("_trace.json")]
    except Exception:
        pass
    return case_dir.name


def cmd_chat(args) -> None:
    from agent.prompts import build_system_prompt

    case_dir = _resolve_case(args.case)
    if case_dir is None:
        # A chat belongs to one case: a session without one could open any
        # case's trace and would be bound to none.
        sys.exit("atlas: a chat works on one case. Start it inside a case directory or with --case DIR.")
    agent = _make_agent(args, case_dir, command="chat")
    agent.chat(build_system_prompt(case_dir, interactive=agent.interactive,
                                   chat=True))


def cmd_interactive(args) -> None:
    """A full autonomous investigation, but supervised: the agent may consult
    you via atlas_ask_analyst at decision points."""
    args.interactive = True
    cmd_run(args)


def cmd_models(args) -> None:
    from agent.llm import LLMHubClient, LLMError
    from core import providers
    name = getattr(args, "provider", "") or ""
    if not name:
        # The provider a run would use: the analyst's, never an implicit one.
        name = providers.role_name("ATLAS_AGENT_PROVIDER")
        if not name:
            sys.exit("atlas models: pass --provider NAME "
                     "(no ATLAS_AGENT_PROVIDER is set)")
        print(f"atlas: provider: {name} (ATLAS_AGENT_PROVIDER)", file=sys.stderr)
    try:
        client = LLMHubClient(provider=name)
        provider = client.provider
    except providers.UnknownProvider as e:
        sys.exit(f"atlas: {e}")
    if client.key_missing:
        key_var = providers.var(provider.name, "API_KEY")
        sys.exit(f"atlas: no API key configured for provider "
                 f"{provider.name!r} ({key_var}).")
    try:
        model_ids = client.list_models()
    except LLMError as e:
        # A rejected key, a retired endpoint or an unreachable host are all
        # operator-facing conditions. A provider answers a rejected key with a
        # plain 401 and its own explanation — print that, not a stack trace.
        sys.exit(f"atlas: {e}")
    for model_id in model_ids:
        print(model_id)


def _print_journal_diff(result: dict, *, a: str, b: str) -> None:
    print(f"Diff {a} → {b}")
    print("Why in B:")
    for w in result.get("why_b") or []:
        print(f"  - {w}")
    print("Reasons only in B:",
          ", ".join(result.get("reasons_only_in_b") or []) or "(none)")
    print("Milestones in B:",
          ", ".join(result.get("milestones_in_b") or []) or "(none)")


def _print_journal_runs(case) -> None:
    from core.run_journal import list_runs, load_milestones

    runs = list_runs(case)
    if not runs:
        print("No journal runs yet.")
        return
    for r in runs:
        print(f"{r['run_id']}  {r.get('finished_at', '')}  "
              f"({r.get('journal_entry_count', 0)} journal entries)")
        for w in (r.get("why_summary") or [])[:3]:
            print(f"    · {w}")
    ms = load_milestones(case).get("milestones") or []
    if ms:
        print("\nMilestones:")
        for m in ms:
            print(f"  - [{m.get('kind')}] {m.get('summary', '')[:120]}")


def _finalize_report_snapshots(
    case,
    plane_a: dict,
    *,
    regen_result: dict | None = None,
    trigger: str = "",
    fp_before: dict | None = None,
) -> dict:
    """Promote immutable report snapshot + append cumulative diff_report.md."""
    from core.report_snapshots import finalize_rerun_reports

    snap = finalize_rerun_reports(
        case,
        plane_a=plane_a,
        regen_result=regen_result,
        trigger=trigger,
        migrate=True,
        fp_before=fp_before,
    )
    if snap.get("snapshot_created"):
        print(
            f"Report snapshot: {snap.get('rerun_dir')} "
            f"(latest → {snap.get('latest')})"
        )
    elif snap.get("material"):
        print(
            "Investigation state changed; no new report files to snapshot "
            f"(see {snap.get('diff_report')})"
        )
    else:
        print(
            "No material investigation-state changes — "
            f"report snapshot skipped (see {snap.get('diff_report')})"
        )
    return snap


def _sections_left(asm: dict, label: str = "stale left") -> str:
    """What an assembly leaves open, for a repair command's closing line:
    the stale sections and those the model did not write in full (stored
    incomplete; a regeneration asks for them again)."""
    incomplete = asm.get("incomplete_sections") or []
    return (f"{label}: {', '.join(asm.get('stale_sections') or []) or 'none'}"
            + (f"; not written in full by the model: {', '.join(incomplete)}" if incomplete else ""))


def cmd_rerun(args) -> None:
    """Incremental investigation: Plane A always; Plane B regenerates stale sections unless --no-agent."""
    _stamp_run_start()
    case = _resolve_case(args.case)
    if case is None:
        sys.exit("atlas rerun: pass --case DIR or run from a case directory")

    # Same cross-process guard as `atlas run` (core.run_lock) — Plane A below
    # persists to .atlas/ (journal, tasks) and Plane B can run a full agent
    # session, so a concurrent `atlas run`/`rerun` on the same case must be
    # refused here too, not just on the `run` path. Held for this whole
    # command (cmd_rerun is the top-level handler — the process exits
    # shortly after it returns either way, which releases the flock).
    from core import run_lock
    try:
        run_lock.acquire(case)
    except run_lock.RunLockedError as e:
        sys.exit(f"atlas: {e}")
    # Report sections regenerated here call the model before any agent
    # starts; they belong to this rerun in the usage ledger.
    _configure_usage(case, "rerun")

    if getattr(args, "diff", None):
        from core.run_journal import diff_runs
        spec = args.diff.strip()
        if ".." not in spec:
            sys.exit("atlas rerun --diff expects RUN_A..RUN_B (e.g. run-0001..run-0002)")
        a, b = [x.strip() for x in spec.split("..", 1)]
        result = diff_runs(case, a, b)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            if not result.get("success"):
                sys.exit(f"atlas rerun --diff failed: {result.get('error')}")
            _print_journal_diff(result, a=a, b=b)
        sys.exit(0 if result.get("success") else 2)

    if getattr(args, "list_runs", False):
        from core.run_journal import list_runs, load_milestones
        if args.json:
            print(json.dumps(
                {"runs": list_runs(case), "milestones": load_milestones(case)},
                indent=2))
        else:
            _print_journal_runs(case)
        return

    from core.incremental import format_plane_a_report, plane_a_scan

    analyst_q = (getattr(args, "question", None) or "").strip() or None
    withdraw_id = getattr(args, "withdraw_context", None) or None
    correct_id = getattr(args, "correct_context", None) or None
    if correct_id and not analyst_q:
        sys.exit("atlas rerun: --correct-context requires -q / --question "
                 "with the replacement context text")
    if withdraw_id or correct_id:
        # An id that names no entry is refused before the evidence is
        # fingerprinted and before anything is written: the trace, the report
        # migration and the run record below are not touched by a typo.
        from core.analyst_context import check_feedback_args
        try:
            check_feedback_args(case, withdraw_id=withdraw_id, correct_id=correct_id,
                                text=analyst_q)
        except (ValueError, KeyError) as e:
            print(f"atlas rerun: {e.args[0] if e.args else e}", file=sys.stderr)
            sys.exit(2)

    # The report language is written once the arguments are known to be
    # good, after the read-only branches (--diff, --list-runs) and never for
    # a dry run, which writes nothing.
    if not getattr(args, "dry_run", False):
        _apply_report_language(args, case)

    persist = not args.dry_run
    if persist:
        # The pre-run pass may open disk images; those calls are recorded in
        # the trace the analyst then continues, the same as for `atlas run`.
        # The session beacon names the run started last (`atlas review`
        # without --trace reads it): a rerun that starts no session must not
        # take it over, so it is saved when Plane B's session opens the log.
        _open_trace_before_plane_a(Path(case), save_session=False)

    # First persist rerun: migrate flat reports → initial_report/ before Plane A
    # so the baseline fingerprint reflects pre-rerun investigation state.
    fp_before = None
    if persist:
        from core.report_snapshots import (
            ensure_initial_report_layout,
            initial_report_dir,
            investigation_fingerprint,
            prior_fingerprint,
        )
        if not initial_report_dir(case).is_dir():
            fp_before = investigation_fingerprint(case)
            mig = ensure_initial_report_layout(case, fingerprint=fp_before)
            if mig.get("migrated"):
                moved = mig.get("moved") or []
                print(
                    f"Migrated {len(moved)} report file(s) → "
                    f"{mig.get('initial_report')}",
                    file=sys.stderr,
                )
        else:
            fp_before = prior_fingerprint(case)

    _check_brief_fences(args, Path(case), refuse=False)
    if persist:
        _route_sigterm(Path(case))  # a Stop during the evidence stage is recorded as one
    intake = _IntakeStatus(Path(case)) if persist else None
    # Whatever ends the process from the scan to its printed report (an
    # error, a stop, a stdout with no reader) settles the record
    # (_IntakeStatus); a record settled inside the block stands.
    with intake or contextlib.nullcontext():
        result = plane_a_scan(
            case,
            persist=persist,
            force_full_hash=bool(getattr(args, "full_hash", False)),
            trigger="cli",
            write_journal=persist,
            no_agent=True,
            analyst_feedback=analyst_q,
            withdraw_context_id=withdraw_id,
            correct_context_id=correct_id,
            progress=intake.progress if intake else None,
            stage=intake.stage if intake else None,
        )
        # The intake record stands for the session that follows; without one,
        # the previous run's record comes back.
        if intake and not (result.get("success") and (result.get("work") or {}).get("pending")
                           and not args.no_agent
                           and not getattr(args, "regenerate_sections", False)
                           and not getattr(args, "assemble_report", False)):
            intake.settle(error="" if result.get("success")
                          else f"rerun scan failed: {result.get('error')}")
        text = format_plane_a_report(result)
        print(text)
        if args.json:
            print(json.dumps(result, indent=2, default=str))

    if not result.get("success"):
        sys.exit(2)

    if args.dry_run:
        print("\n(dry-run: catalog/journal not updated)", file=sys.stderr)
        return

    report_fmt = getattr(args, "report_format", None) or "markdown"

    if getattr(args, "regenerate_sections", False):
        from core.report_projection import assemble_report, regenerate_sections
        gen = regenerate_sections(case, only_stale=True)
        print(json.dumps({"regenerate": gen}, indent=2) if args.json else (
            f"Regenerated sections: {', '.join(gen.get('regenerated') or []) or '(none)'}"
        ))
        if gen.get("errors"):
            for e in gen["errors"]:
                print(f"  error {e.get('section_id')}: {e.get('error')}", file=sys.stderr)
        asm = assemble_report(case, fmt=report_fmt)
        print(f"Assembled ({asm.get('format')}): {asm.get('output_path')} "
              f"({_sections_left(asm)})")
        _finalize_report_snapshots(
            case, result, regen_result=gen,
            trigger="regenerate-sections", fp_before=fp_before,
        )
        return

    if getattr(args, "assemble_report", False):
        from core.report_projection import assemble_report
        asm = assemble_report(case, fmt=report_fmt)
        if args.json:
            print(json.dumps(asm, indent=2))
        else:
            if not asm.get("success"):
                sys.exit(f"atlas rerun --assemble-report failed: {asm.get('error')}")
            print(f"Assembled ({asm.get('format')}): {asm.get('output_path')} "
                  f"({_sections_left(asm, 'stale')})")
        _finalize_report_snapshots(
            case, result, trigger="assemble-report", fp_before=fp_before,
        )
        return

    if args.no_agent:
        _finalize_report_snapshots(
            case, result, trigger="no-agent", fp_before=fp_before,
        )
        return

    # Plane B: the investigator starts whenever the pre-run pass found work
    # for it — evidence added, changed or removed, a question still open, a
    # finding under review, a fact added to or taken out of the brief.
    work = result.get("work") or {}
    if work.get("pending"):
        # The intake record stands for this session; whatever ends the
        # process before the session takes it over settles it (_IntakeStatus).
        with intake or contextlib.nullcontext():
            _require_sudo_preflight(args, Path(case))
            gen = _run_plane_b(args, Path(case), result, report_fmt)
        _finalize_report_snapshots(
            case, result, regen_result=gen,
            trigger="investigate", fp_before=fp_before,
        )
        return

    # Nothing for the investigator: say so, and keep the report current.
    print(
        "\nNothing new since the previous run: no evidence added or changed, "
        "no open question, no finding under review, no change to the brief. "
        "Add a question or a fact to CASE.md, or place evidence under "
        "evidence/, and run again."
    )
    from core.report_projection import (
        load_manifest,
        regenerate_sections,
        assemble_report,
    )
    brief = Path(case) / ".atlas" / "rerun_brief.md"
    if brief.is_file():
        print(f"Rerun brief: {brief}")
    man = load_manifest(case)
    sections = (man.get("sections") or {}) if isinstance(man, dict) else {}
    stale_or_missing = [
        sid for sid, meta in sections.items()
        if (meta or {}).get("status") in ("stale", "missing", "incomplete")
    ]
    gen: dict = {}
    if stale_or_missing or not sections:
        gen = regenerate_sections(case, only_stale=True)
        print(
            f"Regenerated report sections: "
            f"{', '.join(gen.get('regenerated') or []) or '(none)'}"
        )
        if gen.get("errors"):
            for e in gen["errors"]:
                print(f"  error {e.get('section_id')}: {e.get('error')}",
                      file=sys.stderr)
        asm = assemble_report(case, fmt=report_fmt)
        print(
            f"Assembled ({asm.get('format')}): {asm.get('output_path')} "
            f"({_sections_left(asm)})"
        )
    else:
        print("The report is current; use --assemble-report to stitch it anyway.")

    _finalize_report_snapshots(
        case, result, regen_result=gen or None,
        trigger="section-regen", fp_before=fp_before,
    )


def _run_plane_b(
    args, case_dir: Path, plane_a: dict, report_fmt: str,
) -> dict:
    """Start the investigator on what the pre-run pass found: the rerun
    brief, the open questions as the objective, what changed as the reason.
    The session ends the way a run's does (``_run_agent_session``).

    Returns the ``regenerate_sections`` result dict (empty on failure paths).
    """
    from agent.prompts import (
        build_system_prompt,
        initial_rerun_message,
        rerun_objective,
    )
    from core.report_projection import assemble_report, regenerate_sections

    brief_text = plane_a.get("rerun_brief_text") or ""
    if not brief_text:
        bp = case_dir / ".atlas" / "rerun_brief.md"
        if bp.is_file():
            brief_text = bp.read_text(encoding="utf-8")
    work = plane_a.get("work") or {}
    reasons = [str(r) for r in (work.get("reasons") or [])]
    reconcile = plane_a.get("context_reconcile") or {}
    context_added = [str(e.get("text") or "") for e in
                     list(reconcile.get("added") or [])
                     + list(reconcile.get("reactivated") or [])]
    context_withdrawn = [str(e.get("text") or "")
                         for e in (reconcile.get("withdrawn") or [])]

    for name, default in (("model", None), ("quiet", False),
                          ("all_tools", False), ("interactive", False),
                          ("output_dir", None), ("remote", None)):
        if not hasattr(args, name):
            setattr(args, name, default)

    # Every agent session re-inventories the evidence before parsers (hard
    # gate in middleware), a rerun included.
    try:
        from core.evidence_inventory_gate import clear_inventory_stamp
        clear_inventory_stamp(case_dir)
    except Exception:  # noqa: BLE001 - the gate itself still holds
        pass

    print("\nPlane B: starting the investigator"
          + (f" ({'; '.join(reasons)})" if reasons else "") + "…", flush=True)
    agent = _make_agent(args, case_dir, command="rerun")
    system = build_system_prompt(case_dir, interactive=False,
                                 stable_tools=_stable_tool_list(agent))
    _rerun_question = rerun_objective(case_dir, work)
    try:
        from core.execution_log import log as _log
        from core.run_state import record_objective
        record_objective(case_dir, text=_rerun_question, source="rerun",
                         trace_path=_log.trace_path() or "")
    except Exception as exc:  # noqa: BLE001 - the gate falls back to the marker
        print(f"atlas: rerun objective not recorded: {exc!r}", file=sys.stderr)
    user = initial_rerun_message(
        brief_text=brief_text,
        namespace_summary=agent.toolbox.namespace_summary(),
        case_id=plane_a.get("case_id") or case_dir.name,
        question=_rerun_question,
        changes=reasons,
        context_added=context_added,
        context_withdrawn=context_withdrawn,
    )
    from core import paths as _paths
    _paths.register_answer_keys(case_dir)
    _run_agent_session(
        args, case_dir, agent, system, user,
        cleanup=lambda: _teardown_local_mounts(case_dir, agent.ui),
    )

    gen = regenerate_sections(case_dir, only_stale=True)
    print(
        f"Plane B: regenerated sections: "
        f"{', '.join(gen.get('regenerated') or []) or '(none)'}"
    )
    asm = assemble_report(case_dir, fmt=report_fmt)
    print(
        f"Assembled ({asm.get('format')}): {asm.get('output_path')} "
        f"({_sections_left(asm)})"
    )
    return gen


def cmd_explain(args) -> None:
    from core.investigation_cli import explain, format_explain

    case = _resolve_case(args.case)
    if case is None:
        sys.exit("atlas explain: pass --case DIR or run from a case directory")
    result = explain(
        case,
        node_id=getattr(args, "node_id", None),
        section_id=getattr(args, "section", None),
        conflict_id=getattr(args, "conflict", None),
    )
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        print(format_explain(result))
    if not result.get("success"):
        sys.exit(2)


def cmd_timeline(args) -> None:
    from core.investigation_cli import build_timeline, format_timeline

    case = _resolve_case(args.case)
    if case is None:
        sys.exit("atlas timeline: pass --case DIR or run from a case directory")
    source = "master" if getattr(args, "from_master", False) else "claims"
    # --limit bounds what is read from a master timeline and what is printed;
    # 0 means every row.
    limit = getattr(args, "limit", 200)
    limit = None if limit is not None and limit <= 0 else (limit or 200)
    result = build_timeline(case, source=source, limit=limit)
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        print(format_timeline(result, limit=limit or 0))
    if not result.get("success"):
        sys.exit(2)


def cmd_journal(args) -> None:
    from core.run_journal import diff_runs, list_runs, load_milestones, load_run

    case = _resolve_case(args.case)
    if case is None:
        sys.exit("atlas journal: pass --case DIR or run from a case directory")
    action = getattr(args, "journal_action", None) or "list"

    if action == "diff":
        spec = (getattr(args, "diff_spec", None) or "").strip()
        if ".." not in spec:
            sys.exit("atlas journal diff expects RUN_A..RUN_B")
        a, b = [x.strip() for x in spec.split("..", 1)]
        result = diff_runs(case, a, b)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            if not result.get("success"):
                sys.exit(f"atlas journal diff failed: {result.get('error')}")
            _print_journal_diff(result, a=a, b=b)
        sys.exit(0 if result.get("success") else 2)

    if action == "show":
        run_id = getattr(args, "run_id", None)
        if not run_id:
            sys.exit("atlas journal show requires a run id (e.g. run-0003)")
        run = load_run(case, run_id)
        if run is None:
            sys.exit(f"atlas journal: unknown run {run_id!r}")
        if args.json:
            print(json.dumps(run, indent=2, default=str))
        else:
            print(f"{run.get('run_id') or run_id}  finished={run.get('finished_at')}")
            for w in run.get("why_summary") or []:
                print(f"  · {w}")
            entries = run.get("journal") or run.get("entries") or []
            print(f"Journal entries: {len(entries)}")
            for e in entries:
                reason = e.get("reason") or ""
                summary = (e.get("summary") or e.get("what") or e.get("why") or "")[:160]
                print(f"  [{reason}] {summary}")
        return

    if args.json:
        print(json.dumps(
            {"runs": list_runs(case), "milestones": load_milestones(case)},
            indent=2))
        return
    _print_journal_runs(case)


def cmd_case_autofill(args) -> None:
    """Interactive AI autofill for CASE.md's Evidence Links table.

    Deterministic classification (core.case_autofill.build_proposal) covers
    most evidence files for free; only genuinely ambiguous ones go to the
    connected analyst-role LLM, which itself asks the operator rather than
    guessing when unsure. Investigation Requests are never touched beyond
    the standard question when the section is empty.
    """
    from core import case_autofill, providers
    from core.evidence_links import read_case_md

    case = _resolve_case(args.case)
    if case is None:
        sys.exit("atlas autofill: pass --case DIR or run from a case directory")
    _configure_usage(case, "autofill")

    proposal = case_autofill.build_proposal(case)
    _check_brief_fences(args, Path(case), refuse=False)
    rows = list(proposal["rows"])
    unsure = proposal["unsure"]
    add_request = proposal["investigation_requests_empty"]
    prior = proposal["prior_knowledge"]
    env = proposal.get("environment") or []
    for u in proposal.get("environment_unread") or []:
        print(f"Environment row not read: {u['row']} ({u['reason']})")
    if proposal.get("environment_note"):
        print(proposal["environment_note"])

    if not rows and not unsure and not add_request and not prior and not env:
        print("atlas autofill: CASE.md is already up to date — nothing to add.")
        return

    resolved: list[dict] = []
    rewrite: dict | None = None
    client = None
    if unsure or prior:
        from agent.llm import LLMError, LLMHubClient
        client = LLMHubClient(provider=providers.role_name("ATLAS_AGENT_PROVIDER"))
        try:
            _ = client.provider
        except Exception as e:
            sys.exit(f"atlas autofill: {e}")
        if client.key_missing:
            sys.exit("atlas autofill: no API key for the configured analyst "
                     "provider — needed to classify unrecognized evidence "
                     "files and to shape 'What you already know'.")
    if unsure:
        print(f"Asking the connected LLM about {len(unsure)} unrecognized "
              "evidence file(s)...")
        try:
            resolved = case_autofill.ask_llm_about_unsure(unsure, client)
        except LLMError as e:
            sys.exit(f"atlas autofill: LLM call failed: {e}")

        for item in resolved:
            if item["question"] and not args.yes:
                print(f"\n{item['path']}")
                print(f"  AI: {item['question']}")
                print(f"  (suggested: label={item['label']!r} "
                      f"kind={item['kind']!r})")
                answer = _ask("Your answer (blank = accept suggestion, "
                              "'skip' = don't add this row)", "")
                if answer.strip().lower() == "skip":
                    continue
                if answer.strip():
                    item["notes"] = (f"{item['notes']} — {answer.strip()}"
                                     if item["notes"] else answer.strip())
            rows.append({"path": item["path"], "label": item["label"],
                        "kind": item["kind"], "notes": item["notes"]})

    if prior:
        print("Asking the connected LLM to shape 'What you already know'...")
        try:
            rewrite = case_autofill.ask_llm_to_reformat_prior_knowledge(prior, client)
        except LLMError as e:
            sys.exit(f"atlas autofill: LLM call failed: {e}")
        if rewrite is None:
            print("  (no usable rewrite came back — the section stays as written)")
        else:
            print("\nWhat you already know, one bullet per fact:")
            for b in rewrite["knowledge"]:
                print(f"  - {b}")
            for r in rewrite["requests"]:
                print(f"  -> Investigation Request: {r}")
            if rewrite["dropped"]:
                print("  WARNING: the rewrite no longer names "
                      + ", ".join(rewrite["dropped"]) + " — put them back by hand.")
            if not args.yes and not _ask_yn(
                    "Rewrite the section as shown?", not rewrite["dropped"]):
                rewrite = None

    # Environment candidates are facts of the evidence, never the owner's
    # word: each is asked for with "no" as the default, and --yes adds none.
    env_rows: list[dict] = []
    if env:
        print(f"\n{len(env)} Environment candidate(s) from the system baseline:")
        for c in env:
            print(f"  {c['kind']:7} {c['value']:20} {c['basis']}")
            if not args.yes and _ask_yn(f"  Is {c['value']} the owner's? Add it to the Environment table", False):
                env_rows.append({"kind": c["kind"], "value": c["value"], "notes": c["basis"]})
        if args.yes:
            print("  (--yes adds none of them: answer per row without --yes to keep one)")

    print(f"\n{len(rows)} Evidence Links row(s) to add:")
    for r in rows:
        print(f"  {r['label']:20} {r['kind']:10} {r['path']}")
    if add_request:
        print(f"  + standard Investigation Request: {case_autofill.STANDARD_REQUEST!r}")
    for r in env_rows:
        print(f"  + Environment row: {r['kind']} {r['value']}")

    if not args.yes and not _ask_yn("Apply these changes to CASE.md?", True):
        print("atlas autofill: aborted — nothing was written.")
        return

    current_md = read_case_md(case)
    try:
        new_md = current_md
        if rows or add_request:
            new_md = case_autofill.splice_case_md(
                current_md, rows, add_standard_request=add_request)
        new_md = case_autofill.splice_environment(new_md, env_rows)
        if rewrite:
            new_md = case_autofill.splice_prior_knowledge(
                new_md, rewrite["knowledge"], requests=rewrite["requests"])
    except ValueError as e:
        sys.exit(f"atlas autofill: {e}")

    # The proposal (and the model's rewrite of the prior-knowledge section,
    # which replaces that section whole) was made from the brief as it was
    # when this command read it, minutes ago. The shared writer refuses the
    # write when the brief changed since, so a fact or question saved
    # meanwhile is never dropped.
    from core.investigation_tasks import CaseMarkdownConflict, write_case_markdown
    try:
        case_md_path = write_case_markdown(case, new_md, base_version=proposal["version"])
    except CaseMarkdownConflict:
        sys.exit("atlas autofill: CASE.md changed while the rewrite was prepared; "
                 "nothing was written. Run atlas autofill again.")
    print(f"atlas autofill: updated {case_md_path}")


def cmd_status(args) -> None:
    from core.investigation_cli import format_status, investigation_status

    case = _resolve_case(args.case)
    if case is None:
        sys.exit("atlas status: pass --case DIR or run from a case directory")
    result = investigation_status(case)
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        print(format_status(result))
    if not result.get("success"):
        sys.exit(2)


def _doctor_probe(providers) -> None:
    """GET /models on every registered provider and report what came back.

    This is the only network call `doctor` makes, hence --probe rather than
    always-on. It exists because the alternative is discovering a dead pin or an
    unreachable endpoint mid-run: a retired model answers HTTP 410 and aborts
    the run on its first call, and a name that resolves to the wrong host looks
    like a working config until something asks it for a completion.

    It reports status codes, not health. HTTP 200 means the endpoint answered
    and the key was accepted; 401/403 means reachable but not authorised; a
    transport error means it was never reached. The URL is printed so a
    wrong-host DNS answer is visible rather than inferred.
    """
    from core import llmhub
    print("Probe (network, GET /models):")
    probe_names = providers.assigned()
    if not probe_names:
        print("  (no provider configured — nothing to probe)")
        return
    for name in probe_names:
        try:
            provider = providers.resolve(name)
        except providers.UnknownProvider as e:
            print(f"  {name:15}: skipped — {e}")
            continue
        url = provider.models_url()
        try:
            resp, entries = llmhub.get_models(provider.base_url, provider.headers(),
                                              paging=provider.models_paging, timeout=20.0)
        except Exception as e:
            # DNS, TLS, connect timeout, proxy — never reached the service.
            print(f"  {name:15}: UNREACHABLE — {type(e).__name__}: {e}  {url}")
            continue
        detail = ""
        if resp.status_code < 400:
            try:
                resp.json()
                n = len(entries) if isinstance(entries, list) else 0
                detail = f"  models={n}"
                # Surface context_length for the configured model when present.
                try:
                    from core.model_context import (
                        extract_context_tokens,
                        match_model_entry,
                    )
                    want = provider.model or ""
                    if want and isinstance(entries, list):
                        hit = match_model_entry(
                            [e for e in entries if isinstance(e, dict)], want)
                        if hit:
                            tok, field = extract_context_tokens(hit)
                            if tok:
                                detail += f"  {want} context={tok} ({field})"
                except Exception:
                    pass
            except ValueError:
                detail = "  (2xx but body is not JSON)"
        print(f"  {name:15}: HTTP {resp.status_code}{detail}  {url}")


def _doctor_profiles(provider_profiles) -> None:
    """Where the provider profiles come from and the ones that cannot be used."""
    catalog = provider_profiles.load()
    own = sorted(p.id for p in catalog.profiles.values() if p.source != "shipped")
    state = ", ".join(own) if own else ("none" if catalog.user_dir.is_dir() else "folder absent")
    print(f"Provider profiles: {len(catalog.profiles)} usable ({catalog.shipped_dir}); "
          f"user folder {catalog.user_dir}: {state}")
    for pid, error in sorted(catalog.errors.items()):
        print(f"  UNUSABLE {pid}: {error}")
    for why in catalog.ignored.values():
        print(f"  IGNORED {why}")


def _doctor_binding(name: str, provider, provider_profiles, providers) -> str:
    """Which profile a provider binds to and by which rule; a provider on the
    fallback at a host a profile names is told how to bind it (never by host
    on its own)."""
    from urllib.parse import urlsplit
    try:
        profile, rule = provider_profiles.bind(name, provider.base_url)
    except provider_profiles.ProfileError:
        return ""
    line = (f"  profile={provider.profile} ({rule}; {profile.source}: {', '.join(profile.files)})"
            f"  url {providers.url_source(name)}")
    host = urlsplit(provider.base_url).hostname
    match = [p.id for p in provider_profiles.menu()
             if rule.startswith("fallback") and p.base_url and urlsplit(p.base_url).hostname == host]
    if match:
        line += (f"\n  {'':15}  NOTE: {host} is the host of profile {match[0]!r}; set "
                 f"{providers.var(name, 'PRESET')}={match[0]} to use it")
    return line


def _unconfigured_line() -> str:
    """The run-start line naming each configuration a probe reports absent
    (an API key) with the tools it serves; "" when none is. Names only,
    never a value."""
    from tools.tool_capabilities import AVAILABILITY_PROBES, missing_probed
    unset: dict[str, list[str]] = {}
    for tool, what in missing_probed():
        if len(AVAILABILITY_PROBES.get(tool, ())) > 3:   # carries an operator route: configuration
            unset.setdefault(what.removeprefix("no ").removesuffix(" configured"), []).append(tool)
    if not unset:
        return ""
    return ("atlas: not configured — their tools answer 'not configured' when called: "
            + "; ".join(f"{k} ({', '.join(v)})" for k, v in unset.items()))


def _enrichment_key_lines() -> list[str]:
    """One doctor line per variable the keyed look-ups read: set or NOT
    SET, read as the look-ups read it (blank counts as unset)."""
    from tools.enrichment import KEY_VARS, _env
    return [f"Enrichment key   : {var} {'set' if _env(var) else 'NOT SET'}"
            for names in KEY_VARS.values() for var in names]


def cmd_doctor(args) -> None:
    from core import provider_profiles, providers

    def flag(v):  # never print secrets
        return "set" if v else "NOT SET"

    # Implicit providers (the hub): selectable without registering.
    for name in provider_profiles.implicit_ids():
        try:
            implicit = providers.resolve(name)
        except providers.UnknownProvider as e:
            print(f"{name} : UNUSABLE — {e}")
            continue
        print(f"{name} base URL : {implicit.base_url}  ({providers.url_source(name)})")
        print(f"{name} API key  : {flag(implicit.api_key) if implicit.needs_api_key or implicit.api_key else 'not needed'}")
        print(f"{name} model    : {implicit.model}")
    _doctor_profiles(provider_profiles)
    analyst = providers.role_name("ATLAS_AGENT_PROVIDER")
    print(f"Analyst provider : {analyst or '(not configured)'}")
    print(f"Analyst model    : "
          f"{os.environ.get('ATLAS_AGENT_MODEL') or '(provider default)'}")
    for role in ("REASON", "DAIR"):
        backend = os.environ.get(f"{role}_BACKEND") or "(not configured)"
        url = os.environ.get(f"{role}_URL") or ""
        model = os.environ.get(f"{role}_MODEL") or ""
        print(f"{role:6} backend   : {backend}"
              + (f"  url={url}" if url else "")
              + (f"  model={model}" if model else ""))

    # Registered providers, and which role resolves to which. Printed only when
    # something beyond the built-in default is declared, so an installation
    # that registers nothing sees exactly the output it always saw.
    if providers.declared() or providers.assigned():
        print(f"Providers        : {', '.join(providers.names())}")
        for name in providers.names():
            try:
                provider = providers.resolve(name)
            except providers.UnknownProvider as e:
                print(f"  {name:15}: UNUSABLE — {e}")
                continue
            # Only shown when it deviates, so a blank AUTH_PREFIX (bare token
            # instead of "Bearer ") cannot hide in the config.
            auth = ""
            if (provider.auth_header != providers.DEFAULT_AUTH_HEADER
                    or provider.auth_prefix != providers.DEFAULT_AUTH_PREFIX):
                auth = (f"  auth={provider.auth_header}: "
                        f"{provider.auth_prefix!r}+key")
            print(f"  {name:15}: {provider.base_url}  "
                  f"key={flag(provider.api_key) if provider.needs_api_key or provider.api_key else 'not needed (sends no auth header)'}  "
                  f"model={provider.model or '(NOT SET)'}{auth}"
                  f"{_doctor_binding(name, provider, provider_profiles, providers)}")
        for label, env_vars in (("analyst", ("ATLAS_AGENT_PROVIDER",)),
                                ("reviewer", ("ATLAS_REVIEW_PROVIDER",)),
                                ("report", ("ATLAS_REPORT_PROVIDER",
                                            "ATLAS_AGENT_PROVIDER"))):
            print(f"  role {label:10}: {providers.role_name(*env_vars) or '(not configured)'}")
    for entry in providers.malformed():
        print(f"NOTE: ATLAS_PROVIDERS entry {entry!r} is not a usable provider "
              f"name and was ignored.")
    for name, level, allowed in _untaken_levels(providers):
        print(f"NOTE: {name} is pinned to thinking level {level!r}, which its provider profile "
              f"does not list ({', '.join(allowed)}); it is sent as written. Choose one of those "
              "in Settings or with `atlas provider setup`.")
    orphans = _orphan_instance_vars(providers, provider_profiles)
    if orphans:
        print("NOTE: .env holds variables of no declared provider (left by a removal; one may "
              f"hold a key): {', '.join(orphans)}. Delete them.")

    if getattr(args, "probe", False):
        _doctor_probe(providers)

    if os.environ.get("ANTHROPIC_API_KEY"):
        print("NOTE: ANTHROPIC_API_KEY is set but Atlas does not read it: an Anthropic "
              "provider takes its key from its own variable. Configure one with "
              "`atlas provider setup` (see docs/llm.md).")
    if (os.environ.get("REASON_BACKEND") or "").strip() == "claude" or (
            os.environ.get("DAIR_BACKEND") or "").strip() == "claude":
        print("NOTE: REASON_BACKEND/DAIR_BACKEND=claude is no longer supported. "
              "Configure a provider, Anthropic included, with `atlas provider setup`.")

    for line in _enrichment_key_lines():
        print(line)

    from agent.tui import resolve_live_skin
    print(f"LIVE skin        : {resolve_live_skin()}  "
          f"(atlas skin | --skin | ATLAS_LIVE_SKIN)")


def cmd_addon_list(args) -> None:
    from core.plugins import list_addons
    addons = list_addons()
    if not addons:
        print("No addons discovered under plugins/.")
        return
    for a in addons:
        state = "enabled" if a["enabled"] else "disabled"
        compat = "" if a["compatible"] else "  INCOMPATIBLE (min_atlas_version not met)"
        version = f" v{a['version']}" if a["version"] else ""
        print(f"{a['name']:20} {state:9}{version}{compat}")
        if a["description"]:
            print(f"{'':20} {a['description'].strip()}")
    if getattr(args, "json", False):
        import json
        print(json.dumps(addons, indent=2))


def cmd_intel(args) -> None:
    """Supply indicators and threat reports to a case (core.threat_context)."""
    from core import threat_context as tc
    sub = args.intel_cmd
    if sub == "sources":
        from core.intel_readers import readers
        print("Readers: " + ", ".join(sorted(readers())))
        sources = tc.configured_sources()
        if not sources:
            print("No command sources configured (ATLAS_INTEL_SOURCES in .env).")
        for name, s in sources.items():
            print(f"{name:20} format={s['format'] or 'detected'} timeout={s['timeout']}s"
                  + ("" if s["command"] else "  (no command set)"))
        return
    case = _resolve_case(args.case)
    if case is None:
        sys.exit(f"atlas intel {sub}: pass --case DIR or run from a case directory")
    try:
        if sub == "add":
            mapping = dict(kv.split("=", 1) for kv in (args.map or "").split(",") if "=" in kv)
            if args.doc:
                res = tc.add_document(case, args.doc, name=args.name or "", tlp=args.tlp)
            else:
                res = tc.add_file(case, args.file, name=args.name or "", fmt=args.format,
                                  tlp=args.tlp, mapping=mapping or None)
        elif sub == "pull":
            res = tc.pull(case, args.source)
        elif sub == "withdraw":
            if not (args.id or args.source):
                sys.exit("atlas intel withdraw: name rows with --id or a whole source with --source")
            n = tc.withdraw(case, ids=args.id or [], source=args.source or "", reason=args.reason)
            print(f"{n} row(s) withdrawn")
            return
        else:  # list
            data = tc.load(case)
            if args.json:
                print(json.dumps(data, indent=2, ensure_ascii=False))
                return
            shown = [r for r in data["rows"] if args.all or r.get("status") == "active"]
            for r in shown:
                note = r.get("unfit_reason") or r.get("withdrawn_reason") or ""
                print(f"{r['id']}  {r.get('status', ''):9} {r['type']:10} {r['value']}  "
                      f"[{r['source']['name']}]" + (f"  ({note})" if note else ""))
            if not shown:
                print("No active rows." + ("" if args.all else " (--all shows unfit and withdrawn ones)"))
            return
    except tc.IntelError as exc:
        sys.exit(f"atlas intel {sub}: {exc}")
    print(f"{res['source']}: {res['added']} added, {res['updated']} updated, "
          f"{res['unfit']} unfit (format {res['format']})")


_ADDON_INIT_TEMPLATE = '''"""{name} — one-line description of what this addon does."""

from plugins.{name}.plugin import register

__all__ = ["register"]
'''

_ADDON_PLUGIN_TEMPLATE = '''"""{name} — describe what this addon does and why.

See docs/addons.md for the full authoring guide.
"""
from __future__ import annotations

from core.addons import Addon, tool


class {class_name}(Addon):
    name = "{name}"

    @tool()
    def hello(self, name: str) -> dict:
        """Replace with a real tool. Callable as {name}.hello."""
        return {{"greeting": f"Hello {{name}}"}}


def register(mcp) -> None:
    """Entry point for core.plugins.register_plugins()."""
    {class_name}().register(mcp)
'''

_ADDON_MANIFEST_TEMPLATE = """name: {name}
version: "0.1.0"
description: One line describing what this addon does.
author: {author}
min_atlas_version: "1.0.0"
"""


def cmd_addon_create(args) -> None:
    import re
    from agent.prompts import REPO_ROOT

    name = args.name.strip()
    if not re.fullmatch(r"[a-z][a-z0-9_]*", name):
        sys.exit(f"atlas: addon name {name!r} must be lowercase "
                 f"letters/digits/underscore, starting with a letter "
                 f"(matches a Python package name).")

    addon_dir = REPO_ROOT / "plugins" / name
    if addon_dir.exists():
        sys.exit(f"atlas: plugins/{name}/ already exists.")

    class_name = "".join(part.capitalize() for part in name.split("_")) + "Addon"
    addon_dir.mkdir(parents=True)
    (addon_dir / "__init__.py").write_text(
        _ADDON_INIT_TEMPLATE.format(name=name), encoding="utf-8")
    (addon_dir / "plugin.py").write_text(
        _ADDON_PLUGIN_TEMPLATE.format(name=name, class_name=class_name),
        encoding="utf-8")
    (addon_dir / "addon.yaml").write_text(
        _ADDON_MANIFEST_TEMPLATE.format(name=name, author=os.environ.get("USER", "")),
        encoding="utf-8")
    print(f"Created plugins/{name}/ (__init__.py, plugin.py, addon.yaml).")
    print(f"Edit plugins/{name}/plugin.py to add real @tool()/@hook() methods, "
          f"then restart the MCP server — discovery is automatic.")
    print("See docs/addons.md for the full guide.")


# Which env var carries the provider choice for each model surface. reason/dair
# reuse their existing *_BACKEND vars, which already accept a provider name.
# Single source of truth lives in core/llm_setup.py (also used by the
# `provider setup` wizard); imported here under the name this module has
# always used it by.
from core.llm_setup import PROVIDER_ROLE_VARS


def cmd_provider_list(args) -> None:
    from core import providers
    active = {role: providers.role_name(var)
              for role, var in PROVIDER_ROLE_VARS.items()}
    for name in providers.names():
        try:
            provider = providers.resolve(name)
        except providers.UnknownProvider as e:
            print(f"{name:15} UNUSABLE — {e}")
            continue
        roles = [r for r, n in active.items() if n == name]
        print(f"{name:15} {provider.base_url}")
        print(f"{'':15} key={'set' if provider.api_key else 'NOT SET' if provider.needs_api_key else 'not needed'}  "
              f"model={provider.model or '(NOT SET)'}  "
              f"roles={','.join(roles) if roles else '-'}")
        from agent.llm import resolve_api_compat
        profile = resolve_api_compat(name, provider.model)
        print(f"{'':15} thinking={providers.thinking_level(name) or 'auto'}  "
              f"observed={'yes' if profile.reasoning_observed else 'not yet'}")
    for entry in providers.malformed():
        print(f"NOTE: ATLAS_PROVIDERS entry {entry!r} is unusable and was ignored.")


def cmd_provider_test(args) -> None:
    """Three short calls against a registered provider: reachability, tool
    calling, thinking. The same check the dashboard's Test connection runs."""
    from core import llm_setup as ls, providers
    try:
        provider = providers.resolve(args.name)
    except providers.UnknownProvider as e:
        sys.exit(f"atlas: {e}")
    model = getattr(args, "model", "") or provider.model
    # Before any request: the profile it speaks with (an unusable one has
    # already stopped resolve() with the reason).
    from core import provider_profiles
    bound = provider_profiles.get(provider.profile)
    print(f"{provider.name}: {provider.base_url} ({providers.url_source(provider.name)})  "
          f"model={model or '(NOT SET)'}  profile={provider.profile} ({bound.source}: "
          f"{', '.join(bound.files)})  dialect={provider.api}")
    caps = ls.probe_capabilities(
        provider.base_url, provider.api_key, model,
        auth_header=provider.auth_header, auth_prefix=provider.auth_prefix,
        provider_name=provider.name)
    yes_no = lambda v: "unknown" if v is None else ("yes" if v else "no")  # noqa: E731
    print(f"  models listed : {yes_no(caps.reachable)}"
          + (f" ({len(caps.models)})" if caps.models else ""))
    print(f"  answered      : {yes_no(caps.answered)}")
    print(f"  tool calling  : {yes_no(caps.tool_calling)}")
    try:
        from agent.llm import resolve_api_compat
        _learned_tools = resolve_api_compat(provider.name, model).max_tools
    except Exception:  # noqa: BLE001 - informational only
        _learned_tools = None
    if _learned_tools:
        print(f"  tool schemas  : runs pack under {_learned_tools}, learned from a run "
              f"(delete the entry in ~/.atlas/llm_api_compat.json or set "
              f"ATLAS_AGENT_MAX_OPENAI_TOOLS to change it)")
    print(f"  thinking      : {'observed in ' + caps.thinking_field if caps.thinking_field else ('observed' if caps.thinking_observed else 'not observed')}")
    if caps.thinking_observed:
        print(f"  level control : {yes_no(caps.control_accepted)}"
              + (f" (accepts {', '.join(caps.accepted_values)})" if caps.accepted_values else ""))
    print(f"  limit param   : {caps.limit_param}" + ("  (explicit cap needed)" if caps.cap_needed else ""))
    print(f"  roles allowed : {', '.join(caps.roles_allowed()) or '-'}")
    if caps.error:
        print(f"  error         : {caps.error}")
    if not caps.ok:
        sys.exit(1)


def _profile_copy(text: str, schema_uri: str) -> str:
    """A shipped profile's text for the user folder: the #:schema line points
    at the shipped schema (none lies beside the copy), and an implicit
    profile's [env] table and implicit line, which a user file may not set,
    are left out with the comments that explain them."""
    out: list[str] = []
    in_env = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and not stripped.startswith("#"):
            in_env = stripped == "[env]"
            if in_env:
                while out and out[-1].lstrip().startswith("#"):
                    out.pop()
                continue
        if in_env:
            continue
        if stripped.startswith("implicit") and stripped.split("=", 1)[0].strip() == "implicit":
            while out and out[-1].lstrip().startswith("#"):
                out.pop()
            continue
        out.append(line)
    if out and out[0].startswith("#:schema"):
        out[0] = f"#:schema {schema_uri}"
    head = ("# Your copy of a shipped profile. Delete every line you do not change: those, and\n"
            "# later fixes to them, then come from the shipped file. Keep schema and id.")
    out.insert(1 if out and out[0].startswith("#:schema") else 0, head)
    return "\n".join(out).rstrip("\n") + "\n"


def cmd_provider_profile_init(args) -> None:
    """Copy a shipped provider profile, with its comments, into the folder of
    your own profiles, ready to edit."""
    from core import provider_profiles as pp
    pid = (args.id or "").strip().casefold()
    shipped = sorted(p.stem for p in pp.SHIPPED_DIR.glob("*.toml"))
    if pid not in shipped:
        sys.exit(f"atlas: no shipped provider profile {args.id!r}; shipped: {', '.join(shipped)}.")
    if pid == pp.FALLBACK:
        sys.exit(f"atlas: the {pp.FALLBACK} profile cannot be changed by a file. For a gateway that "
                 "needs another auth header, use the Auth fields (Settings, or `atlas provider "
                 "setup`), or write a profile with a new id (docs/llm.md, Provider profiles).")
    folder = pp.user_dir()
    dest = folder / f"{pid}.toml"
    text = _profile_copy((pp.SHIPPED_DIR / f"{pid}.toml").read_text(encoding="utf-8"),
                         (pp.SHIPPED_DIR / "schema.json").resolve().as_uri())
    folder.mkdir(parents=True, exist_ok=True)
    try:
        with open(dest, "w" if args.force else "x", encoding="utf-8") as fh:
            fh.write(text)
    except FileExistsError:
        sys.exit(f"atlas: {dest} exists; edit it, or pass --force to replace it with the shipped text.")
    catalog = pp.load(reload=True)
    print(f"Wrote {dest}.")
    if pid in catalog.errors:
        print(f"WARNING: it does not load: {catalog.errors[pid]}")
    print("Delete the lines you do not change; `atlas doctor` shows whether your profiles load.")


def cmd_provider_profile_path(args) -> None:
    """Where Atlas reads provider profiles from."""
    from core import provider_profiles as pp
    folder = pp.user_dir()
    source = pp.DIR_ENV if os.environ.get(pp.DIR_ENV) else "default"
    state = "exists" if folder.is_dir() else "not created yet"
    print(f"Your profiles    : {folder}  ({source}; {state})")
    print(f"Shipped profiles : {pp.SHIPPED_DIR}")
    print(f"Schema           : {pp.SHIPPED_DIR / 'schema.json'}")


def cmd_provider_use(args) -> None:
    """Point one or all model surfaces at a registered provider, by editing .env.

    Refuses rather than writing a configuration that cannot work. Switching the
    provider is the one change that breaks *every* subsequent call at once, so
    the checks that would otherwise fail on the first model request happen here,
    before the config is touched.
    """
    from agent.prompts import REPO_ROOT
    from core import envfile, provider_profiles, providers
    from core import llm_setup as ls
    name = args.name
    try:
        provider = providers.resolve(name)
    except providers.UnknownProvider as e:
        sys.exit(f"atlas: {e}")

    model_var = providers.var(provider.name, "MODEL")
    key_var = providers.var(provider.name, "API_KEY")

    updates: dict[str, str] = {}
    model = (args.model or "").strip()
    if model and (err := ls.field_error("model", model)):
        sys.exit(f"atlas: {err} Nothing was changed.")
    if model:
        updates[model_var] = model
    else:
        model = provider.model
        if not model:
            sys.exit(f"atlas: provider {name!r} has no model configured. Pass "
                     f"--model ID, or set {model_var}. A named provider never "
                     f"inherits LLMHUB_MODEL — see core/providers.py.")
    if provider.key_missing:
        sys.exit(f"atlas: provider {name!r} has no API key. Set {key_var} — "
                 f"`bin/atlas-secret set {key_var}`, or `--env` on hosts with "
                 f"no keyring.")

    from core.llm_setup import ROLES_CHOSEN_ON_PURPOSE
    roles = ([r for r in PROVIDER_ROLE_VARS if r not in ROLES_CHOSEN_ON_PURPOSE]
             if args.role == "all" else [args.role])
    for role in roles:
        updates[PROVIDER_ROLE_VARS[role]] = name

    if not args.no_probe:
        from core import llmhub
        url = provider.models_url()  # the model id plays no part in this URL
        try:
            resp, entries = llmhub.get_models(provider.base_url, provider.headers(),
                                              paging=provider.models_paging, timeout=20.0)
        except Exception as e:
            sys.exit(f"atlas: {name!r} is not reachable from this host — "
                     f"{type(e).__name__}: {e}\n  {url}\n"
                     f"Nothing was changed. Re-run with --no-probe to configure "
                     f"it anyway (every model call will fail until the path "
                     f"opens).")
        if resp.status_code >= 400:
            sys.exit(f"atlas: {name!r} answered HTTP {resp.status_code} at {url}\n"
                     f"  {resp.text[:300]}\n"
                     f"Nothing was changed. A 401/403 means the key is not "
                     f"accepted; --no-probe skips this check.")
        available = [m for m in entries or [] if isinstance(m, dict) and m.get("id")]
        if available:
            # The one alias rule the dashboard and the context probe use.
            from core.model_context import listed_model
            stored = listed_model(available, model)
            if stored is None:
                sys.exit(f"atlas: {model!r} is not in {name!r}'s catalogue "
                         f"({len(available)} models). Nothing was changed.\n"
                         f"  Pick one with: atlas models --provider {name}")
            if stored != model and model_var in updates:
                updates[model_var] = stored      # the catalogue's own spelling

    env_path = envfile.resolve(REPO_ROOT)
    print(f"{'Would write' if args.dry_run else 'Writing'} to {env_path}:")
    for key, value in updates.items():
        print(f"  {key}={value}")
    if args.dry_run:
        print("--dry-run: nothing written.")
        return
    if not env_path.is_file():
        sys.exit(f"atlas: no .env at {env_path} — create it first "
                 f"(cp .env.example .env).")
    try:
        envfile.set_values(env_path, updates)
    except ValueError as e:
        sys.exit(f"atlas: {e}")
    print(f"Done. Verify with: bin/atlas doctor")
    fallback = next(iter(provider_profiles.implicit_ids()), "")
    if fallback and fallback != name:
        print(f"Roll back with:   bin/atlas provider use {fallback}"
              + ("" if args.role == "all" else f" --role {args.role}"))


def _untaken_levels(providers) -> list[tuple[str, str, tuple[str, ...]]]:
    """(name, pinned level, levels its profile takes) for each usable
    provider pinned to a level its bound profile does not list for its
    model: a setting written before the save checked it."""
    from core import provider_profiles
    out = []
    for name in providers.names():
        level = providers.thinking_level(name)
        if not level:
            continue
        try:
            provider = providers.resolve(name)
            allowed = providers.selectable_levels(provider_profiles.get(provider.profile), provider.model)
        except (providers.UnknownProvider, provider_profiles.ProfileError):
            continue   # an unusable provider is reported with its reason above
        if level not in allowed:
            out.append((name, level, allowed))
    return out


def _orphan_instance_vars(providers, provider_profiles) -> list[str]:
    """Names (never values) of ATLAS_PROVIDER_<STEM>_<SUFFIX> variables in the
    env file whose stem no declared provider has: what a provider removal
    before every instance variable was deleted with it left behind. A name
    that splits more than one way is an orphan only when no split names a
    declared provider."""
    from agent.prompts import REPO_ROOT
    from core import envfile
    path = envfile.resolve(REPO_ROOT)
    if not path.is_file():
        return []
    stems = {provider_profiles.instance_stem(n) for n in providers.declared()}
    out = []
    for key in envfile.read_values(path):
        if not key.startswith("ATLAS_PROVIDER_"):
            continue
        rest = key[len("ATLAS_PROVIDER_"):]
        splits = [rest[:-len(s) - 1] for s in providers.INSTANCE_SUFFIXES
                  if rest.endswith("_" + s) and len(rest) > len(s) + 1]
        if splits and not any(stem in stems for stem in splits):
            out.append(key)
    return sorted(out)


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        raw = input(f"  {prompt}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        sys.exit("\natlas: aborted — nothing was written.")
    return raw or default


def _ask_secret(prompt: str) -> str:
    import getpass
    try:
        return getpass.getpass(f"  {prompt} (input hidden): ").strip()
    except (EOFError, KeyboardInterrupt):
        sys.exit("\natlas: aborted — nothing was written.")


def _ask_yn(prompt: str, default_yes: bool = True) -> bool:
    suffix = "[Y/n]" if default_yes else "[y/N]"
    try:
        raw = input(f"  {prompt} {suffix} ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        sys.exit("\natlas: aborted — nothing was written.")
    if not raw:
        return default_yes
    return raw in ("y", "yes")


def cmd_provider_setup(args) -> None:
    """Interactive wizard: register an LLM provider and point roles at it.

    A thin interactive shell around core.llm_setup — every actual decision
    (presets, registration, probing, role assignment) lives there so a
    future browser dashboard can drive the identical logic from HTTP
    handlers instead of terminal prompts. This function only collects input
    and prints; it computes nothing itself beyond argv parsing.
    """
    from agent.prompts import REPO_ROOT
    from core import envfile, provider_profiles, providers
    from core import llm_setup as ls

    print("Atlas LLM provider setup")
    print("=========================")
    print()
    print("Which backend are you connecting to?")
    menu = ls.presets()
    for i, p in enumerate(menu, 1):
        print(f"  {i}. {p.label}")
        print(f"     {p.description}")
    print()
    chosen = None
    while chosen is None:
        raw = _ask(f"Choice [1-{len(menu)}]", "")
        if raw.isdigit() and 1 <= int(raw) <= len(menu):
            chosen = menu[int(raw) - 1]
        else:
            print("  Please enter a number from the list (no default).")
    print()
    if chosen.notes:
        print(f"  {chosen.notes}")
        print()

    if chosen.implicit:
        name = chosen.id
    else:
        name = ""
        while True:
            name = _ask("Provider name (used in ATLAS_PROVIDERS and env "
                        "var names)", chosen.id)
            err = ls.validate_name(name)
            if err is None:
                break
            print(f"  {err}")

    base_url = _ask("Base URL", chosen.base_url)
    model_prompt = "Model id"
    if chosen.default_model:
        model_prompt += f" (blank = {chosen.default_model!r})"
    model = _ask(model_prompt, chosen.default_model)
    if ls.is_identity_model_id(model):
        sys.exit(
            f"atlas: model {model!r} looks like a dashboard role or username, "
            f"not a catalogue id. Nothing was written.")

    # Only Other takes the key's header from here: every other profile
    # brings its own. Blank keeps Authorization: Bearer <key>.
    auth_header, auth_prefix = "", None
    if chosen.id == provider_profiles.FALLBACK:
        header = _ask("Auth header, the header the key goes in", "Authorization")
        default_word = "Bearer" if header.lower() == "authorization" else "-"
        word = _ask("Auth prefix, the word before the key ('-' for none)", default_word)
        prefix = "" if word == "-" else word + " "
        if header.lower() == "authorization" and not prefix:
            print("  NOTE: a bare key in Authorization needs a provider profile file "
                  "(docs/llm.md, Provider profiles); Bearer is kept.")
        elif header.lower() != "authorization" or prefix != "Bearer ":
            auth_header, auth_prefix = header, prefix or None

    api_key = ""
    if chosen.needs_api_key:
        api_key = _ask_secret("API key")
    elif _ask_yn("This preset usually needs no API key — set one anyway?",
                default_yes=False):
        api_key = _ask_secret("API key")
    # Checked before anything is written: the key goes into .env or the
    # keyring as one line, which a control or line-break character breaks.
    if api_key and (why := envfile.unsafe_value(api_key)):
        sys.exit(f"atlas: the API key cannot be saved: {why}. Nothing was written.")

    if _ask_yn("Test this connection now (GET /models)?", default_yes=True):
        result = ls.probe(base_url, api_key, auth_header=auth_header,
                          auth_prefix=auth_prefix, profile_id=chosen.id)
        if result.ok:
            print(f"  OK — HTTP {result.status}, {len(result.models)} "
                  f"models at {result.url}")
            if model and result.models and model not in result.models:
                print(f"  NOTE: {model!r} is not in that catalogue — "
                      f"double check the model id.")
        else:
            print(f"  FAILED — {result.error}  ({result.url})")
            if not _ask_yn("Save this configuration anyway?",
                           default_yes=False):
                sys.exit("atlas: aborted — nothing was written.")

    print()
    print("Which roles should use this provider? (analyst = investigation "
          "driver, reviewer = adversarial review, report = final synthesis, "
          "reason = reason.* tools, dair = phase director, vision = picture "
          "descriptions, only for a model that takes images)")
    if _ask_yn("All of them but vision (recommended for a single-backend setup)?",
              default_yes=True):
        roles = tuple(r for r in ls.PROVIDER_ROLE_VARS if r not in ls.ROLES_CHOSEN_ON_PURPOSE)
    else:
        roles = tuple(r for r in ls.PROVIDER_ROLE_VARS
                      if _ask_yn(f"  {r}?", default_yes=False))

    levels = ls.levels_for(chosen.id, model, name)
    thinking = _ask(f"Thinking level for this provider ({'/'.join(levels)}; "
                    "auto lets Atlas learn one from a starved reply)", "auto")
    if thinking.strip().lower() not in levels:
        sys.exit(f"atlas: {thinking!r} is not a thinking level {chosen.label} takes "
                 f"({', '.join(levels)}). Nothing was written.")

    key_var = ls.key_env_var(name)
    store_in_keyring = False
    if api_key:
        import shutil as _shutil
        if _shutil.which("secret-tool"):
            store_in_keyring = _ask_yn(
                f"Store {key_var} in the OS keyring (recommended over "
                f"plaintext .env)?", default_yes=True)

    try:
        choice = ls.SetupChoice(preset_id=chosen.id, name=name,
                                base_url=base_url, model=model, roles=roles,
                                thinking=thinking.strip().lower(),
                                auth_header=auth_header, auth_prefix=auth_prefix)
        updates = ls.register_provider_updates(choice)
    except ValueError as e:
        sys.exit(f"atlas: {e}")
    updates.update(ls.declared_providers_update(providers.declared(), name))
    updates.update(ls.role_updates(name, roles))

    env_path = envfile.resolve(REPO_ROOT)
    if not env_path.is_file():
        sys.exit(f"atlas: no .env at {env_path} — create it first "
                 f"(cp .env.example .env).")

    print()
    print(f"Writing to {env_path}:")
    for k, v in updates.items():
        print(f"  {k}={v}")
    if api_key:
        dest = "the OS keyring" if store_in_keyring else str(env_path)
        print(f"  {key_var}=<hidden> → {dest}")

    try:
        envfile.set_values(env_path, updates)
    except ValueError as e:
        sys.exit(f"atlas: {e}")

    if api_key:
        wrote_to_keyring = False
        if store_in_keyring:
            import subprocess
            secret_script = str(Path(REPO_ROOT) / "bin" / "atlas-secret")
            proc = subprocess.run(
                [secret_script, "set", key_var],
                input=api_key + "\n", text=True, capture_output=True)
            if proc.returncode == 0:
                wrote_to_keyring = True
            else:
                print(f"  Keyring write failed ({proc.stderr.strip() or 'no Secret Service'})"
                      f" — writing {key_var} to .env instead")
        if not wrote_to_keyring:
            envfile.set_values(env_path, {key_var: api_key})

    print()
    print("Done. Verify with: bin/atlas doctor")
    print(f"Change roles later with: bin/atlas provider use {name} --role <role>")


def cmd_share_status(args) -> None:
    from core import smb_share
    st = smb_share.status()
    if not st["installed"]:
        print("SMB share: samba not installed"
              + (f" ({st['error']})" if st.get("error") else ""))
        print("  Install it via install.sh's network-share option, or:"
              " sudo apt-get install samba && bin/atlas-sudoers")
        return
    print(f"SMB share: {'enabled' if st['enabled'] else 'disabled'}"
          f"  (smbd {'running' if st['service_active'] else 'not running'})")
    if st["enabled"]:
        print(f"  share:    \\\\<this host>\\{st['share_name']}")
        print(f"  path:     {st['share_path']}")
        print(f"  user:     {st['share_user']}"
              f"  (Samba password {'set' if st['password_set'] else 'NOT SET — run: bin/atlas share passwd'})")
        # testparm reads the configuration, not the running daemon.
        encryption = st.get("encryption") or ""
        if encryption == "required":
            print("  configured encryption: required"
                  f"  (min protocol {st.get('min_protocol') or 'could not be read'})")
        elif encryption:
            print(f"  configured encryption: {encryption}"
                  "  WARNING: not 'required' — rerun: bin/atlas share enable")
        else:
            print("  configured encryption: could not be read — rerun: bin/atlas share enable")


def cmd_share_enable(args) -> None:
    from core import smb_share
    try:
        st = smb_share.enable()
    except smb_share.ShareError as e:
        sys.exit(f"atlas: {e}")
    print(f"Share enabled: \\\\<this host>\\{st['share_name']} -> {st['share_path']}")
    if not st["password_set"]:
        print("No Samba password set yet for this share — run: bin/atlas share passwd")


def cmd_share_disable(args) -> None:
    from core import smb_share
    try:
        smb_share.disable()
    except smb_share.ShareError as e:
        sys.exit(f"atlas: {e}")
    print("Share disabled.")


def cmd_share_passwd(args) -> None:
    from core import smb_share
    password = _ask_secret("New Samba share password")
    if not password:
        sys.exit("atlas: aborted — nothing was written.")
    confirm = _ask_secret("Confirm")
    if password != confirm:
        sys.exit("atlas: passwords did not match — nothing was written.")
    try:
        smb_share.set_password(password)
    except smb_share.ShareError as e:
        sys.exit(f"atlas: {e}")
    print("Samba share password set.")


def _refuse_frozen_pack(target: Path, case_dir: Path, remedy: str) -> None:
    """Exit when ``target`` lies in a frozen report pack of the case, at any
    depth and through any link (``reports/latest``): a pack is the record of
    what one run delivered, and no writer adds to it or replaces a file of it."""
    from core.report_snapshots import is_snapshot_path
    real = Path(os.path.realpath(target))
    pack = next((p.parent for p in (real, *real.parents)
                 if is_snapshot_path(p, case_dir)), None)
    if pack is not None:
        sys.exit(f"atlas: {target} is inside the frozen report snapshot "
                 f"reports/{pack.name}; a snapshot is never written to. {remedy}")


def cmd_report(args) -> None:
    case_dir = _resolve_case(args.case)
    if case_dir is None:
        sys.exit("atlas: not inside a case directory — pass --case DIR.")
    if args.format in ("navigator", "stix"):
        # Machine-readable exports derive from the trace, not the report md.
        from tools.export_tools import write_iocs, write_navigator
        traces = sorted((case_dir / "analysis").glob("*_trace.json"),
                        key=lambda p: p.stat().st_mtime)
        if not traces:
            sys.exit(f"atlas: no *_trace.json under {case_dir}/analysis/ — "
                     "run an investigation first.")
        with open(traces[-1], encoding="utf-8") as f:
            data = json.load(f)
        case_id = data.get("case_id") or case_dir.name
        from core.claim_graph import asserted_finding_entries
        findings = asserted_finding_entries(
            [e for e in data.get("entries", []) if e.get("type") == "finding"],
            str(case_dir))
        out_dir = str(Path(args.output).expanduser()) if args.output \
            else str(case_dir / "exports")
        _refuse_frozen_pack(Path(out_dir, "export"), case_dir,
                            "Pass --output with a directory outside reports/, or "
                            "leave it out for the case's exports/.")
        if args.format == "navigator":
            r = write_navigator(case_id, findings, out_dir)
            if not r.get("success"):
                sys.exit(f"atlas: {r.get('error')}")
            print(f"atlas: wrote {r['path']} ({r['techniques']} techniques)")
        else:
            r = write_iocs(case_id, findings, out_dir, fmt="all", case_dir=str(case_dir))
            print(f"atlas: wrote {r['stix_path']} and {r['csv_path']} "
                  f"({r['ioc_count']} IOCs)")
        return
    # The report the Report view shows (one rule: core.report_snapshots
    # .default_report) — never a review, a note or a host section written
    # after it.
    from core.report_snapshots import default_report
    report = default_report(case_dir)
    if report is None:
        # Cases from versions that wrote the report into analysis/.
        legacy = sorted((case_dir / "analysis").glob("*_report.md"),
                        key=lambda p: p.stat().st_mtime)
        report = legacy[-1] if legacy else None
    if report is None:
        sys.exit(f"atlas: no report (*.md) found under {case_dir}/reports/ "
                 "or analysis/ — run an investigation first.")
    text = report.read_text(encoding="utf-8")
    if args.format == "term":
        from agent.tui import UI
        ui = UI()
        ui.info(f"report: {report}")
        ui.markdown(text)
        return
    # Where the render goes is settled here, before anything is rendered:
    # --output, else beside the report. The report can be a file of a frozen
    # pack (default_report falls back to the newest pack when reports/ holds
    # no report), so "beside the report" is checked like any --output.
    suffix = "." + args.format  # md, html or pdf
    out = Path(args.output).expanduser() if args.output else report.with_suffix(suffix)
    if not args.output and out == report:
        print(text, end="")
        return
    # The example sits outside reports/: a render written into the reports/
    # root counts as a deliverable there and is frozen into the next pack.
    _refuse_frozen_pack(out, case_dir,
                        f"To render {report.name}, pass --output with a file outside "
                        f"reports/, for example --output /tmp/{report.stem}{suffix}")
    if args.format == "pdf":
        from core.report_pdf import render_pdf
        try:
            data = render_pdf(text, title=report.stem,
                              case_id=os.path.basename(case_dir))
        except RuntimeError as exc:
            sys.exit(f"atlas: {exc}")
        out.write_bytes(data)
    elif args.format == "html":
        from agent.report import render_html
        out.write_text(render_html(text, title=report.stem), encoding="utf-8")
    else:
        out.write_text(text, encoding="utf-8")
    print(f"atlas: wrote {out}")


def cmd_write_report(args) -> None:
    """Write the report a stopped run owes, from the case directory alone.

    cmd_report only finds and renders a report that exists; this one produces
    it. It needs nothing from the run's process, which is what makes it the
    way back after a run was killed outright.
    """
    case_dir = _resolve_case(args.case)
    if case_dir is None:
        sys.exit("atlas: not inside a case directory — pass --case DIR.")
    from core.report_exit import write_exit_report
    res = write_exit_report(case_dir, "manual", allow_llm=not args.no_llm,
                            force=args.force)
    if res.get("refreshed"):
        return  # the stale projected report was projected again in place (said on stderr)
    if not res.get("written"):
        sys.exit("atlas: this case already has an official report — "
                 "pass --force to write the assembled one anyway.")
    print(f"atlas: wrote {res['path']} from {res['findings']} finding(s) "
          f"({res['source']})")
    if res.get("upgrade_error"):
        print(f"atlas: the narrative sections were not written: "
              f"{res['upgrade_error']}", file=sys.stderr)


def cmd_verify_trace(args) -> None:
    """Recompute the hash chain of a case's trace.jsonl mirror."""
    from core.execution_log import verify_trace_chain
    target = Path(args.path).expanduser() if args.path else None
    if target is None or target.is_dir():
        case_dir = (target if target and target.is_dir()
                    else _resolve_case(args.case))
        if case_dir is None:
            sys.exit("atlas: not inside a case directory — pass a "
                     "trace.jsonl path or --case DIR.")
        candidates = sorted((case_dir / "analysis").glob("*_trace.jsonl"))
        if not candidates:
            sys.exit(f"atlas: no *_trace.jsonl mirror under "
                     f"{case_dir}/analysis/ — mirrors are written from the "
                     "first flush of a run on this Atlas version.")
        target = candidates[-1]
    result = verify_trace_chain(str(target))
    if result.get("ok"):
        print(f"atlas: chain OK — {result['entries']} journaled entries "
              f"verified ({target})")
        return
    sys.exit(f"atlas: CHAIN BROKEN at line {result.get('line')}: "
             f"{result.get('error')} ({target})")


def cmd_serve(args) -> None:
    import server
    server.mcp.run(transport="stdio")


def cmd_publish(args) -> None:
    from core.brain.publish import main as publish_main
    argv = ["--remote", args.remote, "--branch", args.branch]
    if args.push:
        argv.append("--push")
    raise SystemExit(publish_main(argv))


def cmd_brain_new(args) -> None:
    from core.brain.notes import NoteError, new_note
    tags = [t.strip() for t in (args.tags or "").split(",") if t.strip()]
    try:
        path = new_note(args.type, args.title, tags=tags, force=args.force,
                        client=getattr(args, "client", ""))
    except NoteError as e:
        sys.exit(f"atlas: {e}")
    print(path)


def cmd_brain_search(args) -> None:
    from core.brain.search import main as search_main
    argv = [args.query, "--limit", str(args.limit)]
    for t in args.types or []:
        argv += ["--type", t]
    if args.include_confidential:
        argv.append("--include-confidential")
    raise SystemExit(search_main(argv))


def cmd_brain_reindex(args) -> None:
    from core.brain.indexes import main as reindex_main
    argv = ["--verbose"] if args.verbose else []
    if args.include_confidential:
        argv.append("--include-confidential")
    raise SystemExit(reindex_main(argv))


def cmd_brain_stats(args) -> None:
    from core.brain.stats import main as stats_main
    raise SystemExit(stats_main([]))


def cmd_brain_report(args) -> None:
    from core.brain.report import main as report_main
    argv = []
    if args.period:
        argv += ["--period", args.period]
    if args.since:
        argv += ["--since", args.since]
    raise SystemExit(report_main(argv))


def cmd_brain_review(args) -> None:
    from core.brain.review_candidates import main as review_main
    argv = []
    if args.type:
        argv += ["--type", args.type]
    if args.risk:
        argv.append("--risk")
    raise SystemExit(review_main(argv))


def cmd_brain_approve(args) -> None:
    from core.brain.approve import main as approve_main
    argv = [args.candidate]
    if args.yes:
        argv.append("--yes")
    if getattr(args, "show_redacted", False):
        argv.append("--show-redacted")
    raise SystemExit(approve_main(argv))


def cmd_brain_reject(args) -> None:
    from core.brain.reject import main as reject_main
    argv = [args.candidate, "--reason", args.reason]
    if args.yes:
        argv.append("--yes")
    raise SystemExit(reject_main(argv))


def cmd_brain_sync(args) -> None:
    """Fast-forward this clone to receive brain growth merged into the canonical
    branch. Explicit by design — never runs mid-investigation."""
    import subprocess
    from core.brain import store
    repo = store.REPO_ROOT
    print(f"atlas: syncing brain from {args.remote}/{args.branch} "
          "(git pull --ff-only)…")
    try:
        r = subprocess.run(
            ["git", "pull", "--ff-only", args.remote, args.branch],
            cwd=str(repo), text=True, capture_output=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        sys.exit(f"atlas: brain sync failed: {e}")
    if r.stdout.strip():
        print(r.stdout.strip())
    if r.returncode != 0:
        if r.stderr.strip():
            sys.stderr.write(r.stderr)
        sys.exit(
            "atlas: brain sync could not fast-forward — you likely have local "
            "commits or a dirty tree. Commit/stash your work or resolve with git.")
    print("atlas: brain up to date.")


def cmd_brain_capture(args) -> None:
    """Manual staged memory capture from an already-finished case run."""
    from core.brain.capture import capture_case, CaptureError
    case_dir = _resolve_case(args.case)
    if case_dir is None:
        sys.exit("atlas: not inside a case directory — pass --case DIR.")
    try:
        summary = capture_case(case_dir, command="capture")
    except CaptureError as e:
        sys.exit(f"atlas: {e}")
    print(f"atlas: staged {summary['candidates']} memory candidate(s); "
          f"run summary: {summary['run_summary']}")


def cmd_brain_learn(args) -> None:
    """Synchronous investigation-wide Brain learning (quality-first)."""
    from core.brain.learn import LearnError, learn_from_investigation
    case_dir = _resolve_case(args.case)
    if case_dir is None:
        sys.exit("atlas: not inside a case directory — pass --case DIR.")
    try:
        result = learn_from_investigation(
            case_dir,
            case_id=getattr(args, "case_id", "") or "",
            question=getattr(args, "question", "") or "",
            command="learn",
            skip_llm=bool(getattr(args, "digest_only", False)))
    except LearnError as e:
        sys.exit(f"atlas: {e}")
    except Exception as e:
        sys.exit(f"atlas brain learn failed: {e}")
    dropped = result.get("dropped") or {}
    drop_s = f"; dropped={dropped}" if dropped else ""
    print(f"atlas: brain learn {result.get('status')} — "
          f"{result.get('candidates', 0)} candidate(s) staged{drop_s}")
    print(f"atlas: status → {case_dir / '.atlas' / 'brain_learn.json'}")


def cmd_brain_globe(args) -> None:
    from core.brain.globe import main as globe_main
    argv = []
    if args.case_id:
        argv += ["--case", args.case_id]
    if args.topic:
        argv += ["--topic", args.topic]
    if args.mode:
        argv += ["--mode", args.mode]
    raise SystemExit(globe_main(argv))


# ── `atlas guide` — in-terminal orientation ────────────────────────────────
# Ordered topics. `atlas guide` prints them all; `atlas guide <topic>` prints one.
_GUIDE: dict[str, tuple[str, str]] = {
    "overview": ("What Atlas is", """
Atlas is an autonomous DFIR analyst. You point it at a case (a directory holding
evidence), ask a question, and it drives real forensic tools — Volatility, The
Sleuth Kit, plaso, EZ Tools, YARA and many more — to investigate. It records
tiered findings that cite the exact tool call behind each claim, then writes a
final report.

Two things make it more than a tool-runner:
  - A critic loop: an adversarial `reason.*` role hypothesis-tests and
    confidence-scores findings, and a `dair.*` role directs the phases.
  - A second brain: durable, cross-case knowledge injected into new runs and
    grown over time (see `atlas guide brain`).

Mental model:  evidence -> traced tool calls -> tiered findings -> report,
with the brain feeding prior lessons in and capturing new ones out."""),

    "workflow": ("How a run works", """
Lifecycle of `atlas run` / `atlas train`:
  1. Setup      resolve the case dir (auto-detected inside a case), load the
                brief (CASE.md), inject relevant brain knowledge.
  2. Investigate  plan, call forensic tools; every call is written to an
                append-only execution trace you can replay in the dashboard.
  3. Findings   each is tiered by confidence (CONFIRMED / LIKELY / SUSPECTED)
                and must cite the tool output behind it; the `reason.*` reviewer
                tries to refute weak ones and flags over-claims.
  4. Coverage   every content class of the evidence ends read, partly read or
                left with a checked reason. A run that reaches its end with a
                class still undecided stops unfinished (exit code 2; a resume
                continues), and the report states the depth reached per host.
  5. Report     the final report lands in the case's reports/ directory.

`run` is the workhorse. `train` adds an INDEPENDENT reviewer that grades a clean
run (a graded practice run). `interactive` consults you at decision points;
`chat` lets you drive tools by hand. `review --live` tells you whether an
in-flight run is stuck."""),

    "commands": ("The commands", """
  run             full autonomous investigation (the workhorse)
  interactive     same, but asks for approval at decision points
  chat            conversational session — you drive the tools
  train           clean run + independent graded review
  review --live   is my running investigation stuck?
  report          render the case's main report (terminal, --format md/html/pdf,
                  navigator, stix)
  write-report    write the report a stopped run still owes
  rerun           continue the investigation from what changed
  status          one-screen investigation health (conflicts, stale, dirty)
  explain         explain a claim / conflict / report section
  timeline        case timeline from claims+journal (or master_timeline.tsv)
  journal         list / show / diff investigation journal runs
  verify-trace    check an execution trace's hash chain
  intel ...       supply indicators and threat reports to a case
  autofill        AI autofill for CASE.md's Evidence Links table
  provider ...    register, test and switch LLM providers (setup wizard)
  models          list the model ids a provider serves
  doctor          show the resolved providers, models and role bindings
  skin            pick the LIVE panel's animation
  share ...       SMB share for case evidence (mount from Windows)
  addon ...       list or scaffold addons
  publish         scrubbed public snapshot of the repo
  serve           run the MCP server on stdio (for MCP clients)
  brain ...       manage the durable second brain (see `atlas guide brain`)

Every command has worked examples:  atlas <command> --help
Inside a case directory, --case is optional (auto-detected from cwd).
Add --remote HOST to run/train/interactive to run the forensic tools on an
external SIFT VM."""),

    "brain": ("The second brain", """
Durable, cross-case knowledge stored under brain/ (git-tracked). Three touch-
points:
  - Inject (read)   at run start, relevant memory/concepts/tool notes are added
                    to the analyst's context. Notes about the ACTIVE case are
                    excluded, so a run never "remembers" its own prior solve.
  - Propose (capture)  after a run, a few candidate lessons are staged to
                    brain/inbox/ for review. Happens for everyone; changes
                    nothing durable on its own.
  - Grow (approve + merge)  a candidate becomes durable only when a CONTRIBUTOR
                    promotes it with `atlas brain approve` and the change is
                    merged to the canonical `main`.

Growth is gated three ways, so the shared brain grows only from people who
commit/merge:
  1. `atlas brain approve` refuses unless your git email is in brain/CONTRIBUTORS.
  2. A pre-commit hook blocks durable-brain commits (brain/memory, wiki, logs,
     indexes) from non-listed identities; brain/inbox proposals are exempt.
  3. Protected `main` on the remotes restricts who can merge.
The gate is inert while brain/CONTRIBUTORS is absent — single-user setups are
unaffected.

Everyday commands:
  atlas brain review           list staged candidates
  atlas brain approve <file>   promote a candidate (contributors only)
  atlas brain reject <file> --reason '...'
  atlas brain sync             fast-forward your clone to pull merged growth
  atlas brain search '...'     search the brain
More: brain/AGENTS.md and docs/multi-user.md."""),

    "multiuser": ("Multi-user on a shared VM", """
Running Atlas for a team on one Ubuntu VM over SSH:
  - One Linux account per analyst. A separate $HOME isolates each user's caches
    (~/.cache/atlas), cases (~/cases) and run state automatically.
  - One Atlas clone per account (git clone + ./install.sh). Work your OWN cases;
    do not share a single case directory between users at the same time.
  - The brain is shared through git: the canonical copy is brain/ on the
    protected `main`. You read it locally, propose candidates freely, and pull
    others' merged growth with `atlas brain sync`. Growing the durable brain is
    limited to contributors (see `atlas guide brain`).

Provisioning steps + maintainer runbook: docs/multi-user.md."""),

    "setup": ("First-run setup", """
Atlas drives five text roles — the analyst, the adversarial `reason.*`
reviewer, the `dair.*` phase director, the run reviewer and the report
writer — plus an optional vision role (its model must take images), and
each is pointed at a provider: any OpenAI-compatible endpoint
(the Telekom LLM Hub, OpenAI, a local vLLM/Ollama server, another gateway)
or Anthropic's own Messages API. What Atlas knows about each provider type
is one profile file; `atlas provider profile init <id>` copies one to edit.
Nothing is pre-selected; an unset role is off, not silently the hub.

First run:
  1. atlas provider setup      register a provider, test it, assign the roles
                               (or: dashboard → Settings → Providers)
  2. atlas doctor              show which provider/model each role resolved to
  3. atlas models              list the models your key can use
  4. atlas run --case ~/cases/<case>
                               -q "..." overrides the case's requests for one run;
                               with neither, Atlas asks "What happened on the Host(s)?"

Keys go in the repo .env (install.sh scaffolds it from .env.example) or the
keyring via atlas-secret set <KEY>; over SSH the keyring is usually locked,
so prefer .env there. An explicit ATLAS_AGENT_MODEL / REASON_MODEL /
DAIR_MODEL / ATLAS_REVIEW_MODEL outranks the provider's model — the
Settings page warns while one is set.
Cases live under ~/cases; run from there so outputs stay out of the git tree."""),
}


def cmd_guide(args) -> None:
    topic = getattr(args, "topic", "all") or "all"
    keys = list(_GUIDE) if topic == "all" else [topic]
    blocks = []
    for k in keys:
        title, body = _GUIDE[k]
        blocks.append(f"{title}\n{'─' * len(title)}\n{body.strip(chr(10))}")
    print("\n\n".join(blocks))
    if topic == "all":
        print("\nFocus on one topic:  atlas guide <" + "|".join(_GUIDE) + ">")
        print("Per-command detail:  atlas <command> --help")
        print("Written guides:      docs/cli.md · docs/multi-user.md · "
              "docs/try-it-out.md · docs/llm.md")


def _wrap(text: str) -> str:
    """Pre-wrap a subcommand description — RawDescriptionHelpFormatter (needed
    to keep the examples epilog verbatim) does not wrap it for us."""
    import textwrap
    return textwrap.fill(text, width=78)


def _examples(*lines: str) -> str:
    """Format an examples block for a subcommand epilog (rendered verbatim)."""
    return "examples:\n" + "\n".join(f"  {ln}" for ln in lines)


def build_parser() -> argparse.ArgumentParser:
    from agent.tui import LORE, TAGLINE
    from core.plugins import ATLAS_VERSION
    parser = argparse.ArgumentParser(
        prog="atlas",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap(f"Atlas — {TAGLINE}. Runs on any "
                    f"OpenAI-compatible model backend."),
        epilog=(
            "new here?  run `atlas guide`  — how Atlas works, start to finish\n"
            "\n"
            "quick orientation:\n"
            "  atlas run -q '...'          full autonomous investigation "
            "(the workhorse)\n"
            "  atlas train -q '...'        clean run + independent review, "
            "graded\n"
            "  atlas review --live         is my running investigation "
            "stuck?\n"
            "  atlas chat                  interactive session, you drive\n"
            "  atlas doctor                what backend/model did each role "
            "resolve to?\n"
            "  atlas provider setup        wizard: configure an LLM backend "
            "(Hub, OpenAI, local, …)\n"
            "  atlas skin                  LIVE panel look (matrix, radar, …)\n"
            "\n"
            "Inside a case directory, --case is optional (auto-detected "
            "from cwd).\n"
            "Add --remote HOST to run/train/interactive to execute the "
            "forensic tools\non an external SIFT VM (host from "
            "~/cases/.common/live_hosts.json).\n"
            "\n"
            "Full command guide: docs/cli.md · multi-user setup: "
            "docs/multi-user.md\n"
            "\n" + LORE))
    parser.add_argument("--version", action="version",
                        version=f"Atlas {ATLAS_VERSION} — {TAGLINE}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_guide = sub.add_parser(
        "guide",
        help="how Atlas works — an in-terminal orientation (start here)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("Explain how Atlas works end to end: the investigation "
                    "lifecycle, the commands, the second brain and its "
                    "contributor gate, multi-user setup, and where to read more."),
        epilog=_examples(
            "atlas guide                 # the full orientation",
            "atlas guide brain           # just the second-brain model",
            "atlas guide multiuser       # shared-VM / SSH setup",
            "atlas guide setup           # first run: keys, .env, doctor"))
    p_guide.add_argument(
        "topic", nargs="?", default="all", choices=["all", *_GUIDE],
        help="focus on one topic (default: all)")
    p_guide.set_defaults(func=cmd_guide)

    p_run = sub.add_parser(
        "run", help="run a full autonomous investigation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("Run one complete autonomous investigation: execution "
                    "log, evidence hash verification, competing hypotheses, "
                    "the DAIR phase loop, and a gated final report. No "
                    "confirmation prompts between steps. Output lands in the "
                    "case's reports/, analysis/, and exports/ directories."),
        epilog=_examples(
            "atlas run --case ~/Atlas/demo-cases/nitroba",
            "atlas run --case ~/cases/mycase -q 'optional one-shot override'",
            "cd ~/Atlas/demo-cases/nitroba && atlas run        "
            "# --case auto-detected; objectives from CASE.md",
            "atlas run --remote sift-lab            "
            "# tools execute on a SIFT VM",
            "atlas run --json > result.json         "
            "# scripting: stats on stdout",
        ) + "\nexit codes: 0 finished, 1 LLM/config error, 2 stopped "
            "unfinished, 4 finished but coverage or beliefs do not support "
            "calling it complete")
    _add_run_args(p_run)
    p_run.add_argument("--quiet", action="store_true",
                       help="suppress per-turn narration")
    p_run.add_argument("--interactive", action="store_true",
                       help="supervise the run — the agent may consult you via "
                            "atlas_ask_analyst at decision points")
    p_run.add_argument("--json", action="store_true",
                       help="print a machine-readable result to stdout "
                            "(implies --quiet)")
    p_run.set_defaults(func=cmd_run)

    p_interactive = sub.add_parser(
        "interactive",
        help="a supervised run — the agent asks you for guidance when it hits "
             "a decision point",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("`atlas run` with the same options and the same start rule "
                    "(all but --quiet, --json and --interactive), but the agent "
                    "may pause and consult "
                    "you (via atlas_ask_analyst) at genuine decision points — "
                    "scope questions, competing pivots, business context the "
                    "evidence can't answer. Between questions it works "
                    "autonomously."),
        epilog=_examples(
            "atlas interactive --case ~/cases/mycase -q 'How did they "
            "get in?'"))
    _add_run_args(p_interactive)
    p_interactive.set_defaults(func=cmd_interactive)

    p_train = sub.add_parser(
        "train",
        help="fresh full run, then an independent agent reviews it",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("Clean-slate run plus an independent review: the case's "
                    "reports and trace are moved to .atlas/run_history/, "
                    "analysis/ and exports/ are deleted (evidence is never "
                    "touched; --no-clear keeps prior state), the "
                    "investigation runs to completion, then a separate "
                    "reviewer model grades it from the trace, report, and "
                    "ground_truth.json when the case ships one. The review "
                    "lands in reports/<CASE_ID>_run_review.md; memory "
                    "candidates are staged for `atlas brain review`."),
        epilog=_examples(
            "atlas train --case ~/Atlas/demo-cases/nitroba -q 'Who sent the posts?'",
            "atlas train -q '...' --no-clear                 "
            "# keep prior run output",
            "atlas train -q '...' --output-dir /tmp/run1     "
            "# isolated mirror; real case untouched",
            "atlas train -q '...' --review-model <model-id>",
        ) + "\nexit codes: 0 ok, 1 reviewer error, 2 run didn't finish, "
            "3 review says NEEDS WORK, 4 finished and review OK but coverage "
            "or beliefs do not support calling it complete, or the reviewer "
            "refused a trace of another case")
    p_train.add_argument("--case", help="case directory (default: cwd if it "
                                        "looks like a case)")
    p_train.add_argument("--question", "-q",
                         help="optional override of CASE.md investigation "
                              "requests (required only if CASE.md has none)")
    p_train.add_argument("--model", help="override the analyst provider's "
                                         "model")
    p_train.add_argument("--case-id", help="override the case ID used for the "
                                           "trace filename + anchor")
    p_train.add_argument("--output-dir", help="write analysis/exports/reports "
                                              "to this dir instead of inside "
                                              "the case (evidence stays "
                                              "read-only in place); the clear "
                                              "step then clears only this dir")
    p_train.add_argument("--remote", metavar="HOST",
                         help="run all forensic tools on an external SIFT VM "
                              "(host key in ~/cases/.common/live_hosts.json); "
                              "the CLI/agent/LLM stay local — see docs/cli.md")
    p_train.add_argument("--remote-mode", choices=["resident", "copy"],
                         default="resident",
                         help="evidence on the VM already (resident) or "
                              "rsynced up from the client, outputs synced "
                              "back after the run (copy); default resident")
    p_train.add_argument("--remote-workspace", metavar="DIR",
                         help="remote workspace base dir for --remote-mode "
                              "copy (default ~/atlas-workspace on the VM)")
    p_train.add_argument("--review-model",
                         help="reviewer model id (default: ATLAS_REVIEW_MODEL, "
                              "the reviewer provider's model, then "
                              "REASON_MODEL)")
    p_train.add_argument("--no-clear", action="store_true",
                         help="keep the existing reports, trace, analysis/ and "
                              "exports/ instead of starting from a clean case")
    p_train.add_argument(
        "--skip-sudo-check", action="store_true",
        help="skip passwordless-sudo preflight (tests/CI only)",
    )
    p_train.add_argument("--all-tools", action="store_true",
                         help="load tool namespaces up front until the schema "
                              "budget is full (it follows the model's context "
                              "window; ATLAS_AGENT_MAX_OPENAI_TOOLS or the "
                              "provider profile's max_tools can change it); "
                              "the rest still load on demand")
    p_train.add_argument("--quiet", action="store_true",
                         help="suppress per-turn narration")
    _add_skin_arg(p_train)
    p_train.add_argument("--json", action="store_true",
                         help="print a machine-readable result to stdout "
                              "(implies --quiet)")
    p_train.add_argument(
        "--language", "-L", choices=("en", "de"), default=None,
        help="report language (en|de); persisted in .atlas/case_config.json",
    )
    p_train.add_argument("--no-brain", action="store_true",
                         help="disable the second brain entirely for this "
                              "run: no memory/concept injection into the "
                              "prompt, no post-run candidate staging")
    p_train.add_argument("--no-brain-capture", action="store_true",
                         help="keep brain injection but skip staging memory "
                              "candidates after the review")
    p_train.set_defaults(func=cmd_train)

    p_review = sub.add_parser(
        "review",
        help="independent review of a run: a grade of the run as it stands; "
             "--live for an in-flight, possibly-stalled investigation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("Read-only review of an investigation from its on-disk "
                    "trace — safe to point at a live run. Without --live the "
                    "reviewer grades the run as it stands, the review `atlas "
                    "train` writes, in reports/<CASE_ID>_run_review.md (it "
                    "replaces one a train run wrote). With --live a "
                    "deterministic stall detector (no LLM) scores it first; a "
                    "healthy, progressing run is never flagged. If it looks "
                    "stuck, the reviewer writes concrete unstick steps to "
                    "reports/<CASE_ID>_live_review.md. The review goes to the "
                    "case the trace belongs to."),
        epilog=_examples(
            "atlas review --case ~/cases/mycase     # grade the case's run",
            "atlas review --live                    # the active run "
            "(session beacon)",
            "atlas review --live --trace analysis/CASE_trace.json",
            "atlas review --live --json             # babysitter loops: "
            "exit 3 = stalled",
        ) + "\nexit codes: 0 healthy / graded OK, 3 stalled / NEEDS WORK")
    p_review.add_argument("--live", action="store_true",
                          help="review an in-flight run from its on-disk trace "
                               "and emit unstick recommendations")
    p_review.add_argument("--case", help="case directory (default: the case the "
                                         "trace belongs to)")
    p_review.add_argument("--trace", help="path to the trace JSON (default: "
                                          "the active session's trace)")
    p_review.add_argument("--question", "-q", help="the case question, for "
                                                   "context")
    p_review.add_argument("--review-model",
                          help="reviewer model id (default: ATLAS_REVIEW_MODEL, "
                               "the reviewer provider's model, then "
                               "REASON_MODEL)")
    p_review.add_argument("--json", action="store_true",
                          help="print a machine-readable result to stdout")
    p_review.set_defaults(func=cmd_review)

    p_chat = sub.add_parser(
        "chat", help="interactive analyst session",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("An open-ended analyst session: no autonomous phase "
                    "loop, you drive. Ask questions, run specific tools, "
                    "explore evidence — same tool access and safety rails "
                    "as `atlas run`. Good for post-run follow-ups or poking "
                    "at a single artifact."),
        epilog=_examples(
            "atlas chat --case ~/cases/mycase       # case-aware",
            "atlas chat                             # no case: toolbox Q&A"))
    p_chat.add_argument("--case", help="case directory")
    p_chat.add_argument("--model", help="override the analyst provider's model")
    p_chat.add_argument("--all-tools", action="store_true",
                        help="load tool namespaces up front until the schema "
                             "budget is full (it follows the model's context "
                             "window; ATLAS_AGENT_MAX_OPENAI_TOOLS or the "
                             "provider profile's max_tools can change it); "
                             "the rest still load on demand")
    _add_skin_arg(p_chat)
    p_chat.set_defaults(func=cmd_chat)

    p_report = sub.add_parser(
        "report", help="render the case's main report",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("Find the case's main report (the one the dashboard's "
                    "Report tab shows) and render it — pretty-printed in the "
                    "terminal by default, or as Markdown/HTML for sharing."),
        epilog=_examples(
            "atlas report                           # terminal",
            "atlas report --format html             # writes <report>.html",
            "atlas report --format pdf              # writes <report>.pdf",
            "atlas report --format html --output /tmp/report.html"))
    p_report.add_argument("--case", help="case directory")
    p_report.add_argument("--format",
                          choices=["term", "md", "html", "pdf", "navigator",
                                   "stix"],
                          default="term",
                          help="render in the terminal (default), emit "
                               "Markdown/HTML/PDF, or export machine-readable "
                               "artifacts from the trace: an ATT&CK "
                               "Navigator layer or a STIX 2.1 bundle + "
                               "IOC CSV")
    p_report.add_argument("--output", help="write to this file (md/html/pdf) "
                                           "or directory (navigator/stix) "
                                           "instead of the default; never "
                                           "inside a frozen report snapshot "
                                           "(reports/initial_report, "
                                           "reports/rerun_NNNN, reports/latest)")
    p_report.set_defaults(func=cmd_report)

    p_write_report = sub.add_parser(
        "write-report", help="write the report a stopped run still owes",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("Assemble the report from the findings already in "
                    "the case's claim graph, and then — unless --no-llm — "
                    "upgrade it with the narrative sections. Nothing from "
                    "the run's own process is needed, so this is the way "
                    "back to a report after a run was killed outright. An "
                    "official analyst report already in the case is left "
                    "alone unless --force says otherwise."),
        epilog=_examples(
            "atlas write-report --case ~/cases/mycase",
            "atlas write-report --no-llm            # findings only, no model",
            "atlas write-report --force             # overwrite what is there"))
    p_write_report.add_argument("--case", help="case directory")
    p_write_report.add_argument("--force", action="store_true",
                                help="write even when a report already exists")
    p_write_report.add_argument("--no-llm", action="store_true",
                                help="skip the narrative sections (no model "
                                     "call, no network)")
    p_write_report.set_defaults(func=cmd_write_report)

    p_verify = sub.add_parser(
        "verify-trace",
        help="verify the hash-chained trace.jsonl mirror of a case",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("Recompute the append-only trace mirror's hash "
                    "chain. Any edit, reorder, or deletion of a journaled "
                    "entry breaks the chain from that line onward — proof "
                    "the quoted trace was not altered after the fact."),
        epilog=_examples(
            "atlas verify-trace                     # newest mirror in cwd case",
            "atlas verify-trace analysis/CASE-1_trace.jsonl"))
    p_verify.add_argument("path", nargs="?",
                          help="trace.jsonl file or case directory "
                               "(default: the current case)")
    p_verify.add_argument("--case", help="case directory")
    p_verify.set_defaults(func=cmd_verify_trace)

    p_brain = sub.add_parser(
        "brain",
        help="second brain: durable cross-case knowledge (see brain/AGENTS.md)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("Durable cross-case memory. Runs inject relevant "
                    "knowledge in and stage candidate lessons to brain/inbox/ "
                    "after — but a candidate becomes durable only when a "
                    "contributor approves it and it is merged to the canonical "
                    "branch. Growth is gated by brain/CONTRIBUTORS; anyone may "
                    "propose. `atlas brain sync` pulls merged growth. Full model: "
                    "`atlas guide brain`."),
        epilog=_examples(
            "atlas brain review                     # list staged candidates",
            "atlas brain approve <candidate>        # promote (contributors only)",
            "atlas brain reject <candidate> --reason 'too case-specific'",
            "atlas brain sync                       # pull merged brain growth",
            "atlas brain search 'prefetch'"))
    brain_sub = p_brain.add_subparsers(dest="brain_command", required=True)

    b_new = brain_sub.add_parser("new", help="create a note from a template")
    b_new.add_argument("--type", required=True,
                       choices=["note", "case", "tool", "technique", "actor",
                                "concept", "environment", "decision",
                                "research", "run", "memory_candidate"])
    b_new.add_argument("--title", required=True)
    b_new.add_argument("--tags", default="", help="comma-separated tags")
    b_new.add_argument("--client", default="",
                       help="client slug (required for --type environment)")
    b_new.add_argument("--force", action="store_true")
    b_new.set_defaults(func=cmd_brain_new)

    b_search = brain_sub.add_parser("search", help="search brain notes")
    b_search.add_argument("query")
    b_search.add_argument("--type", action="append", dest="types")
    b_search.add_argument("--limit", type=int, default=10)
    b_search.add_argument("--include-confidential", action="store_true")
    b_search.set_defaults(func=cmd_brain_search)

    b_reindex = brain_sub.add_parser("reindex", help="rebuild brain indexes")
    b_reindex.add_argument("--verbose", action="store_true")
    b_reindex.add_argument("--include-confidential", action="store_true")
    b_reindex.set_defaults(func=cmd_brain_reindex)

    brain_sub.add_parser(
        "stats", help="brain stats + JSON snapshot").set_defaults(
        func=cmd_brain_stats)

    b_report = brain_sub.add_parser("report", help="Markdown learning report")
    b_report.add_argument("--period", choices=["week", "month"])
    b_report.add_argument("--since", help="YYYY-MM-DD")
    b_report.set_defaults(func=cmd_brain_report)

    b_review = brain_sub.add_parser("review",
                                    help="list staged memory candidates")
    b_review.add_argument("--type", help="filter by candidate_type")
    b_review.add_argument("--risk", action="store_true",
                          help="only candidates flagged sensitive")
    b_review.set_defaults(func=cmd_brain_review)

    b_approve = brain_sub.add_parser(
        "approve", help="promote a memory candidate into durable memory")
    b_approve.add_argument("candidate", help="path to the candidate file")
    b_approve.add_argument("--yes", action="store_true",
                           help="skip the confirmation prompt")
    b_approve.add_argument(
        "--show-redacted", action="store_true",
        help="preview the candidate with case-specific identifiers redacted, "
             "then exit without promoting")
    b_approve.set_defaults(func=cmd_brain_approve)

    b_reject = brain_sub.add_parser(
        "reject", help="reject a memory candidate, archiving it with a reason")
    b_reject.add_argument("candidate", help="path to the candidate file")
    b_reject.add_argument("--reason", required=True,
                          help="why it was rejected (kept as the audit record)")
    b_reject.add_argument("--yes", action="store_true",
                          help="skip the confirmation prompt")
    b_reject.set_defaults(func=cmd_brain_reject)

    b_sync = brain_sub.add_parser(
        "sync",
        help="fast-forward this clone to receive merged brain growth",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("Fast-forward this clone from the canonical branch so "
                    "you receive brain knowledge other contributors have merged. "
                    "Runs `git pull --ff-only`; it never rewrites local commits. "
                    "Run it periodically — not mid-investigation, since it can "
                    "also update code."),
        epilog=_examples(
            "atlas brain sync                       # pull from origin/main",
            "atlas brain sync --remote upstream     # pull from another remote"))
    b_sync.add_argument("--remote", default="origin",
                        help="git remote to pull from (default: origin)")
    b_sync.add_argument("--branch", default="main",
                        help="branch to fast-forward from (default: main)")
    b_sync.set_defaults(func=cmd_brain_sync)

    b_capture = brain_sub.add_parser(
        "capture",
        help="stage memory candidates from a finished case run "
             "(run review + trace)")
    b_capture.add_argument("--case", help="case directory (default: cwd)")
    b_capture.set_defaults(func=cmd_brain_capture)

    b_learn = brain_sub.add_parser(
        "learn",
        help="extract high-quality reusable lessons from a finished "
             "investigation (synchronous; train spawns this in background)")
    b_learn.add_argument("--case", help="case directory (default: cwd)")
    b_learn.add_argument("--case-id", default="", dest="case_id")
    b_learn.add_argument("--question", default="")
    b_learn.add_argument("--digest-only", action="store_true",
                         help="build digest without calling an LLM")
    b_learn.set_defaults(func=cmd_brain_learn)

    b_globe = brain_sub.add_parser(
        "globe", help="generate the Brain Earth knowledge-graph data")
    b_globe.add_argument("--case", dest="case_id",
                         help="focus on one case and its neighborhood")
    b_globe.add_argument("--topic", help="focus on one tag/topic")
    b_globe.add_argument("--mode",
                         choices=["full", "growth", "quality", "security"])
    b_globe.set_defaults(func=cmd_brain_globe)

    p_publish = sub.add_parser(
        "publish",
        help="build a scrubbed public snapshot and push it to GitHub",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap("Build a scrubbed snapshot for the PUBLIC GitHub "
                    "remote: HEAD minus every INTERNAL path in "
                    ".gitignore-public (raw captures, internal cases, "
                    "contributor PII), with the brain/wiki + brain/indexes "
                    "trees scanned for case-specific identifiers. Nothing is "
                    "pushed unless --push is given AND the snapshot is clean. "
                    "Internal work stays on a private remote; this is the "
                    "only sanctioned path to GitHub."),
        epilog=_examples(
            "atlas publish                 # dry run: build + scan, no push",
            "atlas publish --push          # publish the scrubbed 'public' branch",
            "atlas publish --push --remote origin --branch public"))
    p_publish.add_argument("--push", action="store_true",
                           help="push the scrubbed snapshot (default: dry run)")
    p_publish.add_argument("--remote", default="origin",
                           help="public remote (default: origin = GitHub)")
    p_publish.add_argument("--branch", default="public",
                           help="branch to publish (default: public)")
    p_publish.set_defaults(func=cmd_publish)

    p_models = sub.add_parser("models", help="list models on a provider")
    p_models.add_argument("--provider", default="",
                          help="registered provider name (default: the analyst's "
                               "provider, ATLAS_AGENT_PROVIDER)")
    p_models.set_defaults(func=cmd_models)
    p_doctor = sub.add_parser("doctor", help="show resolved configuration")
    p_doctor.add_argument("--probe", action="store_true",
                          help="also GET /models on each provider a role uses "
                               "or ATLAS_PROVIDERS declares (the only network "
                               "call doctor makes; an implicit hub no role "
                               "uses is not contacted)")
    p_doctor.set_defaults(func=cmd_doctor)

    from agent.tui import LIVE_SKINS as _LIVE_SKINS
    p_skin = sub.add_parser(
        "skin",
        help="choose the animated LIVE dashboard skin",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_wrap(
            "Pick how the LIVE panel looks during atlas run / train / chat. "
            "Colour themes stay on ATLAS_THEME (neon/atlas/mono); skins change "
            "the animation layout. Preference is saved in ~/.atlas/ui.json."
        ),
        epilog=_examples(
            "atlas skin                         # list skins (* = active)",
            "atlas skin matrix                  # set default + persist",
            "atlas skin radar --preview         # set + show a few frames",
            "atlas run --skin wave -q '…'       # one-shot, no persist",
        ),
    )
    p_skin.add_argument(
        "name", nargs="?", default=None, metavar="NAME",
        help="skin to activate: " + " | ".join(sorted(_LIVE_SKINS))
             + " (omit to list)",
    )
    p_skin.add_argument(
        "--preview", action="store_true",
        help="print a few static frames of the (new) skin",
    )
    p_skin.set_defaults(func=cmd_skin)

    p_provider = sub.add_parser(
        "provider", help="inspect or switch model providers",
        description="Register, test and switch LLM providers: OpenAI-compatible gateways, the "
                    "Anthropic Messages API, local servers. What Atlas knows about each kind of "
                    "provider is a provider profile: shipped ones in provider_profiles/, your own "
                    "in provider_profiles.local/ (`atlas provider profile path`; docs/llm.md).")
    p_provider_sub = p_provider.add_subparsers(dest="provider_cmd")
    p_provider_sub.required = True
    p_provider_sub.add_parser(
        "list", help="registered providers and which role uses which"
    ).set_defaults(func=cmd_provider_list)
    p_provider_use = p_provider_sub.add_parser(
        "use", help="point model surfaces at a provider (edits .env)")
    p_provider_use.add_argument("name", help="registered provider name")
    p_provider_use.add_argument(
        "--role", default="all",
        choices=["all", "analyst", "reviewer", "report", "reason", "dair", "vision"],
        help="which model surface to switch (default: all, which leaves vision as it is: "
             "its model must take images)")
    p_provider_use.add_argument(
        "--model", default="",
        help="model id to pin for this provider (required if it has none yet)")
    p_provider_use.add_argument(
        "--dry-run", action="store_true",
        help="print the .env changes without writing them")
    p_provider_use.add_argument(
        "--no-probe", action="store_true",
        help="skip the reachability and catalogue check (configures a provider "
             "that may not answer)")
    p_provider_use.set_defaults(func=cmd_provider_use)
    p_provider_test = p_provider_sub.add_parser(
        "test", help="three short calls: reachability, tool calling, thinking")
    p_provider_test.add_argument("name", help="registered provider name")
    p_provider_test.add_argument("--model", default="",
                                 help="model id to test (default: the provider's)")
    p_provider_test.set_defaults(func=cmd_provider_test)
    p_provider_sub.add_parser(
        "setup",
        help="interactive wizard: register a new LLM provider and point "
             "roles at it (OpenAI, Anthropic, local/self-hosted, Telekom LLM Hub, "
             "any other OpenAI-compatible endpoint, or a profile of your own)",
    ).set_defaults(func=cmd_provider_setup)
    p_provider_profile = p_provider_sub.add_parser(
        "profile", help="your own provider profiles: copy a shipped one to edit, or show the folders")
    p_provider_profile_sub = p_provider_profile.add_subparsers(dest="profile_cmd")
    p_provider_profile_sub.required = True
    p_profile_init = p_provider_profile_sub.add_parser(
        "init", help="copy a shipped profile, with its comments, into your profile folder")
    p_profile_init.add_argument("id", help="shipped profile id (the file name, e.g. openai)")
    p_profile_init.add_argument("--force", action="store_true",
                                help="replace a file of that name in your folder")
    p_profile_init.set_defaults(func=cmd_provider_profile_init)
    p_provider_profile_sub.add_parser(
        "path", help="where your own and the shipped profiles are read from"
    ).set_defaults(func=cmd_provider_profile_path)

    p_share = sub.add_parser(
        "share", help="SMB network share for case evidence (mount from Windows)")
    p_share_sub = p_share.add_subparsers(dest="share_cmd")
    p_share_sub.required = True
    p_share_sub.add_parser(
        "status", help="whether the share is installed/enabled/running"
    ).set_defaults(func=cmd_share_status)
    p_share_sub.add_parser(
        "enable", help="enable the share for this user's cases root (samba "
                       "must already be installed)"
    ).set_defaults(func=cmd_share_enable)
    p_share_sub.add_parser(
        "disable", help="remove the share config (leaves samba itself installed)"
    ).set_defaults(func=cmd_share_disable)
    p_share_sub.add_parser(
        "passwd", help="set/change the Samba password for this share (prompts, hidden input)"
    ).set_defaults(func=cmd_share_passwd)

    p_addon = sub.add_parser("addon", help="list or scaffold Atlas addons (see docs/addons.md)")
    p_addon_sub = p_addon.add_subparsers(dest="addon_cmd")
    p_addon_sub.required = True
    p_addon_list = p_addon_sub.add_parser(
        "list", help="discovered addons and their enabled/compatible state")
    p_addon_list.add_argument("--json", action="store_true",
                              help="also print machine-readable JSON")
    p_addon_list.set_defaults(func=cmd_addon_list)
    p_addon_create = p_addon_sub.add_parser(
        "create", help="scaffold a new addon under plugins/<name>/")
    p_addon_create.add_argument("name", help="addon name (valid Python package name)")
    p_addon_create.set_defaults(func=cmd_addon_create)

    p_intel = sub.add_parser(
        "intel", help="supply indicators and threat reports to a case (see docs/intel.md)")
    p_intel_sub = p_intel.add_subparsers(dest="intel_cmd")
    p_intel_sub.required = True
    _case_help = "case directory (default: cwd if it holds a case)"
    p_intel_add = p_intel_sub.add_parser(
        "add", help="read an indicator file or a threat report into the case's threat context")
    p_intel_add.add_argument("--case", help=_case_help)
    _intel_src = p_intel_add.add_mutually_exclusive_group(required=True)
    _intel_src.add_argument("--file", help="indicator file: one value per line, CSV, STIX 2.1, "
                                           "MISP event JSON, native JSONL, or an addon's format")
    _intel_src.add_argument("--doc", help="a threat report (text, HTML or PDF): kept as text; the "
                                          "indicators it names become rows nobody rated")
    p_intel_add.add_argument("--format", help="reader name (default: detected; see atlas intel sources)")
    p_intel_add.add_argument("--name", help="source label (default: the file name)")
    p_intel_add.add_argument("--tlp", help="TLP for rows that carry none: clear, green, amber, amber+strict, red")
    p_intel_add.add_argument("--map", help="CSV columns by field, e.g. value=Indicator,type=Kind")
    p_intel_add.set_defaults(func=cmd_intel)
    p_intel_pull = p_intel_sub.add_parser(
        "pull", help="run a command source configured in .env and record what it printed")
    p_intel_pull.add_argument("--case", help=_case_help)
    p_intel_pull.add_argument("--source", required=True, help="source name from ATLAS_INTEL_SOURCES")
    p_intel_pull.set_defaults(func=cmd_intel)
    p_intel_list = p_intel_sub.add_parser("list", help="the case's threat-context rows")
    p_intel_list.add_argument("--case", help=_case_help)
    p_intel_list.add_argument("--all", action="store_true", help="include unfit and withdrawn rows")
    p_intel_list.add_argument("--json", action="store_true", help="print the whole record as JSON")
    p_intel_list.set_defaults(func=cmd_intel)
    p_intel_withdraw = p_intel_sub.add_parser(
        "withdraw", help="retire rows by id or by source, keeping them with the reason")
    p_intel_withdraw.add_argument("--case", help=_case_help)
    p_intel_withdraw.add_argument("--id", action="append", help="row id, e.g. intel-0003 (repeatable)")
    p_intel_withdraw.add_argument("--source", help="withdraw every row of this source")
    p_intel_withdraw.add_argument("--reason", required=True, help="why the rows no longer apply")
    p_intel_withdraw.set_defaults(func=cmd_intel)
    p_intel_sub.add_parser(
        "sources", help="the readers available and the command sources .env configures"
    ).set_defaults(func=cmd_intel)

    p_rerun = sub.add_parser(
        "rerun",
        help="continue the investigation from what changed (evidence, questions, facts)",
        description=(
            "Continue the investigation from what changed: evidence added, "
            "changed or removed under evidence/, questions added to CASE.md, "
            "facts added to its 'What you already know' section, findings "
            "marked for review. The pre-run pass (Plane A) records the delta, "
            "re-validates only the findings it touches and writes the Rerun "
            "Brief; when it found work, the investigator starts from the brief "
            "(Plane B) unless --no-agent. When nothing changed, only stale "
            "report sections are regenerated. The dirty set is a starting "
            "point, not a hard boundary. Evidence is never modified."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  atlas rerun --case ~/cases/CASE-001 --no-agent\n"
            "  atlas rerun --case ~/cases/CASE-001 -q "
            "'IP 10.0.0.5 is a legitimate admin jump host'\n"
            "  atlas rerun --case ~/cases/CASE-001 -q '...' --no-agent\n"
            "  atlas rerun --withdraw-context ac-0001 --no-agent\n"
            "  atlas rerun --correct-context ac-0001 -q 'updated context' --no-agent\n"
            "  atlas rerun --dry-run --json\n"
            "  atlas rerun --assemble-report --format html\n"
        ),
    )
    p_rerun.add_argument("--case", "-c", default=None,
                         help="case directory (default: cwd if it looks like a case)")
    p_rerun.add_argument(
        "--question", "-q", default=None,
        help=(
            "a fact for the brief (not evidence): appended to the 'What you "
            "already know' section of CASE.md and kept as analyst context; "
            "the findings that mention what it names are re-validated by the "
            "investigator this rerun starts"
        ),
    )
    p_rerun.add_argument(
        "--withdraw-context", default=None, metavar="AC_ID",
        help="withdraw a previously recorded analyst_context id (e.g. ac-0001)",
    )
    p_rerun.add_argument(
        "--correct-context", default=None, metavar="AC_ID",
        help="withdraw AC_ID and replace with -q text (supersedes link recorded)",
    )
    p_rerun.add_argument("--no-agent", action="store_true",
                         help="Plane A only: catalog/diff/context; do not run AI or regenerate sections")
    p_rerun.add_argument("--dry-run", action="store_true",
                         help="scan and diff without writing catalog updates")
    p_rerun.add_argument("--json", action="store_true",
                         help="also print machine-readable JSON result")
    p_rerun.add_argument("--full-hash", action="store_true",
                         help="read and hash every evidence file in full, large images "
                              "and files unchanged since the last scan included")
    p_rerun.add_argument("--diff", default=None, metavar="RUN_A..RUN_B",
                         help="compare two journal runs (what/why)")
    p_rerun.add_argument("--list-runs", action="store_true",
                         help="list investigation journal runs and milestones")
    p_rerun.add_argument(
        "--regenerate-sections", action="store_true",
        help=(
            "AI-regenerate stale report projection sections then assemble "
            "(requires the report provider's API key unless deterministic fallback applies)"
        ),
    )
    p_rerun.add_argument(
        "--assemble-report", action="store_true",
        help="assemble deliverable from current projection (no LLM)",
    )
    p_rerun.add_argument(
        "--format", dest="report_format", default="markdown",
        choices=("markdown", "md", "html", "pdf", "json"),
        help="assemble format when regenerating/assembling (default: markdown)",
    )
    p_rerun.add_argument("--model", default=None,
                         help="override the analyst provider's model for analyst-context Plane B")
    p_rerun.add_argument(
        "--language", "-L", choices=("en", "de"), default=None,
        help="report language (en|de); persisted in .atlas/case_config.json "
             "(reruns inherit when omitted)",
    )
    p_rerun.set_defaults(func=cmd_rerun)

    p_explain = sub.add_parser(
        "explain",
        help="explain a claim, conflict, or report section",
        description=(
            "Explain a belief from Current Investigation State: statement, "
            "confidence, evidence, reasoning, gaps, related edges, journal events."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  atlas explain C0004\n"
            "  atlas explain --section lateral_movement\n"
            "  atlas explain --conflict X0001\n"
        ),
    )
    p_explain.add_argument("node_id", nargs="?", default=None,
                           help="claim/conclusion/hypothesis/conflict id")
    p_explain.add_argument("--case", "-c", default=None)
    p_explain.add_argument("--section", default=None,
                           help="report projection section id")
    p_explain.add_argument("--conflict", default=None,
                           help="conflict node id (alias for node_id)")
    p_explain.add_argument("--json", action="store_true")
    p_explain.set_defaults(func=cmd_explain)

    p_timeline = sub.add_parser(
        "timeline",
        help="case attack/investigation timeline",
        description=(
            "Build a case-level timeline without requiring Timeline Builder. "
            "Default: claim graph + journal milestones. "
            "Optional: the Timeline Builder's reports/master_timeline.tsv via "
            "--from-master."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  atlas timeline\n"
            "  atlas timeline --from-claims\n"
            "  atlas timeline --from-master\n"
        ),
    )
    p_timeline.add_argument("--case", "-c", default=None)
    src = p_timeline.add_mutually_exclusive_group()
    src.add_argument("--from-claims", action="store_true", default=True,
                     help="derive from claim graph + journal (default)")
    src.add_argument("--from-master", action="store_true",
                     help="use the case's master_timeline.tsv (reports/, the "
                          "newest snapshot, or analysis/)")
    p_timeline.add_argument("--limit", type=int, default=200,
                            help="max events to read and print (default 200; "
                                 "0 = every row)")
    p_timeline.add_argument("--json", action="store_true")
    p_timeline.set_defaults(func=cmd_timeline)

    p_journal = sub.add_parser(
        "journal",
        help="inspect investigation journal runs",
        description="Ergonomic alias for atlas rerun --list-runs / --diff.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  atlas journal\n"
            "  atlas journal show run-0003\n"
            "  atlas journal diff run-0001..run-0003\n"
        ),
    )
    p_journal.add_argument("--case", "-c", default=None)
    p_journal.add_argument("--json", action="store_true")
    jsub = p_journal.add_subparsers(dest="journal_action")
    jsub.add_parser("list", help="list runs (default)").set_defaults(
        journal_action="list")
    p_jshow = jsub.add_parser("show", help="show one run")
    p_jshow.add_argument("run_id")
    p_jshow.set_defaults(journal_action="show")
    p_jdiff = jsub.add_parser("diff", help="diff two runs")
    p_jdiff.add_argument("diff_spec", metavar="RUN_A..RUN_B")
    p_jdiff.set_defaults(journal_action="diff")
    p_journal.set_defaults(func=cmd_journal, journal_action="list")

    p_status = sub.add_parser(
        "status",
        help="one-screen investigation health",
        description=(
            "Open conflicts, needs_review, dirty evidence, stale report "
            "sections, last journal run."
        ),
    )
    p_status.add_argument("--case", "-c", default=None)
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=cmd_status)

    p_autofill = sub.add_parser(
        "autofill",
        help="AI autofill for CASE.md's Evidence Links table",
        description=(
            "Scans evidence/, proposes Evidence Links rows for the connected "
            "analyst LLM's classification, and asks about anything it can't "
            "place. Investigation Requests are left alone except for adding "
            "the standard question when that section is empty."
        ),
    )
    p_autofill.add_argument("--case", "-c", default=None,
                            help="case directory (default: cwd if it looks "
                                 "like a case)")
    p_autofill.add_argument("--yes", "-y", action="store_true",
                            help="skip confirmation and accept every AI "
                                 "suggestion without asking")
    p_autofill.set_defaults(func=cmd_case_autofill)

    sub.add_parser("serve", help="run the MCP server (stdio)").set_defaults(
        func=cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    _bootstrap_env()
    try:
        args.func(args)
    except KeyboardInterrupt:
        # The one frame every command passes: the interrupt of a routed
        # SIGTERM ends here as a requested stop, whichever command routed it
        # (_route_sigterm). A Ctrl+C keeps its interrupt.
        if not _STOP_REQUESTED:
            raise
        _end_requested_stop()


if __name__ == "__main__":
    main()
