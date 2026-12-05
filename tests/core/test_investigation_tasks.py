"""Investigation tasks — CASE.md reconcile (deterministic)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import ClassVar

import pytest

from tests.core.test_contents_index import case  # noqa: F401

from core.investigation_tasks import (
    parse_case_request_items,
    DERIVED_PREFIX,
    fingerprint_text,
    normalize_request_text,
    parse_case_requests,
    reconcile_case_md,
    reopen_tasks_for_claims,
    update_task,
    add_derived_task,
    load_tasks,
    supersede_task,
)
from core.incremental import plane_a_scan, ensure_atlas_scaffold
from tests import _weak_case as wc
from tests._edition import DEVTOOLS_SHIPPED, NO_DEV_DATA


def test_normalize_and_fingerprint():
    assert normalize_request_text("  Investigate   Host A ") == "investigate host a"
    assert fingerprint_text("Investigate Host A") == fingerprint_text(
        "  investigate   host a  "
    )
    assert fingerprint_text("Investigate Host A") != fingerprint_text(
        "Investigate Host A for persistence"
    )


def test_parse_investigation_requests_section():
    md = """# Case: X

**Case ID:** X

## Investigation Requests

- Determine whether the workstation was compromised.
- Investigate Host B.

## Evidence Files

- `evidence/foo.E01` | host | disk
"""
    reqs = parse_case_requests(md)
    assert reqs == [
        "Determine whether the workstation was compromised.",
        "Investigate Host B.",
    ]


def test_parse_scope_alias_and_compat_bullets():
    md = """# Case

## Scope

1. Find initial access.
2. Check persistence.
"""
    assert parse_case_requests(md) == [
        "Find initial access.",
        "Check persistence.",
    ]


def test_html_comments_never_become_tasks():
    """A CASE.md template may document Atlas internals inside an HTML
    comment; the bullets in that comment must not become tasks."""
    md = """# Case: X

## Investigation Requests

- Real question one?
- Real question two?

<!--
CASE.md is the investigator work inbox — not findings, not memory.

Atlas owns investigation state under .atlas/:
  - investigation_tasks.json  (task lifecycle)
  - investigation_plan.json   (pre-execution checklist)
  - claim_graph.json          (beliefs)
  - evidence_catalog.json     (evidence fingerprints)
-->
"""
    assert parse_case_requests(md) == [
        "Real question one?",
        "Real question two?",
    ]


def test_unterminated_html_comment_strips_to_eof():
    md = """## Investigation Requests

- The only real request.

<!-- documentation the template author forgot to close
- not a request
- also not a request
"""
    assert parse_case_requests(md) == ["The only real request."]


def test_fenced_code_blocks_never_become_tasks():
    md = """## Investigation Requests

- Determine initial access.

Example of how Atlas tracks state:

```
- investigation_tasks.json
- claim_graph.json
```

~~~markdown
- example bullet inside a tilde fence
~~~

- Verify lateral movement.
"""
    assert parse_case_requests(md) == [
        "Determine initial access.",
        "Verify lateral movement.",
    ]


def test_nested_bullets_are_substructure_not_requests():
    md = """## Investigation Requests

- Investigate Host B for the following:
  - persistence mechanisms
  - lateral movement traces
- Did data exfiltration occur?
"""
    assert parse_case_requests(md) == [
        "Investigate Host B for the following:",
        "Did data exfiltration occur?",
    ]


def test_comment_stripping_applies_in_compat_mode():
    """No Investigation Requests section → compat bullet collection must
    still never pick up commented/fenced content."""
    md = """# Case

Some prose.

- A body bullet request.

<!-- - commented bullet -->

```
- fenced bullet
```
"""
    assert parse_case_requests(md) == ["A body bullet request."]


def test_reconcile_withdraws_previously_ingested_doc_tasks(tmp_path: Path):
    """A store polluted by the old parser self-heals on the next reconcile:
    doc bullets no longer parse as requests, so those open tasks withdraw."""
    case = tmp_path / "case"
    case.mkdir()
    polluted = (
        "## Investigation Requests\n\n- Real question?\n\n"
        "<!--\n  - investigation_tasks.json  (task lifecycle)\n-->\n"
    )
    case_md = case / "CASE.md"
    case_md.write_text(polluted, encoding="utf-8")
    reconcile_case_md(case, persist=True)
    # Simulate the old-parser pollution directly in the store.
    store = load_tasks(case)
    from core.investigation_tasks import _make_task, save_tasks
    junk = _make_task(store, "investigation_tasks.json  (task lifecycle)")
    store["tasks"].append(junk)
    save_tasks(case, store)

    r = reconcile_case_md(case, persist=True)
    by_id = {t["id"]: t for t in load_tasks(case)["tasks"]}
    assert junk["id"] in r["dropped"]
    assert by_id[junk["id"]]["status"] == "dropped"
    real = [t for t in by_id.values() if t["text"] == "Real question?"]
    assert real and real[0]["status"] == "open"


def test_reconcile_exact_match_new_and_extended_text(tmp_path: Path):
    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "# Case\n\n## Investigation Requests\n\n"
        "- Investigate Host A\n",
        encoding="utf-8",
    )
    r1 = reconcile_case_md(case, persist=True, case_id="T")
    assert r1["counts"]["added"] == 1
    assert len(r1["added"]) == 1
    tid = r1["added"][0]

    # Same text → match, no new task
    r2 = reconcile_case_md(case, persist=True)
    assert r2["counts"]["added"] == 0
    assert tid in r2["matched"]

    # Extended wording → new task (no fuzzy merge)
    (case / "CASE.md").write_text(
        "# Case\n\n## Investigation Requests\n\n"
        "- Investigate Host A\n"
        "- Investigate Host A for persistence\n",
        encoding="utf-8",
    )
    r3 = reconcile_case_md(case, persist=True)
    assert r3["counts"]["added"] == 1
    assert len(load_tasks(case)["tasks"]) == 2


def test_withdraw_removed_open_keep_answered(tmp_path: Path):
    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Task one\n- Task two\n",
        encoding="utf-8",
    )
    r1 = reconcile_case_md(case, persist=True)
    ids = r1["added"]
    assert len(ids) == 2
    from core.claim_graph import add_claim
    cid = add_claim(case, "Task one was established by evidence.",
                    confidence="LIKELY", enforce_validation=False)["node_id"]
    assert update_task(case, ids[0], status="answered",
                       related_claim_ids=[cid])["success"]

    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Task two\n",
        encoding="utf-8",
    )
    r2 = reconcile_case_md(case, persist=True)
    store = load_tasks(case)
    by_id = {t["id"]: t for t in store["tasks"]}
    assert by_id[ids[0]]["status"] == "answered"  # history preserved
    assert by_id[ids[1]]["status"] != "dropped"  # still in CASE.md
    # Task one removed while answered → stays answered; if it were open it'd drop
    # Add a third open then remove it
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Task two\n- Task three\n",
        encoding="utf-8",
    )
    r3 = reconcile_case_md(case, persist=True)
    tid3 = r3["added"][0]
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Task two\n",
        encoding="utf-8",
    )
    r4 = reconcile_case_md(case, persist=True)
    assert tid3 in r4["dropped"]
    assert load_tasks(case)["tasks"]
    by_id = {t["id"]: t for t in load_tasks(case)["tasks"]}
    assert by_id[tid3]["status"] == "dropped"


def test_edit_wording_creates_new_task_drops_old_no_fuzzy_merge(tmp_path: Path):
    """Reword → new task + old dropped; never silent merge."""
    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Investigate Host A\n",
        encoding="utf-8",
    )
    r1 = reconcile_case_md(case, persist=True)
    old_id = r1["added"][0]
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n"
        "- Investigate Host A for persistence\n",
        encoding="utf-8",
    )
    r2 = reconcile_case_md(case, persist=True)
    assert len(r2["added"]) == 1
    new_id = r2["added"][0]
    assert new_id != old_id
    assert old_id in r2["dropped"]
    by_id = {t["id"]: t for t in load_tasks(case)["tasks"]}
    assert by_id[old_id]["status"] == "dropped"
    assert by_id[old_id].get("superseded_by") in ("", None)
    assert by_id[new_id]["status"] == "open"
    assert "persistence" in by_id[new_id]["text"]


def test_supersede_task_explicit_link(tmp_path: Path):
    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Investigate Host A\n",
        encoding="utf-8",
    )
    r1 = reconcile_case_md(case, persist=True)
    old_id = r1["added"][0]
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n"
        "- Investigate Host A for persistence\n",
        encoding="utf-8",
    )
    r2 = reconcile_case_md(case, persist=True)
    new_id = r2["added"][0]
    out = supersede_task(case, old_id, new_id)
    assert out["success"] is True
    by_id = {t["id"]: t for t in load_tasks(case)["tasks"]}
    assert by_id[old_id]["status"] == "dropped"
    assert by_id[old_id]["superseded_by"] == new_id


def test_load_migrates_withdrawn_to_dropped(tmp_path: Path):
    case = tmp_path / "case"
    case.mkdir()
    atlas = case / ".atlas"
    atlas.mkdir()
    (atlas / "investigation_tasks.json").write_text(
        '{"schema_version":"1.0","case_id":"T","next_id":2,"tasks":['
        '{"id":"task-0001","text":"Old","status":"withdrawn",'
        '"related_claim_ids":[],"created_at":"t","updated_at":"t"}]}',
        encoding="utf-8",
    )
    store = load_tasks(case)
    assert store["tasks"][0]["status"] == "dropped"
    # Persist rewrite so on-disk no longer carries the legacy enum.
    on_disk = (atlas / "investigation_tasks.json").read_text(encoding="utf-8")
    assert '"dropped"' in on_disk
    assert '"withdrawn"' not in on_disk


def test_derived_not_withdrawn(tmp_path: Path):
    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Investigate Host B\n",
        encoding="utf-8",
    )
    reconcile_case_md(case, persist=True)
    d = add_derived_task(
        case,
        "[derived] Re-check Host A for staging indicators",
    )
    assert d["created"] is True
    reconcile_case_md(case, persist=True)
    store = load_tasks(case)
    derived = [t for t in store["tasks"] if t["id"] == d["task"]["id"]][0]
    assert derived["status"] == "open"


def test_reopen_via_related_claims(tmp_path: Path):
    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Was Host A compromised?\n",
        encoding="utf-8",
    )
    r = reconcile_case_md(case, persist=True)
    tid = r["added"][0]
    from core.claim_graph import add_claim
    cid = add_claim(case, "Host A was compromised.", confidence="LIKELY",
                    enforce_validation=False)["node_id"]
    assert update_task(case, tid, status="answered",
                       related_claim_ids=[cid])["success"]
    out = reopen_tasks_for_claims(case, [cid])
    assert tid in out["reopened"]
    assert load_tasks(case)["tasks"][0]["status"] == "reopened"


def test_link_claim_to_sole_open_task(tmp_path: Path):
    from core.investigation_tasks import link_claim_to_tasks

    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Was workstation WS01 compromised?\n",
        encoding="utf-8",
    )
    r = reconcile_case_md(case, persist=True)
    tid = r["added"][0]
    out = link_claim_to_tasks(
        case,
        "C0001",
        statement="Suspicious PowerShell on unrelated host",
        host="OTHER",
    )
    # Sole open inbox task always receives the claim.
    assert tid in out["linked"]
    t = load_tasks(case)["tasks"][0]
    assert "C0001" in t["related_claim_ids"]
    assert t["status"] == "in_progress"


def test_link_claim_token_overlap_not_wrong_task(tmp_path: Path):
    from core.investigation_tasks import link_claim_to_tasks

    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n"
        "- Investigate lateral movement from user01\n"
        "- Review VPN authentication failures\n",
        encoding="utf-8",
    )
    reconcile_case_md(case, persist=True)
    out = link_claim_to_tasks(
        case,
        "C0009",
        statement="user01 authenticated to FILESRV02 via RDP (lateral movement)",
        host="FILESRV02",
    )
    store = load_tasks(case)
    by_id = {t["id"]: t for t in store["tasks"]}
    linked = set(out["linked"])
    assert linked
    # Must hit the lateral/user01 task; VPN-only task should stay unlinked
    # unless overlap is strong enough (vpn not in statement).
    for tid in linked:
        assert "lateral" in by_id[tid]["text"].casefold() or "user01" in by_id[tid]["text"].casefold()
    vpn = [t for t in store["tasks"] if "VPN" in t["text"]][0]
    assert "C0009" not in (vpn.get("related_claim_ids") or [])


def test_plane_a_reconciles_tasks(tmp_path: Path):
    case = tmp_path / "case"
    ev = case / "evidence"
    ev.mkdir(parents=True)
    (ev / "a.txt").write_bytes(b"x")
    (case / "CASE.md").write_text(
        "**Case ID** Demo\n\n## Investigation Requests\n\n"
        "- Determine compromise\n",
        encoding="utf-8",
    )
    result = plane_a_scan(case, persist=True)
    assert result["success"]
    tr = result.get("task_reconcile") or {}
    assert tr.get("counts", {}).get("added", 0) >= 1
    assert (case / ".atlas" / "investigation_tasks.json").is_file()
    assert (case / ".atlas" / "investigation_plan.json").is_file()
    plan = result.get("investigation_plan") or {}
    assert plan.get("steps")
    assert (case / ".atlas" / "rerun_brief.md").is_file()
    brief = (case / ".atlas" / "rerun_brief.md").read_text(encoding="utf-8")
    assert "Investigation Tasks" in brief
    assert "Investigation Plan" in brief


def test_scaffold_creates_tasks_file(tmp_path: Path):
    case = tmp_path / "case"
    (case / "evidence").mkdir(parents=True)
    (case / "CASE.md").write_text("**Case ID** X\n", encoding="utf-8")
    r = ensure_atlas_scaffold(case, case_id="X")
    assert "investigation_tasks.json" in r["created"]
    assert (case / ".atlas" / "investigation_tasks.json").is_file()


def _seed_two_requests(case: Path) -> dict:
    """Case with two parsed requests, one of them in_progress with a claim."""
    (case / "evidence").mkdir(parents=True, exist_ok=True)
    (case / "CASE.md").write_text(
        "**Case ID:** PROBE-1\n\n## Investigation Requests\n\n"
        "- Determine whether the workstation was compromised.\n"
        "- Identify the initial access vector.\n",
        encoding="utf-8")
    reconcile_case_md(case, persist=True)
    store = load_tasks(case)
    store["tasks"][0]["status"] = "in_progress"
    store["tasks"][0]["related_claim_ids"] = ["CL-1", "CL-2"]
    (case / ".atlas" / "investigation_tasks.json").write_text(
        json.dumps(store), encoding="utf-8")
    add_derived_task(case, "revisit the registry hive when the image lands")
    return load_tasks(case)


def test_unparsable_case_md_does_not_wipe_the_queue(tmp_path: Path):
    """Nothing parsed is not "every line removed".

    An empty, absent, renamed-heading or prose-only CASE.md yields zero
    requests. Dropping on that wiped the whole actionable queue — in_progress
    tasks and their related_claim_ids included — on the hot path of every run
    (agent/cli.py -> plane_a_scan -> reconcile_case_md), and said nothing.
    A brief written as prose parses to zero requests, so this path is an
    ordinary one.
    """
    for name, body in (
            ("empty", ""),
            ("prose_only", "**Case ID:** PROBE-1\n\n## Scope\n\nOne host.\n"),
            ("absent", None),
    ):
        case = tmp_path / name
        case.mkdir()
        before = _seed_two_requests(case)
        if body is None:
            (case / "CASE.md").unlink()
        else:
            (case / "CASE.md").write_text(body, encoding="utf-8")

        reconcile_case_md(case, persist=True)
        after = load_tasks(case)

        assert [t["status"] for t in after["tasks"]] == \
               [t["status"] for t in before["tasks"]], name
        assert not [t for t in after["tasks"] if t["status"] == "dropped"], name
        kept = next(t for t in after["tasks"] if t["status"] == "in_progress")
        assert kept["related_claim_ids"] == ["CL-1", "CL-2"], name


def test_removed_request_line_still_drops_its_task(tmp_path: Path):
    """The guard must not disable the rule it guards: a line that really was
    removed still drops exactly its own task, and only that one."""
    case = tmp_path / "case"
    case.mkdir()
    _seed_two_requests(case)
    (case / "CASE.md").write_text(
        "**Case ID:** PROBE-1\n\n## Investigation Requests\n\n"
        "- Determine whether the workstation was compromised.\n",
        encoding="utf-8")

    r = reconcile_case_md(case, persist=True)
    after = load_tasks(case)
    dropped = [t for t in after["tasks"] if t["status"] == "dropped"]
    assert len(dropped) == 1, r
    assert "initial access vector" in dropped[0]["text"]


def test_add_derived_task_applies_the_prefix_itself(tmp_path: Path):
    """The prefix is what stops reconcile from dropping a derived task, so it
    cannot depend on each caller remembering it — only derived_revisit.py did."""
    case = tmp_path / "case"
    (case / "evidence").mkdir(parents=True)
    (case / "CASE.md").write_text("**Case ID:** P\n", encoding="utf-8")

    plain = add_derived_task(case, "no prefix from the caller")["task"]["text"]
    assert plain.lower().startswith(DERIVED_PREFIX)

    already = add_derived_task(
        case, f"{DERIVED_PREFIX} already prefixed")["task"]["text"]
    assert already.lower().count(DERIVED_PREFIX) == 1


def test_a_supersession_carries_the_task_link_to_the_successor(tmp_path: Path):
    """A question answered by a belief stays answered by the belief that
    replaces it; without the carried link the task was reopened at close-out
    and the report read "not answered" beside a current finding."""
    from core import claim_graph as cg
    from core.investigation_tasks import carry_links_on_supersede, repair_unsupported_answers
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Malware: whether the machine carries a trojan\n",
        encoding="utf-8")
    tid = reconcile_case_md(case, persist=True)["added"][0]
    old = cg.add_claim(case, statement="ClamAV flagged a trojan in helper.dll on the machine",
                       confidence="LIKELY")["node_id"]
    new = cg.add_claim(case, statement="ClamAV flagged the trojan Win.Trojan.Example-9 in helper.dll on the machine",
                       confidence="LIKELY")["node_id"]
    assert update_task(case, tid, status="answered", related_claim_ids=[old])["success"]
    assert cg.supersede(case, old, new, reason="re-recorded with the signature name")["success"]
    task = {t["id"]: t for t in load_tasks(case)["tasks"]}[tid]
    assert new in task["related_claim_ids"] and old in task["related_claim_ids"]
    assert task["status"] == "answered"
    assert repair_unsupported_answers(case) == []
    # idempotent and inert for unrelated ids
    assert carry_links_on_supersede(case, old, new) == []
    assert carry_links_on_supersede(case, "C9999", new) == []


class TestRequestItems:
    """A request wrapped over several lines is one request; its nested
    bullets are its children; its first physical line is remembered so a
    store written by an earlier reader is recognised."""

    MD = (
        "# Case: X\n\n**Case ID:** X\n\n## Investigation Requests\n\n"
        "1. **Device and system baseline** — image integrity, operating system, install date, timezone,\n"
        "   registered owner, computer name, primary domain, last shutdown, accounts.\n"
        "2. **Who used it** — main and last user.\n"
        "   - the account that binds to the named person\n"
        "   - the artefact that shows it,\n"
        "     across two lines\n"
        "3. Malware — whether the machine carries viruses.\n"
        "lazy continuation of the third item\n"
        "\n"
        "Prose after a blank line is guidance, not a request.\n"
        "4. The last one.\n"
        "## Why this case\n"
        "- not a request\n"
    )

    def test_wrapped_items_children_and_first_lines(self):
        items = parse_case_request_items(self.MD)
        texts = [i["text"] for i in items]
        assert texts == [
            "Device and system baseline — image integrity, operating system, install date, timezone, "
            "registered owner, computer name, primary domain, last shutdown, accounts.",
            "Who used it — main and last user.",
            "Malware — whether the machine carries viruses. lazy continuation of the third item",
            "The last one.",
        ]
        assert items[0]["first_line"] == ("Device and system baseline — image integrity, operating system, "
                                          "install date, timezone,")
        assert items[1]["children"] == ["the account that binds to the named person",
                                        "the artefact that shows it, across two lines"]
        assert items[2]["children"] == [] and items[3]["first_line"] == "The last one."
        assert parse_case_requests(self.MD) == texts

    @pytest.mark.skipif(not DEVTOOLS_SHIPPED, reason=NO_DEV_DATA)
    def test_the_benchmark_briefs_parse_whole(self):
        import glob
        root = Path(__file__).resolve().parents[2]
        wrapped = 0
        for f in sorted(glob.glob(str(root / "benchmarks" / "*" / "CASE.md"))):
            for item in parse_case_request_items(Path(f).read_text(encoding="utf-8")):
                assert not item["text"].rstrip().endswith((",", "—", "-", " and", " plus", " or")), (f, item["text"])
                wrapped += item["first_line"] != item["text"]
        assert wrapped >= 1

    def test_the_demo_briefs_parse_whole(self):
        import glob
        root = Path(__file__).resolve().parents[2]
        # Briefs without wrapped items read as written: their first
        # line is their text.
        for f in sorted(glob.glob(str(root / "demo-cases" / "*" / "CASE.md"))) + [str(root / "case-template" / "CASE.md")]:
            for item in parse_case_request_items(Path(f).read_text(encoding="utf-8")):
                assert item["first_line"] == item["text"], (f, item["text"])


class TestTruncatedTaskMigration:
    def _store(self, case, text, status, claims):
        (case / ".atlas").mkdir(parents=True, exist_ok=True)
        store = {"schema_version": "1.0", "case_id": "X", "next_id": 2, "tasks": [{
            "id": "task-0001", "text": text, "status": status, "related_claim_ids": claims,
            "superseded_by": "", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"}]}
        (case / ".atlas" / "investigation_tasks.json").write_text(json.dumps(store), encoding="utf-8")

    def test_a_task_holding_the_first_line_takes_the_whole_request(self, tmp_path: Path):
        case = tmp_path / "X"
        case.mkdir()
        (case / "CASE.md").write_text(
            "**Case ID:** X\n\n## Investigation Requests\n"
            "1. **Baseline** — operating system, install date, timezone,\n"
            "   registered owner and accounts.\n", encoding="utf-8")
        self._store(case, "Baseline — operating system, install date, timezone,", "answered", ["C0003"])
        r = reconcile_case_md(case)
        assert r["extended"] == ["task-0001"] and r["added"] == [] and r["dropped"] == []
        tasks = r["tasks"]
        assert len(tasks) == 1
        t = tasks[0]
        assert t["text"] == "Baseline — operating system, install date, timezone, registered owner and accounts."
        assert t["status"] == "reopened" and t["related_claim_ids"] == ["C0003"]
        assert "text extended" in t["note"]
        # Idempotent: the next reconcile matches by fingerprint.
        r2 = reconcile_case_md(case)
        assert r2["extended"] == [] and r2["matched"] == ["task-0001"]

    def test_an_open_task_is_extended_without_reopening(self, tmp_path: Path):
        case = tmp_path / "X"
        case.mkdir()
        (case / "CASE.md").write_text(
            "**Case ID:** X\n\n## Investigation Requests\n"
            "- USB key — recover content by carving; two carrier images hold\n"
            "  steganographic payloads.\n", encoding="utf-8")
        self._store(case, "USB key — recover content by carving; two carrier images hold", "in_progress", [])
        r = reconcile_case_md(case)
        assert r["extended"] == ["task-0001"] and r["tasks"][0]["status"] in ("open", "in_progress")
        assert [p["text"] for p in r["tasks"][0]["parts"]]

    def test_a_reworded_request_is_a_new_task_as_before(self, tmp_path: Path):
        case = tmp_path / "X"
        case.mkdir()
        (case / "CASE.md").write_text(
            "**Case ID:** X\n\n## Investigation Requests\n- Determine the initial access vector.\n",
            encoding="utf-8")
        self._store(case, "Determine the initial access", "open", [])
        r = reconcile_case_md(case)
        assert r["extended"] == [] and len(r["added"]) == 1


def test_an_observation_answers_a_baseline_part_and_a_bare_part_value_is_refused(tmp_path):
    """A reading from the system baseline states a fact as well as a claim
    does: it answers the part whose value it carries. A value typed into
    the part update is not evidence and is refused with the shape to use."""
    from core.claim_graph import add_observation
    from core.investigation_tasks import load_tasks, reconcile_case_md, update_task
    case = tmp_path / "CASE"
    (case / ".atlas").mkdir(parents=True)
    (case / "CASE.md").write_text("**Case ID:** CASE\n\n## Investigation Requests\n"
                                  "- Baseline — the operating system and the time zone of the workstation.\n", encoding="utf-8")
    reconcile_case_md(case)
    tid = load_tasks(case)["tasks"][0]["id"]
    o1 = add_observation(case, "The installation on ws01 runs Windows 10 Pro (10.0 build 19045 Professional).",
                         confidence="CONFIRMED", host="WS01", attrs={"baseline": "os.product"})["node_id"]
    o2 = add_observation(case, "The time zone of the installation on ws01 is W. Europe Standard Time (TimeZoneKeyName, bias -60 minutes).",
                         confidence="CONFIRMED", host="WS01", attrs={"baseline": "time.zone"})["node_id"]
    r = update_task(case, tid, status="answered", related_claim_ids=[o1, o2])
    assert r.get("success"), r
    task = r["task"]
    assert task["status"] == "answered"
    assert {p["status"] for p in task["parts"]} == {"answered"}
    bad = update_task(case, tid, status="answered", related_claim_ids=[o1, o2], parts={"p1": "Windows 10 Pro"})
    assert not bad.get("success") and "takes an object" in bad["error"]


def test_answer_candidates_list_conclusions_then_claims_before_readings(tmp_path):
    """A baseline's CONFIRMED readings never push the analyst's own beliefs
    off the candidate list offered back on a refused close."""
    from core.claim_graph import add_claim, add_observation
    from core.investigation_tasks import answer_candidates
    case = tmp_path / "CASE"
    (case / ".atlas").mkdir(parents=True)
    (case / "CASE.md").write_text("**Case ID:** CASE\n", encoding="utf-8")
    for n in range(10):
        add_observation(case, f"The reading {n} of the installation on ws01 is value {n}.",
                        confidence="CONFIRMED", host="WS01", attrs={"baseline": f"x.{n}"})
    claims = [add_claim(case, f"Claim {n} about ws01 was established by evidence.", confidence="LIKELY", host="WS01")["node_id"]
              for n in range(3)]
    offered = answer_candidates(case)
    assert len(offered) == 8
    assert all(any(line.startswith(c + " ") for line in offered[:3]) for c in claims)
    assert all("The reading" in line for line in offered[3:])


def test_a_refused_close_offers_the_reading_that_answers_the_open_part_first(tmp_path):
    """The candidates on a refusal lead with the beliefs that carry a value the
    open parts ask for, whatever their kind, so a baseline reading reaches the
    model even when claims would fill the list."""
    from core.claim_graph import add_claim, add_observation
    from core.investigation_tasks import answer_candidates, load_tasks, reconcile_case_md, update_task
    case = tmp_path / "CASE"
    (case / ".atlas").mkdir(parents=True)
    (case / "CASE.md").write_text("**Case ID:** CASE\n\n## Investigation Requests\n"
                                  "- Baseline — both operating systems of the estate.\n", encoding="utf-8")
    reconcile_case_md(case)
    tid = load_tasks(case)["tasks"][0]["id"]
    for n in range(9):
        add_claim(case, f"Claim {n} about ws01 was established by evidence.", confidence="CONFIRMED", host="WS01")
    o = add_observation(case, "The operating system of the installation on ws01 is Windows 10 Pro (10.0 build 19045).",
                        confidence="CONFIRMED", host="WS01", attrs={"baseline": "os.product"})["node_id"]
    parts = load_tasks(case)["tasks"][0]["parts"]
    offered = answer_candidates(case, parts=parts)
    assert offered and offered[0].startswith(o + " ")
    r = update_task(case, tid, status="answered", related_claim_ids=[])
    assert not r.get("success") and r["candidates"][0].startswith(o + " ")
    r = update_task(case, tid, status="answered", related_claim_ids=[o])
    assert r.get("success") and r["task"]["parts"][0]["status"] == "answered"


_FENCED_BRIEF = (
    "# Case CASE-A\n"
    "\n"
    "## What you already know\n"
    "\n"
    "- CORP-DC01 is the admin jump host.\n"
    "\n"
    "```\n"
    "2031-03-04 10:02 logon jane.doe CORP-DC01\n"
    "\n"
    "## Investigation Requests\n"
    "\n"
    "1. Which account logged on to CORP-DC01?\n"
    "2. When did the copy start?\n"
)


class TestUnclosedFence:
    """A block that never closes hides everything after it from the parsers;
    the helper says where, and what it hides."""

    def test_names_the_opening_line_and_what_it_hides(self):
        from core.investigation_tasks import unclosed_fence
        fence = unclosed_fence(_FENCED_BRIEF)
        assert fence["line"] == 7
        assert "## Investigation Requests" in fence["hidden"]
        assert fence["hidden_requests"] == 2

    def test_closed_blocks_and_fences_in_comments_are_quiet(self):
        from core.investigation_tasks import unclosed_fence
        closed = _FENCED_BRIEF.replace("CORP-DC01\n\n## Inv", "CORP-DC01\n```\n\n## Inv")
        assert unclosed_fence(closed) is None
        assert unclosed_fence("<!--\n```\n-->\n## Investigation Requests\n\n- One?\n") is None

    def test_numbering_is_the_files_own_across_a_comment(self):
        from core.investigation_tasks import unclosed_fence
        brief = "<!-- a two-line\n     comment -->\n```\n## Investigation Requests\n- One?\n"
        assert unclosed_fence(brief)["line"] == 3

    def test_a_trailing_paste_that_hides_nothing_is_quiet(self):
        from core.investigation_tasks import unclosed_fence
        assert unclosed_fence("## Investigation Requests\n\n- One?\n\n```\nlog line\nlog line\n") is None

    def test_reconcile_drops_no_task_the_block_hides(self, tmp_path: Path):
        case = tmp_path / "case"
        case.mkdir()
        three = ("## Investigation Requests\n\n- Which account logged on to CORP-DC01?\n"
                 "- When did the copy start?\n- Was data sent to 203.0.113.9?\n")
        (case / "CASE.md").write_text(three, encoding="utf-8")
        reconcile_case_md(case, persist=True)
        hidden = three.replace("- When did", "```\n- When did")
        (case / "CASE.md").write_text(hidden, encoding="utf-8")
        r = reconcile_case_md(case, persist=True)
        assert r["dropped"] == [] and r["drops_skipped"] is True
        assert r["unclosed_fence"]["line"] == 4
        assert all(t["status"] != "dropped" for t in load_tasks(case)["tasks"])


class TestThematicBreaksAreNoRequests:
    """A CommonMark thematic break (`* * *`, `- - -`, `***`) separates; it is never a request, a request's
    continuation or a child, at any indentation."""

    BRIEF = ("**Case ID:** CASE-A\n\n## Investigation Requests\n"
             "- Was data taken from CORP-FS01?\n* * *\n"
             "- Who logged on to CORP-WS01?\n  - over which protocol\n- - -\n"
             "1. Which tools ran?\n    * * *\n"
             "* item with a star\n\t- - -\n***\n")

    def test_breaks_create_no_request_and_end_the_item_above(self):
        assert parse_case_requests(self.BRIEF) == [
            "Was data taken from CORP-FS01?", "Who logged on to CORP-WS01?", "Which tools ran?",
            "item with a star"]
        children = {i["text"]: i["children"] for i in parse_case_request_items(self.BRIEF)}
        assert children["Who logged on to CORP-WS01?"] == ["over which protocol"]
        assert children["Which tools ran?"] == []

    def test_a_reconciled_brief_holds_no_break_task(self, tmp_path):
        case = tmp_path / "CASE-A"
        (case / ".atlas").mkdir(parents=True)
        (case / "CASE.md").write_text(self.BRIEF, encoding="utf-8")
        reconcile_case_md(case)
        texts = [t["text"] for t in load_tasks(case)["tasks"]]
        assert "* *" not in texts and "- -" not in texts and len(texts) == 4


def test_link_claim_never_touches_the_parts(tmp_path: Path):
    """Record-time linking links the belief and leaves the parts exactly as
    they were: only the analyst's own update closes a part."""
    import copy
    from core.claim_graph import add_claim
    from core.investigation_tasks import link_claim_to_tasks

    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Which host was compromised first and when?\n",
        encoding="utf-8",
    )
    tid = reconcile_case_md(case, persist=True)["added"][0]
    before = copy.deepcopy(load_tasks(case)["tasks"][0]["parts"])
    assert before and all(p["status"] == "open" for p in before)
    cid = add_claim(case, "Host CORP-WS07 was compromised first, on 2031-02-04 10:00 UTC, by a phishing attachment.",
                    confidence="LIKELY", host="CORP-WS07")["node_id"]
    out = link_claim_to_tasks(case, cid, statement="Host CORP-WS07 was compromised first, on 2031-02-04 10:00 UTC, "
                                                   "by a phishing attachment.", host="CORP-WS07")
    assert tid in out["linked"]
    t = load_tasks(case)["tasks"][0]
    assert t["status"] == "in_progress" and t["related_claim_ids"] == [cid]
    assert t["parts"] == before


def test_a_parts_only_close_of_a_host_gate_limits_the_hosts_other_parts_in_the_same_call(tmp_path: Path):
    """A per-host gate answered "not affected" by an absence finding is an
    analyst binding; the host's other standard parts are limited in the same
    update, however the call is shaped."""
    from core import request_parts as rp
    from core.claim_graph import add_claim
    from core.investigation_tasks import save_tasks, update_task

    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- What happened on the hosts?\n", encoding="utf-8")
    reconcile_case_md(case, persist=True)
    store = load_tasks(case)
    t = store["tasks"][0]
    std = rp.standard_parts(t["text"], ["CORP-WS01", "CORP-WS02"])
    t["parts"] = [p for p in t.get("parts") or [] if p.get("kind") == "umbrella"] + std
    save_tasks(case, store)
    gate = next(p for p in std if p.get("gate") and p.get("host") == "CORP-WS02")
    cid = add_claim(case, "No evidence of attacker activity was found on CORP-WS02: its event logs, prefetch "
                          "and registry show no intrusion.", confidence="LIKELY", host="CORP-WS02")["node_id"]
    r = update_task(case, t["id"], parts={gate["id"]: {"claim_ids": [cid]}})
    assert r.get("success"), r
    after = load_tasks(case)["tasks"][0]["parts"]
    ws02 = [p for p in after if p.get("host") == "CORP-WS02"]
    assert next(p for p in ws02 if p.get("gate"))["status"] == "answered"
    assert all(p["status"] == "limited" for p in ws02 if not p.get("gate"))
    assert all(p["status"] == "open" for p in after if p.get("host") == "CORP-WS01")


def test_a_progress_note_closes_nothing_and_only_the_links_a_close_names_mark_a_part(tmp_path: Path, monkeypatch):
    """A status-only progress note leaves the parts as they are, record-time
    links or not. A close may answer a part from the task's stored links;
    that part carries no ``closed_by``. The close that names the belief
    marks the part the analyst's. (The old path: ATLAS_PART_GATE_STRUCTURAL
    off.)"""
    from core.claim_graph import add_claim
    from core.investigation_tasks import link_claim_to_tasks, update_task
    monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")

    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- Which host was compromised first?\n",
        encoding="utf-8",
    )
    tid = reconcile_case_md(case, persist=True)["added"][0]
    cid = add_claim(case, "Host CORP-WS07 was compromised first, by a phishing attachment.",
                    confidence="LIKELY", host="CORP-WS07")["node_id"]
    link_claim_to_tasks(case, cid, statement="Host CORP-WS07 was compromised first, by a phishing attachment.",
                        host="CORP-WS07")
    assert all(p["status"] == "open" for p in load_tasks(case)["tasks"][0]["parts"])

    update_task(case, tid, status="in_progress")
    t = load_tasks(case)["tasks"][0]
    assert t["status"] == "in_progress" and all(p["status"] == "open" for p in t["parts"])

    update_task(case, tid, status="answered")
    parts = load_tasks(case)["tasks"][0]["parts"]
    assert [p["status"] for p in parts] == ["answered"] and parts[0]["claim_ids"] == [cid]
    assert "closed_by" not in parts[0]

    update_task(case, tid, status="answered", related_claim_ids=[cid])
    t = load_tasks(case)["tasks"][0]
    assert t["related_claim_ids"] == [cid] and t["parts"][0]["closed_by"] == "analyst"


class TestTheBriefsMainQuestionIsTracked:
    """A brief's CASE_QUESTION marker is Atlas's objective line. It is a
    tracked task beside the requests, and the only one when the brief lists
    no requests; a request that repeats it is not doubled."""

    QUESTION = ("Establish who copied the payroll export from CORP-WS01 and where it went, "
                "and whether jane.doe's account was used.")

    def _case(self, tmp_path: Path, md: str) -> Path:
        case = tmp_path / "CASE-A"
        case.mkdir(parents=True)
        (case / "CASE.md").write_text(md, encoding="utf-8")
        return case

    def test_a_bare_brief_with_only_the_marker_gets_one_task(self, tmp_path: Path):
        case = self._case(tmp_path, f"# Case: CASE-A\n\n## CASE_QUESTION: {self.QUESTION}\n")
        r = reconcile_case_md(case, persist=True)
        assert [t["text"] for t in r["tasks"]] == [self.QUESTION]

    def test_the_marker_leads_the_requests_in_every_written_form(self, tmp_path: Path):
        for i, line in enumerate((f"CASE_QUESTION: {self.QUESTION}",
                                  f"**CASE_QUESTION:** {self.QUESTION}",
                                  f"**CASE_QUESTION: {self.QUESTION}**")):
            case = self._case(tmp_path / str(i), (
                "# Case: CASE-A\n\n### Case Question\n\n" + line + "\n\n"
                "## Investigation Requests\n\n"
                "1. When was the export first opened?\n"
                "2. Which account ran the copy?\n"))
            r = reconcile_case_md(case, persist=True)
            assert [t["text"] for t in r["tasks"]] == [
                self.QUESTION, "When was the export first opened?", "Which account ran the copy?"], line

    def test_beside_requests_the_question_is_one_obligation_a_bare_one_is_split(self, tmp_path: Path):
        reqs = "## Investigation Requests\n\n1. When was the export first opened?\n"
        beside = reconcile_case_md(self._case(tmp_path / "a", f"CASE_QUESTION: {self.QUESTION}\n\n{reqs}"),
                                   persist=True)["tasks"][0]
        assert [(p["text"], p["type"]) for p in beside["parts"]] == [(self.QUESTION, "narrative")]
        bare = reconcile_case_md(self._case(tmp_path / "b", f"CASE_QUESTION: {self.QUESTION}\n"),
                                 persist=True)["tasks"][0]
        assert len(bare["parts"]) > 1
        # The brief gains requests later: the question becomes one part.
        (tmp_path / "b" / "CASE-A" / "CASE.md").write_text(f"CASE_QUESTION: {self.QUESTION}\n\n{reqs}",
                                                          encoding="utf-8")
        again = reconcile_case_md(tmp_path / "b" / "CASE-A", persist=True)["tasks"]
        assert len(again[0]["parts"]) == 1 and len(again) == 2

    def test_the_whole_question_is_answered_by_a_belief_that_speaks_to_it(self):
        from core import request_parts as rp
        t = {"text": self.QUESTION, "status": "open", "related_claim_ids": []}
        rp.ensure_parts(t, whole=True)
        node = {"id": "C1", "kind": "claim", "status": "active", "host": "CORP-WS01",
                "statement": ("jane.doe copied the payroll export from CORP-WS01 to a USB drive on "
                              "2031-03-04; her account was used for the copy.")}
        assert rp.assign(t, {"C1": node}, ["C1"], lenient=True) == ["p1"]

    def test_a_question_the_requests_repeat_is_one_task(self, tmp_path: Path):
        case = self._case(tmp_path, (
            f"## CASE_QUESTION: {self.QUESTION}\n\n## Investigation Requests\n\n- {self.QUESTION}\n"))
        assert len(reconcile_case_md(case, persist=True)["tasks"]) == 1

    def test_a_brief_without_a_store_still_names_its_question_as_the_objective(self, tmp_path: Path):
        from types import SimpleNamespace
        from agent.cli import _resolve_case_question
        case = self._case(tmp_path, f"## CASE_QUESTION: {self.QUESTION}\n")
        assert _resolve_case_question(SimpleNamespace(question=None), case) == self.QUESTION


def test_a_refused_part_refuses_only_itself_and_the_reply_prints_the_stored_state(tmp_path: Path):
    """Each part of a call is judged on its own: a refused part is put
    back, the parts that held are stored, the reply gives a verdict per
    part, and the parts it prints are the stored ones. Sent again
    unchanged the call sets nothing new; corrected, it settles the rest."""
    from core import request_parts as rp
    from core.investigation_tasks import save_tasks, tasks_path, update_task

    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- What happened on the hosts?\n\nThe mail server is out of scope.\n",
        encoding="utf-8")
    reconcile_case_md(case, persist=True)
    store = load_tasks(case)
    t = store["tasks"][0]
    std = rp.standard_parts(t["text"], ["CORP-WS01"])
    t["parts"] = [p for p in t.get("parts") or [] if p.get("kind") == "umbrella"] + std
    save_tasks(case, store)
    ids = [p["id"] for p in std if not p.get("gate")][:3]
    assert len(ids) == 3
    held = {"limitation": {"basis": "out_of_scope",
                           "reason": "the brief excludes the mail server, the only source for this part"}}
    sent = {ids[0]: held, ids[1]: held, ids[2]: {"limitation": {"basis": "guessed", "reason": "x" * 30}}}
    r = update_task(case, t["id"], parts=sent)
    assert not r.get("success") and r.get("gate") == "task_part_limitation", r
    # Each outcome once, in the error: the verdict per part, the saved lines.
    verdicts = [f"{ids[0]} saved", f"{ids[1]} saved", f"{ids[2]} refused (stays open)", "the task is 'partial'"]
    saved = [f"{ids[0]} limited: out_of_scope", f"{ids[1]} limited: out_of_scope"]
    assert r["error"].startswith("; ".join(verdicts) + "; saved by this call: " + ", ".join(saved) + ". ")
    assert not {"verdicts", "saved", "refused"} & set(r)
    assert f"{ids[2]}: limitation basis must be one of" in r["error"] and "Nothing was recorded" not in r["error"]
    stored = load_tasks(case)["tasks"][0]
    after = {p["id"]: p for p in stored["parts"]}
    assert [after[i]["status"] for i in ids] == ["limited", "limited", "open"] and stored["status"] == "partial"
    lines = dict(zip((p["id"] for p in stored["parts"]), rp.summary_lines(stored), strict=True))
    assert sorted(r["parts"]) == sorted(lines.values())
    assert r["parts"].index(lines[ids[2]]) < r["parts"].index(lines[ids[0]])      # the open part first
    # The same call again: the two parts stand, nothing new, the file untouched.
    before = tasks_path(case).read_bytes()
    again = update_task(case, t["id"], parts=sent)
    assert again["error"].startswith(f"{ids[0]} stands as stored; {ids[1]} stands as stored; {ids[2]} refused "
                                     "(stays open); saved by this call: nothing new. ")
    assert tasks_path(case).read_bytes() == before
    # The whole call corrected: the stored parts are the same, the third joins them.
    ok = update_task(case, t["id"], parts={**sent, ids[2]: held})
    assert ok.get("success"), ok
    final = {p["id"]: p for p in load_tasks(case)["tasks"][0]["parts"]}
    assert final[ids[0]] == after[ids[0]] and final[ids[1]] == after[ids[1]] and final[ids[2]]["status"] == "limited"


def test_capitals_in_a_limitation_reason_are_sources_only_when_the_case_knows_them(tmp_path: Path):
    """An acronym and a binary's name written in capitals are words of the
    reason, not sources the cited calls must name: a successful read of
    the log the reason describes holds the examined limitation."""
    from core import request_parts as rp
    from core.execution_log import log
    from core.investigation_tasks import save_tasks, update_task

    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text("## Investigation Requests\n\n- What happened on the hosts?\n", encoding="utf-8")
    reconcile_case_md(case, persist=True)
    store = load_tasks(case)
    t = store["tasks"][0]
    std = rp.standard_parts(t["text"], ["CORP-WS01"])
    t["parts"] = [p for p in t.get("parts") or [] if p.get("kind") == "umbrella"] + std
    save_tasks(case, store)
    pid = next(p["id"] for p in std if not p.get("gate"))
    cids = []
    for host in ("CORP-WS01", "CORP-DC01"):
        cid = log.record_tool_call(
            f"<py>:evtx_filter evidence/{host}/Windows/System32/winevt/Logs/System.evtx event_ids=[7045]",
            True, False, 0, 0, stdout_excerpt='{"success": true, "matches_found": 2, "events": ["<Event/>"]}')
        log.annotate_tool_call(cid, mcp_tool="misc_evtx_filter")
        cids.append(cid)
    reason = ("Service installs (EID 7045) were read on both hosts. Only the SVCKIT installs on the "
              "workstation were found, transient execution rather than persistence.")
    r = update_task(case, t["id"], parts={pid: {"limitation": {"basis": "examined", "reason": reason,
                                                               "call_ids": cids}}})
    assert r.get("success"), r
    part = next(p for p in load_tasks(case)["tasks"][0]["parts"] if p["id"] == pid)
    assert part["status"] == "limited" and part["limitation"]["basis"] == "examined"


def test_a_refused_close_keeps_what_held_and_prints_the_stored_parts(tmp_path: Path):
    """A close refused after the loop (open parts remain) keeps the part
    the call settled: the status stored is the one the parts give, the
    reply names what was saved, lists the open parts and prints the stored
    ones."""
    from core import request_parts as rp
    from core.investigation_tasks import save_tasks, update_task

    case = tmp_path / "case"
    case.mkdir()
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n- What happened on the hosts?\n\nThe mail server is out of scope.\n",
        encoding="utf-8")
    reconcile_case_md(case, persist=True)
    store = load_tasks(case)
    t = store["tasks"][0]
    std = rp.standard_parts(t["text"], ["CORP-WS01"])
    t["parts"] = [p for p in t.get("parts") or [] if p.get("kind") == "umbrella"] + std
    save_tasks(case, store)
    pid = next(p["id"] for p in std if not p.get("gate"))
    r = update_task(case, t["id"], status="blocked_missing_evidence", parts={pid: {"limitation": {
        "basis": "out_of_scope", "reason": "the brief excludes the mail server, the only source for this part"}}})
    assert not r.get("success") and r.get("gate") == "task_parts_open" and "Nothing was recorded" not in r["error"]
    assert r["error"].startswith(
        f"{pid} saved; status 'blocked_missing_evidence' refused, the task is 'partial'; saved by this call: "
        f"{pid} limited: out_of_scope. 'blocked_missing_evidence' needs every part answered or limited, and ")
    stored = load_tasks(case)["tasks"][0]
    n = sum(p["status"] == "open" and p.get("kind") != "umbrella" for p in stored["parts"])
    assert n > 1 and f" {n} are open (the first {n} lines under parts; " in r["error"]
    assert next(p for p in stored["parts"] if p["id"] == pid)["status"] == "limited" and stored["status"] == "partial"
    assert sorted(r["parts"]) == sorted(rp.summary_lines(stored)) and sum("not determined" in line for line in r["parts"]) == 1
    # The open parts first, then the part this call limited.
    opened = sum(line.endswith(" open") for line in r["parts"])
    assert all(line.endswith(" open") for line in r["parts"][:opened - 1]) and r["parts"][opened - 1].startswith(pid)



def test_a_status_vetoed_before_the_parts_saves_nothing_and_says_so(tmp_path: Path):
    """A status refused before the parts are read (no supporting belief, an
    unrelated one) saves nothing of the call: its parts could give the very
    status refused. The reply says so when the call carried parts or links,
    because a refusal after the parts keeps what held."""
    from core.claim_graph import add_claim
    from core.investigation_tasks import tasks_path, update_task

    root = tmp_path / "case"
    (root / ".atlas").mkdir(parents=True)
    (root / "CASE.md").write_text("**Case ID:** T\n\n## Investigation Requests\n- Was data exfiltrated?\n",
                                  encoding="utf-8")
    tid = reconcile_case_md(root, persist=True)["tasks"][0]["id"]
    cid = add_claim(root, "A ransom note was dropped on CORP-SRV01 at 2031-02-04 10:00:00 UTC.",
                    confidence="LIKELY", enforce_validation=False)["node_id"]
    pid = load_tasks(root)["tasks"][0]["parts"][0]["id"]
    before = tasks_path(root).read_bytes()
    r = update_task(root, tid, status="answered", related_claim_ids=[cid], parts={pid: {"claim_ids": [cid]}})
    assert not r["success"] and r["gate"] == "task_answer_unrelated"
    assert r["error"].endswith("or keep the task open. Nothing of this call was saved, its parts included.")
    r = update_task(root, tid, status="answered", related_claim_ids=[cid])
    assert r["gate"] == "task_answer_unrelated" and r["error"].endswith("open. Nothing of this call was saved.")
    # A current belief named for a part supports the close (the part gate
    # judges it); an id that is no current belief does not.
    r = update_task(root, tid, status="answered", parts={pid: {"claim_ids": ["C9999"]}})
    assert r["gate"] == "task_answer_unsupported"
    assert r["error"].endswith("an active belief. Nothing of this call was saved, its parts included.")
    r = update_task(root, tid, status="answered")
    assert r["gate"] == "task_answer_unsupported" and "Nothing of this call was saved" not in r["error"]
    # A label that is no status is refused the same way, the statuses named.
    r = update_task(root, tid, status="closed", parts={pid: {"claim_ids": [cid]}})
    assert not r["success"] and "invalid status 'closed'; expected one of ['answered'," in r["error"]
    assert r["error"].endswith("'reopened']. Nothing of this call was saved, its parts included.")
    r = update_task(root, tid, status="closed")
    assert r["error"].endswith("'reopened']")
    assert tasks_path(root).read_bytes() == before


def test_capitals_name_a_source_for_an_absence_and_a_present_file_is_not_absent(case, monkeypatch):
    """For source_absent every capitals word is searched for in the case's
    index (the name stem): a binary the listing holds cannot be called
    absent, whatever its spelling. The filter that keeps only known
    artefact names applies where the cited calls must name the source
    (examined, unreadable), never here."""
    from core import request_parts as rp
    from core.investigation_tasks import save_tasks, update_task
    from tests.core.test_contents_index import _body, _build, _image, _links, _plan

    _links(case, [("CORP-WS01", "evidence/disk/corp-ws01.raw")])
    _plan(case, [_image(case, "corp-ws01.raw")])
    _build(case, monkeypatch, {"corp-ws01.raw": [
        _body("Windows/System32/winevt/Logs/Security.evtx", "200-128-1", 70000),
        _body("Windows/SVCKIT.exe", "300-128-1", 4096)]})
    (case / "CASE.md").write_text("## Investigation Requests\n\n- What happened on the hosts?\n", encoding="utf-8")
    reconcile_case_md(case, persist=True)
    store = load_tasks(case)
    t = store["tasks"][0]
    std = rp.standard_parts(t["text"], ["CORP-WS01"])
    t["parts"] = [p for p in t.get("parts") or [] if p.get("kind") == "umbrella"] + std
    save_tasks(case, store)
    pid = next(p["id"] for p in std if not p.get("gate"))
    r = update_task(case, t["id"], parts={pid: {"limitation": {
        "basis": "source_absent", "reason": "SVCKIT is not present on this workstation, no service binary was found"}}})
    assert not r.get("success") and "is present in this case" in r["error"], r


def test_an_artefact_written_in_capitals_is_still_the_source_the_cited_read_must_name(case, monkeypatch):
    """A file name in capitals is an artefact token first: an examined
    limitation naming SYSTEM.EVTX while citing a read of another log is
    refused, as it was before the capitals rule."""
    from core import request_parts as rp
    from core.execution_log import log
    from core.investigation_tasks import save_tasks, update_task
    (case / "CASE.md").write_text("## Investigation Requests\n\n- What happened on the hosts?\n", encoding="utf-8")
    reconcile_case_md(case, persist=True)
    store = load_tasks(case)
    t = store["tasks"][0]
    std = rp.standard_parts(t["text"], ["CORP-WS01"])
    t["parts"] = [p for p in t.get("parts") or [] if p.get("kind") == "umbrella"] + std
    save_tasks(case, store)
    pid = next(p["id"] for p in std if not p.get("gate"))
    cid = log.record_tool_call("<py>:evtx_filter evidence/CORP-WS01/Windows/System32/winevt/Logs/Security.evtx event_ids=[4624]",
                               True, False, 0, 0, stdout_excerpt='{"success": true, "matches_found": 2, "events": ["<Event/>"]}')
    log.annotate_tool_call(cid, mcp_tool="misc_evtx_filter")
    r = update_task(case, t["id"], parts={pid: {"limitation": {
        "basis": "examined", "reason": "SYSTEM.EVTX was read with the 7045 filter and shows no service installs in the window.",
        "call_ids": [cid]}}})
    assert not r.get("success") and "does not name the source" in r["error"]


class TestTheSoleQuestionFallback:
    """A claim that speaks to no open question is linked by default only in
    a case with one question, where every belief of the run is about it."""

    NOTE = "A scheduled task on CORP-FS01 started the backup agent at 2031-03-02 02:00 UTC."

    @staticmethod
    def _case(tmp_path, *questions):
        case = tmp_path / "case"
        case.mkdir()
        (case / "CASE.md").write_text(
            "## Investigation Requests\n\n" + "".join(f"- {q}\n" for q in questions), encoding="utf-8")
        return case, reconcile_case_md(case, persist=True)["added"]

    def test_the_last_open_question_of_several_collects_nothing(self, tmp_path: Path):
        from core.claim_graph import add_claim
        from core.investigation_tasks import link_claim_to_tasks, update_task
        case, (first, second) = self._case(tmp_path, "Which mailbox keyword did the intruder search for?",
                                           "Which accounts were created on CORP-WS01?")
        keyword = add_claim(case, "The intruder searched the mailboxes of CORP-EX01 for the keyword invoice.",
                            confidence="LIKELY", host="CORP-EX01", enforce_validation=False)["node_id"]
        assert update_task(case, first, status="answered", related_claim_ids=[keyword],
                           parts={"p1": {"claim_ids": [keyword]}})["success"]
        by_id = {t["id"]: t for t in load_tasks(case)["tasks"]}
        assert by_id[first]["status"] == "answered" and by_id[second]["status"] == "open"
        out = link_claim_to_tasks(case, "C0900", statement=self.NOTE, host="CORP-FS01")
        assert out["linked"] == [] and out["skipped"]
        after = {t["id"]: t for t in load_tasks(case)["tasks"]}
        assert not after[second].get("related_claim_ids") and after[second]["status"] == "open"

    def test_a_derived_revisit_does_not_make_a_second_question(self, tmp_path: Path):
        from core.investigation_tasks import add_derived_task, link_claim_to_tasks
        case, (only,) = self._case(tmp_path, "Which accounts were created on CORP-WS01?")
        derived = add_derived_task(case, "Revisit the proxy log of CORP-GW01 for the upload window")["task"]["id"]
        out = link_claim_to_tasks(case, "C0900", statement=self.NOTE, host="CORP-FS01")
        assert out["linked"] == [only]
        by_id = {t["id"]: t for t in load_tasks(case)["tasks"]}
        assert by_id[only]["related_claim_ids"] == ["C0900"] and not by_id[derived].get("related_claim_ids")


def test_a_finding_links_to_the_question_that_describes_its_event(tmp_path: Path):
    """Record-time linking reads relatedness: among several open requests, a
    finding about the event a question describes a thing by ("the RDP
    session", "the exfiltrated archive") links to that question and to no
    other. Only the Yes of a yes/no answer asks for more than the shared act."""
    from core.investigation_tasks import link_claim_to_tasks

    case = tmp_path / "case"
    case.mkdir()
    questions = ("Which IP did the RDP session come from?", "How large was the exfiltrated archive?",
                 "What is the hash of the dropped binary?")
    (case / "CASE.md").write_text(
        "## Investigation Requests\n\n" + "".join(f"- {q}\n" for q in questions), encoding="utf-8")
    reconcile_case_md(case, persist=True)
    by_text = {t["text"]: t["id"] for t in load_tasks(case)["tasks"]}
    assert set(by_text) == set(questions)
    for cid, statement, host, question in (
        ("C0001", "An RDP logon from 203.0.113.5 to CORP-DC01 succeeded at 2031-03-03 22:10 UTC.", "CORP-DC01", questions[0]),
        ("C0002", "staging.7z (12 GB) was uploaded to 203.0.113.9 from CORP-FS01 at 2031-03-04 02:00 UTC.", "CORP-FS01",
         questions[1]),
        ("C0003", "u.exe was dropped to C:\\ProgramData on CORP-WS01.", "CORP-WS01", questions[2]),
    ):
        out = link_claim_to_tasks(case, cid, statement=statement, host=host, persist=False)
        assert out["linked"] == [by_text[question]], question


class TestWeakAnswersAreNamed:
    """An answered request whose answer rests below the answer floor is
    named to every reader of "what is left" with the belief, its tier and
    the way out; nothing is stored, no close is refused and the binder is
    untouched. Invented data only."""

    CONTEXT: ClassVar = [
        [(wc.WEAK, "SUSPECTED"), ("CORP-WS01 (10.0.0.5) ran the beacon svchost.exe from C:\\Users\\Public.", "CONFIRMED")],
        [(wc.WEAK, "SUSPECTED"),
         ("Process listing of CORP-WS01 at 10.0.0.5 shows the beacon process svchost.exe.", "CONFIRMED", True)],
        [("The beacon on CORP-WS01 connected to 203.0.113.5.", "LIKELY"),
         ("Firewall row: 10.0.0.5 -> 203.0.113.9:443 at 2031-03-04 10:12 from the beacon host.", "CONFIRMED", True)],
    ]

    @pytest.fixture
    def weak_case(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ATLAS_FINDING_AUTO_EVALUATE", "0")
        return wc.make_case(tmp_path)

    @pytest.mark.parametrize("beliefs", CONTEXT)
    @pytest.mark.parametrize("how", ["related", "parts"])
    def test_the_first_named_belief_answers_whatever_the_tiers(self, weak_case, beliefs, how):
        ids = [wc.belief(weak_case, b[0], b[1], obs=len(b) > 2) for b in beliefs]
        r = (update_task(weak_case, wc.tid(weak_case), status="answered", related_claim_ids=ids) if how == "related"
             else update_task(weak_case, wc.tid(weak_case), parts={"p1": {"claim_ids": ids}}))
        p1 = r["task"]["parts"][0]
        assert p1["claim_ids"] == [ids[0]] and p1["value"] == "203.0.113.5"
        # a stronger belief about something else never hides the note
        assert bool(wc.notes(weak_case)) is (beliefs[0][1] == "SUSPECTED")

    @pytest.mark.parametrize("tier,listed", [("UNCONFIRMED", True), ("SUSPECTED", True), ("LIKELY", False),
                                             ("CONFIRMED", False)])
    def test_an_answer_below_the_floor_is_listed_with_its_belief_and_tier(self, weak_case, tier, listed):
        from core.investigation_tasks import format_tasks_for_prompt
        c = wc.close(weak_case, 0, "The beacon on CORP-WS01 connected to the IP address 203.0.113.5.", tier)
        assert wc.notes(weak_case) == ([f"p1 203.0.113.5 by {c} ({tier})"] if listed else [])
        assert (f"[p1 203.0.113.5 by {c} ({tier})]" in format_tasks_for_prompt(weak_case)) is listed

    @pytest.mark.parametrize("how", ["related", "related+status", "parts", "supersede"])
    def test_a_value_part_is_cleared_by_each_follow_up(self, weak_case, how):
        from core import claim_graph as cg
        w = wc.close(weak_case, 0, wc.WEAK, "SUSPECTED")
        assert wc.notes(weak_case) == [f"p1 203.0.113.5 by {w} (SUSPECTED)"]
        s = wc.belief(weak_case, wc.SAME, "CONFIRMED")
        t = wc.tid(weak_case)
        if how == "related":
            assert update_task(weak_case, t, related_claim_ids=[w, s])["success"]
        elif how == "related+status":
            assert update_task(weak_case, t, status="answered", related_claim_ids=[s])["success"]
        elif how == "parts":
            assert update_task(weak_case, t, parts={"p1": {"claim_ids": [s]}})["success"]
        else:
            assert cg.supersede(weak_case, w, s)["success"]
        assert wc.notes(weak_case) == []

    def test_a_yes_no_part_stays_listed_until_it_is_bound_to_the_stronger_belief(self, tmp_path):
        from core.investigation_tasks import weak_answer_block
        asked = wc.make_case(tmp_path, ("Was data exfiltrated from CORP-WS01?", wc.Q_ACC))
        w = wc.close(asked, 0, "Data may have been exfiltrated from CORP-WS01 to 203.0.113.5.", "SUSPECTED")
        s = wc.belief(asked, "Data was exfiltrated from CORP-WS01 to 203.0.113.5 (2.1 GB over HTTPS).", "CONFIRMED")
        # a second belief may say the opposite: a related-ids follow-up changes the links, not the part
        assert update_task(asked, wc.tid(asked), status="answered", related_claim_ids=[s])["success"]
        assert wc.notes(asked) == [f"p1 by {w} (SUSPECTED)"]
        assert 'parts={"<part>": {"claim_ids": ["<new id>"]}}' in weak_answer_block(asked)
        assert update_task(asked, wc.tid(asked), parts={"p1": {"claim_ids": [s]}})["success"]
        assert wc.notes(asked) == []

    @pytest.mark.parametrize("confirming", [wc.SAME, wc.BOTH, wc.PLAIN])
    def test_every_exit_the_how_to_names_works_in_a_session_that_does_not_hold_the_weak_finding(self, weak_case,
                                                                                               confirming):
        """The weak finding is recorded in one trace; a later session (a run
        after a finished run keeps the graph and the tasks, the trace is
        new) records what the evidence shows and takes each named exit
        through the tool functions. Each exit binds the part again: the
        answer it prints stays, whether the new finding is worded as the
        request (SAME), states a second address first (BOTH) or carries
        none of the request's words (PLAIN). A record that names nothing
        replaces nothing; one that names the weak finding in supersedes= is
        checked, and the time the weak finding names and the record does
        not keeps the name from being applied: said, and the weak finding
        stands for the next exit."""
        import tools.claim_tools as claim_tools
        import tools.misc as misc
        from core.investigation_tasks import WEAK_HOW, load_tasks
        assert "claim.supersede(old_id=<id named>, new_id=<new id>)" in WEAK_HOW
        assert 'misc.update_investigation_task(task_id, parts={"<part>": {"claim_ids": ["<new id>"]}})' in WEAK_HOW
        assert "supersedes=<id named>" in WEAK_HOW
        for exit_ in ("supersede", "parts", "supersedes="):
            for f in (weak_case / ".atlas").glob("*"):
                f.unlink()
            reconcile_case_md(weak_case)
            first = wc.trace(weak_case)
            w = wc.record(first, weak_case, wc.WEAK_AT, "SUSPECTED")["claim_id"]
            t = wc.tid(weak_case)
            assert wc.run_tool(first, weak_case, misc.update_investigation_task, task_id=t, status="answered",
                               related_claim_ids=[w], case_dir=str(weak_case))["success"]
            assert wc.notes(weak_case) == [f"p1 203.0.113.5 by {w} (SUSPECTED)"]
            later = wc.trace(weak_case, "CASE-A_trace_run2.json")
            rec = wc.record(later, weak_case, confirming, "LIKELY", **({"supersedes": w} if exit_ == "supersedes=" else {}))
            s = rec["claim_id"]
            assert rec["success"] and "replaced_weak_answer" not in rec, rec
            if exit_ == "supersedes=":
                # the reason, then the exit that fits it, never the time to add
                assert rec["supersedes_not_applied"] == (
                    f"supersedes={w} not applied, {w} stands: {w} names 2031-03-04 10:14, which {s} does not; "
                    f"replace {w} with claim.supersede(old_id={w}, new_id={s}) only when the evidence shows "
                    f"2031-03-04 10:14 wrong or {s} states it too; record nothing the evidence does not show")
            assert s != w and wc.notes(weak_case) == [f"p1 203.0.113.5 by {w} (SUSPECTED)"]    # recorded beside it: still listed
            r = (wc.run_tool(later, weak_case, claim_tools.supersede, old_id=w, new_id=s, case_dir=str(weak_case))
                 if exit_ != "parts" else
                 wc.run_tool(later, weak_case, misc.update_investigation_task, task_id=t,
                             parts={"p1": {"claim_ids": [s]}}, case_dir=str(weak_case)))
            assert r["success"], r
            assert wc.notes(weak_case) == []
            task = load_tasks(weak_case)["tasks"][0]
            p1 = task["parts"][0]
            assert task["status"] == "answered"
            assert (p1["status"], p1["claim_ids"], p1["value"]) == ("answered", [s], "203.0.113.5")

    def _weakly_answered(self, weak_case):
        import tools.misc as misc
        log = wc.trace(weak_case)
        w = wc.record(log, weak_case, wc.WEAK, "SUSPECTED")["claim_id"]
        assert wc.run_tool(log, weak_case, misc.update_investigation_task, task_id=wc.tid(weak_case),
                           status="answered", related_claim_ids=[w], case_dir=str(weak_case))["success"]
        return log, w

    def _p1(self, weak_case):
        from core.investigation_tasks import load_tasks
        p1 = load_tasks(weak_case)["tasks"][0]["parts"][0]
        return p1["status"], p1["claim_ids"], p1["value"]

    @pytest.mark.parametrize("order,bound,value,listed", [("new weak", "new", "198.51.100.7", False),
                                                          ("weak new", "weak", "203.0.113.5", True)])
    def test_the_weak_finding_named_beside_a_correction_does_not_confirm_itself(self, weak_case, order, bound,
                                                                                value, listed):
        """parts= names the weak finding again with a finding that states
        another address: the weak one restates only what it set, so the
        first named answers, as for an open part."""
        import tools.misc as misc
        log, w = self._weakly_answered(weak_case)
        ids = {"weak": w, "new": wc.record(
            log, weak_case, "The beacon on CORP-WS01 connected to 198.51.100.7 on TCP 443 at 2031-03-04 10:12.",
            "LIKELY", row=wc.ROW.replace("203.0.113.5", "198.51.100.7"))["claim_id"]}
        r = wc.run_tool(log, weak_case, misc.update_investigation_task, task_id=wc.tid(weak_case),
                        parts={"p1": {"claim_ids": [ids[k] for k in order.split()]}}, case_dir=str(weak_case))
        assert r["success"], r
        assert self._p1(weak_case) == ("answered", [ids[bound]], value)
        assert bool(wc.notes(weak_case)) is listed

    @pytest.mark.parametrize("exit_", ["supersede", "parts"])
    def test_the_confirming_finding_named_again_keeps_the_answer(self, weak_case, exit_):
        """A part bound to a finding worded as the row reads (two addresses)
        prints the kept value; naming that finding for the part again reads
        it as that value, not as an open part would."""
        import tools.claim_tools as claim_tools
        import tools.misc as misc
        log, w = self._weakly_answered(weak_case)
        s = wc.record(log, weak_case, wc.BOTH, "LIKELY")["claim_id"]
        again = dict(task_id=wc.tid(weak_case), parts={"p1": {"claim_ids": [s]}}, case_dir=str(weak_case))
        if exit_ == "supersede":
            assert wc.run_tool(log, weak_case, claim_tools.supersede, old_id=w, new_id=s,
                               case_dir=str(weak_case))["success"]
        else:
            assert wc.run_tool(log, weak_case, misc.update_investigation_task, **again)["success"]
        assert self._p1(weak_case) == ("answered", [s], "203.0.113.5")
        assert wc.run_tool(log, weak_case, misc.update_investigation_task, **again)["success"]
        assert self._p1(weak_case) == ("answered", [s], "203.0.113.5") and wc.notes(weak_case) == []

    def test_a_record_that_restates_the_weak_finding_at_a_stronger_tier_needs_no_exit(self, weak_case):
        """It folds into the weak claim (the same id comes back, at the new
        tier): the how-to's exits are for a new id only."""
        import tools.misc as misc
        from core.investigation_tasks import WEAK_HOW
        weak = "The beacon on CORP-WS01 may have connected to 203.0.113.5 at 2031-03-04 10:12."
        first = wc.trace(weak_case)
        w = wc.record(first, weak_case, weak, "SUSPECTED")["claim_id"]
        assert wc.run_tool(first, weak_case, misc.update_investigation_task, task_id=wc.tid(weak_case),
                           status="answered", related_claim_ids=[w], case_dir=str(weak_case))["success"]
        assert wc.notes(weak_case) == [f"p1 203.0.113.5 by {w} (SUSPECTED)"]
        later = wc.trace(weak_case, "CASE-A_trace_run2.json")
        r = wc.record(later, weak_case, "The beacon on CORP-WS01 connected to 203.0.113.5 at 2031-03-04 10:12 "
                      "(firewall row, TCP 443).", "LIKELY")
        assert r["success"] and r["claim_id"] == w and wc.notes(weak_case) == []
        assert "replaced_weak_answer" not in r      # nothing to replace: the same claim
        assert "supersedes=<id named>, which replaces it" in WEAK_HOW
        assert "a record made without the name replaces nothing" in WEAK_HOW

    @pytest.mark.parametrize("session", ["same", "later"])
    @pytest.mark.parametrize("confirming", [wc.SAME, wc.BOTH, wc.PLAIN])
    def test_a_confirming_record_that_names_the_weak_finding_replaces_it(self, weak_case, confirming, session):
        """The session that recorded the weak finding, or a later one (the
        trace does not hold it), records what the row shows at LIKELY in any
        of the three wordings and names the weak finding in supersedes=:
        one call replaces it and says so; the part is answered by the new
        claim with its value, no weak twin stands beside it, and the exit
        the how-to names after a record without the name is no refusal to
        retry."""
        import tools.claim_tools as claim_tools
        import tools.misc as misc
        from core import claim_graph as cg
        first = wc.trace(weak_case)
        w = wc.record(first, weak_case, wc.WEAK, "SUSPECTED")["claim_id"]
        t = wc.tid(weak_case)
        assert wc.run_tool(first, weak_case, misc.update_investigation_task, task_id=t, status="answered",
                           related_claim_ids=[w], case_dir=str(weak_case))["success"]
        later = first if session == "same" else wc.trace(weak_case, "CASE-A_trace_run2.json")
        r = wc.record(later, weak_case, confirming, "LIKELY", supersedes=w)
        s = r["claim_id"]
        assert r["success"] and s != w and r["confidence"] == "LIKELY"
        assert r["replaced_weak_answer"] == (f"{w} (SUSPECTED) replaced by {s}, which states the answer "
                                             f"{t} p1 203.0.113.5 at LIKELY; settled, no further call for it")
        assert wc.notes(weak_case) == []
        nodes = cg.load_graph(weak_case)["nodes"]
        assert (nodes[w]["status"], nodes[w]["superseded_by"]) == ("superseded", s)
        p1 = load_tasks(weak_case)["tasks"][0]["parts"][0]
        assert (p1["status"], p1["claim_ids"], p1["value"]) == ("answered", [s], "203.0.113.5")
        again = wc.run_tool(later, weak_case, claim_tools.supersede, old_id=w, new_id=s, case_dir=str(weak_case))
        assert again["success"] and again["already"]
        other = wc.record(later, weak_case, "The firewall allowed TCP 443 from CORP-WS01 to 203.0.113.5 at "
                          "2031-03-04 10:12:07 (one row).", "LIKELY")["claim_id"]
        assert not wc.run_tool(later, weak_case, claim_tools.supersede, old_id=w, new_id=other,
                               case_dir=str(weak_case))["success"]     # superseded by another: still refused

    def test_a_record_replaces_the_weak_finding_a_linked_belief_already_carries(self, weak_case):
        """A linked belief at the floor that states the value clears the
        note, but the part still rests on the weak claim beside it: a
        record that names it and restates the value moves the part and
        retires it."""
        from core import claim_graph as cg
        first = wc.trace(weak_case)
        w = wc.record(first, weak_case, wc.WEAK, "SUSPECTED")["claim_id"]
        t = wc.tid(weak_case)
        assert update_task(weak_case, t, status="answered", related_claim_ids=[w])["success"]
        s1 = wc.belief(weak_case, wc.SAME, "LIKELY")
        assert update_task(weak_case, t, related_claim_ids=[w, s1])["success"]
        assert wc.notes(weak_case) == [] and load_tasks(weak_case)["tasks"][0]["parts"][0]["claim_ids"] == [w]
        r = wc.record(wc.trace(weak_case, "CASE-A_trace_run2.json"), weak_case, wc.BOTH, "LIKELY", supersedes=w)
        s = r["claim_id"]
        assert r["replaced_weak_answer"].startswith(f"{w} (SUSPECTED) replaced by {s}, ")
        assert cg.load_graph(weak_case)["nodes"][w]["superseded_by"] == s
        p1 = load_tasks(weak_case)["tasks"][0]["parts"][0]
        assert (p1["status"], p1["claim_ids"], p1["value"]) == ("answered", [s], "203.0.113.5")

    @pytest.mark.parametrize("why", ["below_floor", "other_host", "answers_more", "other_answer", "at_floor"])
    def test_a_named_weak_finding_the_record_does_not_confirm_is_not_replaced(self, weak_case, why):
        """The name is checked: a record below the floor, of another answer,
        or of a weak claim that also answers a part the record does not
        restate, is recorded and says why the name was not applied with the
        exit that fits the reason (none below the floor; the withdrawal for
        another answer; the part link, naming the answer that would change);
        a record on another host is refused as any name on another host is;
        and a claim no answer below the floor rests on (at_floor), of an
        earlier run, is refused as before. The weak claim and every part
        stay as they were."""
        import tools.misc as misc
        from core import claim_graph as cg
        first = wc.trace(weak_case)
        weak = ("The account jane.doe created the scheduled task Updater on CORP-WS01, and the beacon may have "
                "connected to 203.0.113.5." if why == "answers_more" else wc.WEAK)
        w = wc.record(first, weak_case, weak, "LIKELY" if why == "at_floor" else "SUSPECTED")["claim_id"]
        for i in ((0, 1) if why == "answers_more" else (0,)):
            assert wc.run_tool(first, weak_case, misc.update_investigation_task, task_id=wc.tid(weak_case, i),
                               status="answered", related_claim_ids=[w], case_dir=str(weak_case))["success"]
        before = load_tasks(weak_case)["tasks"]
        later = wc.trace(weak_case, "CASE-A_trace_run2.json")
        if why == "other_host":
            r = wc.record(later, weak_case, "Firewall rows show CORP-WS02 (10.0.0.6) connected to 203.0.113.5 on "
                          "TCP 443 at 2031-03-04 10:12.", "LIKELY", host="CORP-WS02", supersedes=w,
                          row="2031-03-04 10:12:07 ALLOW TCP 10.0.0.6 203.0.113.5 443 CORP-WS02 beacon.exe")
        elif why == "other_answer":
            r = wc.record(later, weak_case, "The beacon on CORP-WS01 connected to 198.51.100.7 on TCP 443 at "
                          "2031-03-04 10:12.", "LIKELY", supersedes=w,
                          row="2031-03-04 10:12:07 ALLOW TCP 10.0.0.5 198.51.100.7 443 CORP-WS01 beacon.exe")
        else:
            r = wc.record(later, weak_case, wc.BOTH, "SUSPECTED" if why == "below_floor" else "LIKELY", supersedes=w)
        if why in ("other_host", "at_floor"):
            assert not r["success"] and r["gate"] == "supersedes_target", r
        else:
            s, t0, t1 = r["claim_id"], wc.tid(weak_case), wc.tid(weak_case, 1)
            assert r["success"] and "replaced_weak_answer" not in r, r
            assert r["supersedes_not_applied"] == f"supersedes={w} not applied, {w} stands: " + {
                "below_floor": f"{s} is SUSPECTED, below LIKELY",
                "other_answer": (f"{s} does not state the answer {t0} p1 203.0.113.5 as {w} does; when {s} shows "
                                 f'that answer wrong, withdraw {w} with claim.supersede(old_id="{w}", reason="shown '
                                 f'wrong by {s}: <what it shows>") (withdrawn; nothing it carried passes to {s})'),
                "answers_more": (f"carried to {s}, the answer {t1} p1 jane.doe {w} gives would change; link {s} to "
                                 f'the part it confirms with misc.update_investigation_task(task_id="{t0}", '
                                 f'parts={{"p1": {{"claim_ids": ["{s}"]}}}})'),
            }[why] + "; record nothing the evidence does not show", r
        assert cg.load_graph(weak_case)["nodes"][w]["status"] not in ("superseded", "withdrawn")
        assert [p["claim_ids"] for t in load_tasks(weak_case)["tasks"] for p in t["parts"]] == \
            [p["claim_ids"] for t in before for p in t["parts"]]

    @pytest.mark.parametrize("at", ["2031-03-04 10:14:07", "2031-03-04T10:14:07Z"])
    def test_a_named_record_that_gives_the_weak_minute_to_the_second_replaces_it(self, weak_case, at):
        """The weak finding names a minute; a later session's record that
        cites the row gives that minute with the row's seconds (a space or a
        T between date and clock) and names the weak finding. It names every
        identifier the weak one names, so it replaces it and the note clears
        (another minute is not applied: the exits test)."""
        import tools.misc as misc
        first = wc.trace(weak_case)
        w = wc.record(first, weak_case, wc.WEAK_AT, "SUSPECTED")["claim_id"]
        assert wc.run_tool(first, weak_case, misc.update_investigation_task, task_id=wc.tid(weak_case),
                           status="answered", related_claim_ids=[w], case_dir=str(weak_case))["success"]
        later = wc.trace(weak_case, "CASE-A_trace_run2.json")
        r = wc.record(later, weak_case, f"The beacon on CORP-WS01 connected to 203.0.113.5 on TCP 443 at {at} "
                      "(firewall row).", "LIKELY", supersedes=w,
                      row="2031-03-04 10:14:07 ALLOW TCP 10.0.0.5 203.0.113.5 443 CORP-WS01 beacon.exe")
        s = r["claim_id"]
        assert r["success"] and "supersedes_not_applied" not in r, r
        assert r["replaced_weak_answer"].startswith(f"{w} (SUSPECTED) replaced by {s}, "), r
        assert wc.notes(weak_case) == []
        assert self._p1(weak_case) == ("answered", [s], "203.0.113.5")

    @pytest.mark.parametrize("text,refutes", [
        ("CORP-WS01 connected to 203.0.113.5 at 2031-03-04 10:12, a content delivery network address; "
         "the session is routine update traffic and benign.", True),
        ("203.0.113.5 is a software vendor's update server; the sessions from CORP-WS01 are benign.", True),
        ("jane.doe on CORP-WS01 received a phishing mail whose link points to 203.0.113.5.", False),
        ("CORP-WS01 resolved update.example.com to 203.0.113.5 at 2031-03-04 10:11.", False),
        ("chrome.exe on CORP-WS01 connected to 203.0.113.5 on TCP 443 at 2031-03-04 10:12.", False),
        ("203.0.113.5 appears in the proxy log as a destination at 2031-03-04 10:12.", False),
        (wc.BOTH, False),
    ])
    def test_a_record_that_names_nothing_replaces_nothing(self, weak_case, text, refutes):
        """Whether a record confirms the weak answer is the model's to say,
        by the name: a record at LIKELY that states the address and names
        nothing (a refutation, another finding about the address, a record
        with no host, a confirmation recorded without the name, in a run or
        in a chat alike) leaves the weak claim standing with its rows and
        its part, the same-object note names it with its exits, and a
        refutation withdraws it with the how-to's exit, nothing it carried
        passing to the refuter."""
        import tools.claim_tools as claim_tools
        import tools.misc as misc
        from core import claim_graph as cg
        first = wc.trace(weak_case)
        w = wc.record(first, weak_case, wc.WEAK, "SUSPECTED")["claim_id"]
        g = cg.load_graph(weak_case)
        g["nodes"][w]["indicators"] = [{"type": "ip", "value": "203.0.113.5", "side": "attacker"}]
        cg.save_graph(weak_case, g)
        t = wc.tid(weak_case)
        assert wc.run_tool(first, weak_case, misc.update_investigation_task, task_id=t, status="answered",
                           related_claim_ids=[w], case_dir=str(weak_case))["success"]
        later = wc.trace(weak_case, "CASE-A_trace_run2.json")
        r = wc.record(later, weak_case, text, "LIKELY", **({"host": ""} if "proxy log" in text else {}))
        s = r["claim_id"]
        assert r["success"] and s != w and "replaced_weak_answer" not in r, r
        nodes = cg.load_graph(weak_case)["nodes"]
        assert nodes[w]["status"] not in ("superseded", "withdrawn") and nodes[w]["indicators"][0]["side"] == "attacker"
        assert not any(i.get("carried_from") for i in nodes[s].get("indicators") or [])
        assert load_tasks(weak_case)["tasks"][0]["parts"][0]["claim_ids"] == [w]
        if not refutes:
            return
        assert w in str(r.get("same_object") or ""), r
        wd = wc.run_tool(later, weak_case, claim_tools.supersede, old_id=w, case_dir=str(weak_case),
                         reason=f"shown wrong by {s}: the sessions are update traffic, not the beacon")
        assert wd["success"] and wd.get("withdrawn"), wd
        nodes = cg.load_graph(weak_case)["nodes"]
        assert nodes[w]["status"] == "withdrawn"
        assert not any(i.get("side") == "attacker" for i in nodes[s].get("indicators") or [])

    @pytest.mark.parametrize("by_record", ["", "basis", "conclusion"])
    def test_a_bounded_conclusion_names_the_basis_to_replace_and_replacing_it_clears_the_note(self, weak_case,
                                                                                              by_record):
        """The confirming record that names the basis in supersedes=
        replaces it (by_record), and so does one that names the conclusion
        the note lists (read as the basis that sets its tier); recorded
        without the name, the model's supersede of the basis does. The
        conclusion itself is never replaced."""
        import tools.claim_tools as claim_tools
        import tools.misc as misc
        from core import claim_graph as cg
        from core.investigation_tasks import WEAK_HOW, weak_answer_block
        first = wc.trace(weak_case)
        ran = wc.record(first, weak_case, "beacon.exe ran on CORP-WS01 at 2031-03-04 10:10.", "LIKELY",
                        row="2031-03-04 10:10:41 CORP-WS01 Process Create beacon.exe C:\\Users\\Public\\beacon.exe")
        basis = wc.record(first, weak_case, "CORP-WS01 may have connected to 203.0.113.5"
                          + ("." if by_record else " at 2031-03-04 10:14."), "SUSPECTED")["claim_id"]
        n = wc.run_tool(first, weak_case, claim_tools.promote_conclusion, case_dir=str(weak_case),
                        basis_ids=f"{ran['claim_id']},{basis}", confidence="CONFIRMED",
                        statement="beacon.exe ran on CORP-WS01 at 2031-03-04 10:10 and CORP-WS01 connected to 203.0.113.5")
        assert n["success"] and n["confidence"] == "SUSPECTED", n
        t = wc.tid(weak_case)
        assert wc.run_tool(first, weak_case, misc.update_investigation_task, task_id=t, status="answered",
                           related_claim_ids=[n["node_id"]], case_dir=str(weak_case))["success"]
        note = f"p1 203.0.113.5 by {n['node_id']} (SUSPECTED, set by its basis {basis})"
        assert wc.notes(weak_case) == [note]
        assert f"[{note}]" in weak_answer_block(weak_case)
        assert "where a basis is named, that basis is the id to replace, never the conclusion" in WEAK_HOW
        # a later session: the conclusion itself is not replaced (the door), its basis is
        later = wc.trace(weak_case, "CASE-A_trace_run2.json")
        name = {"basis": basis, "conclusion": n["node_id"]}.get(by_record, "")
        rec = wc.record(later, weak_case, "The firewall allowed TCP 443 from CORP-WS01 to 203.0.113.5 at "
                        "2031-03-04 10:12.", "LIKELY", **({"supersedes": name} if name else {}))
        s = rec["claim_id"]
        assert rec["success"] and s != basis and ("replaced_weak_answer" in rec) is bool(by_record), rec
        refused = wc.run_tool(later, weak_case, claim_tools.supersede, old_id=n["node_id"], new_id=s,
                              case_dir=str(weak_case))
        assert not refused["success"] and refused["gate"] == "conclusion_door"
        if by_record:
            assert rec["replaced_weak_answer"].startswith(f"{basis} (SUSPECTED) replaced by {s}, ")
            assert rec["replaced_weak_answer"].endswith("settled, no further call for it")
            assert wc.notes(weak_case) == []
        else:
            assert wc.notes(weak_case) == [note]
        assert wc.run_tool(later, weak_case, claim_tools.supersede, old_id=basis, new_id=s,
                           case_dir=str(weak_case))["success"]
        assert cg.load_graph(weak_case)["nodes"][n["node_id"]]["confidence"] == "LIKELY"
        assert wc.notes(weak_case) == []

    REFUTER = "chrome.exe on CORP-WS01 connected to 203.0.113.5 on TCP 443 at 2031-03-04 10:12."

    def _weak_attacker(self, weak_case):
        """The weak finding answers the address request and holds the
        address as the attacker's: rows a replacement would hand over."""
        import tools.misc as misc
        from core import claim_graph as cg
        first = wc.trace(weak_case)
        wr = wc.record(first, weak_case, wc.WEAK, "SUSPECTED")
        g = cg.load_graph(weak_case)
        g["nodes"][wr["claim_id"]]["indicators"] = [{"type": "ip", "value": "203.0.113.5", "side": "attacker"}]
        cg.save_graph(weak_case, g)
        assert wc.run_tool(first, weak_case, misc.update_investigation_task, task_id=wc.tid(weak_case),
                           status="answered", related_claim_ids=[wr["claim_id"]], case_dir=str(weak_case))["success"]
        return first, wr["claim_id"], wr["_atlas_call_id"]

    def _refuted(self, weak_case, w, s):
        from core import claim_graph as cg
        nodes = cg.load_graph(weak_case)["nodes"]
        p1 = load_tasks(weak_case)["tasks"][0]["parts"][0]
        assert nodes[w]["status"] == "withdrawn" and nodes[w]["withdraw_reason"].startswith(f"shown wrong by {s}: ")
        assert not any(i.get("side") == "attacker" or i.get("carried_from") for i in nodes[s].get("indicators") or [])
        assert p1["status"] != "answered" and s not in (p1.get("claim_ids") or []), p1
        assert wc.notes(weak_case) == []

    @pytest.mark.parametrize("form", [True, False])
    def test_a_supersede_whose_reason_names_new_id_as_the_refuter_withdraws(self, weak_case, form):
        """claim.supersede with new_id and a reason in the withdrawal's own
        form naming new_id ("shown wrong by C0003: ...") withdraws: nothing
        passes to the refuter. A reason worded otherwise keeps new_id's
        meaning, a revision that takes the rows."""
        import tools.claim_tools as claim_tools
        from core import claim_graph as cg
        _first, w, _call = self._weak_attacker(weak_case)
        later = wc.trace(weak_case, "CASE-A_trace_run2.json")
        s = wc.record(later, weak_case, self.REFUTER, "LIKELY")["claim_id"]
        reason = (f"shown wrong by {s}: the session is chrome.exe's, not the beacon's" if form
                  else f"the session is chrome.exe's, as {s} shows")
        wd = wc.run_tool(later, weak_case, claim_tools.supersede, old_id=w, new_id=s, reason=reason,
                         case_dir=str(weak_case))
        assert wd["success"], wd
        if form:
            assert wd.get("withdrawn") and wd["new_id_dropped"].startswith(f"{w} withdrawn, not handed to {s}")
            self._refuted(weak_case, w, s)
        else:
            nodes = cg.load_graph(weak_case)["nodes"]
            assert "new_id_dropped" not in wd and nodes[w]["superseded_by"] == s
            assert any(i.get("carried_from") == w for i in nodes[s].get("indicators") or [])

    def test_an_empty_claim_list_for_an_answered_part_names_how_the_part_leaves_its_belief(self, weak_case):
        """parts={"p1": {"claim_ids": []}} unbinds nothing (the belief would
        stand with its rows): the call goes through, p1 keeps its belief,
        and a note names the withdrawal and the limitation."""
        import tools.misc as misc
        first, w, _call = self._weak_attacker(weak_case)
        r = wc.run_tool(first, weak_case, misc.update_investigation_task, task_id=wc.tid(weak_case),
                        status="partial", parts={"p1": {"claim_ids": []}}, related_claim_ids=[],
                        case_dir=str(weak_case))
        assert r["success"] and r["task"]["parts"][0]["claim_ids"] == [w], r
        note = next(n for n in r["notes"] if n.startswith("p1 stays answered"))
        assert note == (f"p1 stays answered by {w}: an empty claim_ids unbinds nothing. When the evidence shows "
                        f'{w} wrong, withdraw it with claim.supersede(old_id="{w}", reason="shown wrong by <the '
                        'record or call that shows it>: <what it shows>") (withdrawn; nothing it carried passes '
                        'to <the record or call that shows it>); when nothing settles it, limit the part: '
                        '{"limitation": {"basis": ..., "reason": ...}}')

    def test_a_host_wide_request_gets_a_note_of_three_parts_and_a_count(self, weak_case):
        from core.investigation_tasks import save_tasks
        from core.request_parts import settle_umbrella
        w = wc.belief(weak_case, "CORP-WS01 may be affected.", "SUSPECTED")
        store = load_tasks(weak_case)
        t = store["tasks"][0]
        t["parts"] = [{"id": "p1", "text": "What happened", "type": "narrative", "kind": "umbrella", "status": "open",
                       "claim_ids": [], "value": "", "limitation": {}}] + [
            {"id": f"s{i}", "text": "affected", "type": "yes_no", "kind": "standard", "host": f"CORP-WS{i:02d}",
             "status": "answered", "claim_ids": [w], "value": "", "limitation": {}} for i in range(1, 31)]
        t["related_claim_ids"] = [w]
        settle_umbrella(t)
        save_tasks(weak_case, store)
        assert wc.notes(weak_case) == [
            f"s1 by {w} (SUSPECTED), s2 by {w} (SUSPECTED), s3 by {w} (SUSPECTED) and 27 more parts"]

    def test_the_task_block_lists_a_weak_request_under_the_header_and_the_one_how_to(self, weak_case):
        from core.investigation_tasks import WEAK_HEADER, WEAK_HOW, format_tasks_for_prompt, weak_answer_block
        account = wc.close(weak_case, 1, wc.ACCOUNT, "CONFIRMED")
        assert account and format_tasks_for_prompt(weak_case).startswith(
            "# Investigation Tasks\n\n- [open] **task-0001**: " + wc.Q_IP + "\n  open parts: ")
        w = wc.close(weak_case, 0, wc.WEAK, "SUSPECTED")
        block = format_tasks_for_prompt(weak_case)
        assert block == ("# Investigation Tasks\n\n" + f"{WEAK_HEADER} ({WEAK_HOW}):\n"
                         f"- [answered] **task-0001**: {wc.Q_IP} [p1 203.0.113.5 by {w} (SUSPECTED)]\n")
        assert "All inbox requests answered" not in block
        # the objective carries the same header and how-to, and the same note
        assert weak_answer_block(weak_case) == (
            f"\n{WEAK_HEADER} ({WEAK_HOW}):\n- task-0001: {wc.Q_IP} [p1 203.0.113.5 by {w} (SUSPECTED)]")

    def test_a_chat_lists_the_weak_request_without_the_how_to(self, weak_case):
        from agent.prompts import build_system_prompt
        from core.investigation_tasks import WEAK_HEADER, WEAK_HOW, WEAK_WHY, format_tasks_for_prompt
        w = wc.close(weak_case, 0, wc.WEAK, "SUSPECTED")
        line = f"- [answered] **task-0001**: {wc.Q_IP} [p1 203.0.113.5 by {w} (SUSPECTED)]"
        assert WEAK_HOW.startswith(WEAK_WHY + ": ") and "claim.supersede" not in WEAK_WHY
        assert f"{WEAK_HEADER} ({WEAK_WHY}):\n{line}\n" in format_tasks_for_prompt(weak_case, how=False)
        run, chat = build_system_prompt(weak_case), build_system_prompt(weak_case, chat=True)
        assert f"{WEAK_HEADER} ({WEAK_HOW}):\n{line}" in run
        assert f"{WEAK_HEADER} ({WEAK_WHY}):\n{line}" in chat and "claim.supersede(old_id=<id named>" not in chat

    def test_a_note_that_cannot_be_read_costs_neither_the_task_block_nor_the_objective(self, weak_case, monkeypatch):
        from types import SimpleNamespace
        from agent import cli
        from core import investigation_tasks as it
        wc.close(weak_case, 0, wc.WEAK, "SUSPECTED")
        with_note = it.format_tasks_for_prompt(weak_case)

        def broken(*_a, **_k):
            raise RuntimeError("the graph could not be read")
        monkeypatch.setattr(it, "weakly_answered", broken)
        block = it.format_tasks_for_prompt(weak_case)
        assert block.startswith("# Investigation Tasks\n\n- [open] **task-0002**: " + wc.Q_ACC)
        assert it.WEAK_HEADER not in block and it.WEAK_HEADER in with_note
        assert it.weak_answer_block(weak_case) == ""
        assert cli._resolve_case_question(SimpleNamespace(question=None), weak_case) == wc.Q_ACC

    def test_nothing_weak_leaves_every_text_as_it_was(self, weak_case):
        from core.investigation_tasks import format_tasks_for_prompt, weak_answer_block, weakly_answered
        assert weak_answer_block(weak_case) == "" and weakly_answered(weak_case) == []
        wc.close(weak_case, 0, "The beacon on CORP-WS01 connected to 203.0.113.5.", "LIKELY")
        assert format_tasks_for_prompt(weak_case) == (
            "# Investigation Tasks\n\n- [open] **task-0002**: " + wc.Q_ACC
            + "\n  open parts: p1 Which account created the scheduled task (account)\n")
        wc.close(weak_case, 1, wc.ACCOUNT, "CONFIRMED")
        assert weak_answer_block(weak_case) == ""
        assert format_tasks_for_prompt(weak_case) == (
            "# Investigation Tasks\n\nAll inbox requests answered (2). Append new requests to CASE.md to continue.\n")
