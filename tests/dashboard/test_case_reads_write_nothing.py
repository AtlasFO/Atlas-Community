"""Reading a case writes nothing under it: every case GET the route table
serves, asked again, leaves the case tree as the first read left it (each
file's mtime and size) and marks nothing dirty, for a question the depth
hold keeps partial (stored answered or partial) and for a plain one. A
write would reach the change feed and make every open tab read again.
Invented fixtures only (CASE-A, CORP-WS01, CORP-WS02)."""
from __future__ import annotations

import json
import os

import pytest

import core.execution_log as elog
from core import investigation_tasks as it
from tests.core.test_depth_read import _answer, _ask, _mixed

pytest.importorskip("httpx")


def _tree(root):
    out = {}
    for d, _dirs, files in os.walk(root):
        for f in files:
            st = os.stat(os.path.join(d, f))
            out[os.path.relpath(os.path.join(d, f), root)] = (st.st_mtime_ns, st.st_size)
    return out


def _case(root, held: str = ""):
    for d in ("evidence/disk", ".atlas", "analysis"):
        (root / d).mkdir(parents=True)
    elog.log.configure("CASE-A", str(root / "analysis" / "CASE-A_trace.json"), save_session=False)
    if held:
        _mixed(root)
        _answer(root, _ask(root))
        path = it.tasks_path(root)
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["tasks"][0]["status"] = held
        path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    else:
        (root / "CASE.md").write_text("## Investigation Requests\n\n- Which account logged on?\n",
                                      encoding="utf-8")
        it.reconcile_case_md(root)
    (root / ".atlas" / "orchestrator.dirty").unlink(missing_ok=True)


def test_every_case_get_read_again_leaves_the_case_tree_as_it_was(tmp_path, monkeypatch):
    from starlette.testclient import TestClient

    from dashboard import auth
    from dashboard.app import GET_ROUTES, SESSION_COOKIE, create_app
    monkeypatch.setattr(auth, "DEFAULT_DB_PATH", tmp_path / "auth.db")
    auth.init_db()
    token = auth.create_session(auth.create_user("tester", "tester@example.com", "testerpassword1", "viewer").id)
    cases = tmp_path / "cases"
    names = {"held-answered": "answered", "held-partial": "partial", "plain": ""}
    for name, held in names.items():
        _case(cases / name, held)
    assert [t["status"] for t in it.load_tasks(cases / "held-answered")["tasks"]] == ["partial"]
    # The case pages: settings, the shared knowledge base and chat are not a case's.
    routes = [r for r in GET_ROUTES if r.split("/")[0] not in ("config", "brain", "chat")]
    client = TestClient(create_app(str(cases)), base_url="http://testserver")
    client.cookies.set(SESSION_COOKIE, token)

    def view():
        for name in names:
            for route in routes:
                client.get(f"/_dashboard/api/{route}", params={"case": name})
        return {name: _tree(cases / name) for name in names}

    first = view()
    assert view() == first and view() == first
    assert not any((cases / n / ".atlas" / "orchestrator.dirty").exists() for n in names)
    card = client.get("/_dashboard/api/questions", params={"case": "held-answered"}).json()["questions"][0]
    assert card["status"] == "partial"
