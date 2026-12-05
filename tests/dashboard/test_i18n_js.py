"""The dashboard's languages: the language a page and the shell's chrome are
labelled with, and the strings behind them, checked under node.

i18n.js labels a page that opts in (data-i18n-page) with the language t()
renders; every other page stays lang="en" and marks only what it
translates. A value left equal to its English one, or German written
outside the tables, shows untranslated in one of the two UIs.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DASH = ROOT / "dashboard"
I18N = DASH / "assets" / "i18n.js"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

# The same word in English and German; any other equal value is a missed
# translation (the de table's comment points here).
SAME_WORD = {"nav.iocs", "shell.offline", "auth.brand", "globe.layout",
             "globe.layoutCluster", "globe.pause"}

# Loads i18n.js with a stored language and an <html> dataset, prints what
# the page is labelled with and what getLang/t answer.
_LANG = """
const fs = require("fs"), vm = require("vm");
const [file, stored, dataset] = process.argv.slice(1);
const root = { dataset: JSON.parse(dataset) };
const ctx = { localStorage: { getItem: (k) => (k === "atlas.lang" && stored !== "-" ? stored : null), setItem() {} },
              document: { documentElement: root } };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(file, "utf8"), ctx);
process.stdout.write(JSON.stringify({ lang: root.lang ?? null,
  getLang: vm.runInContext("AtlasI18n.getLang()", ctx),
  send: vm.runInContext("AtlasI18n.t('chat.send')", ctx),
  tables: vm.runInContext("AtlasI18n.STRINGS", ctx) }));
"""


def _load(stored: str, dataset: dict) -> dict:
    done = subprocess.run(["node", "-e", _LANG, str(I18N), stored, json.dumps(dataset)],
                          capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


@pytest.mark.parametrize("stored,dataset,lang,effective", [
    ("de", {"i18nPage": ""}, "de", "de"),
    ("de", {}, None, "de"),                     # a page that does not opt in keeps its own lang
    ("fr", {"i18nPage": ""}, "en", "en"),       # no table: rendered and labelled English
    ("constructor", {"i18nPage": ""}, "en", "en"),
    ("-", {"i18nPage": ""}, "en", "en"),        # nothing stored
])
def test_an_opted_in_page_is_labelled_with_the_rendered_language(stored, dataset, lang, effective):
    out = _load(stored, dataset)
    assert out["lang"] == lang
    assert out["getLang"] == effective
    assert out["send"] == out["tables"][effective]["chat.send"]


def _placeholders(text: str) -> list[str]:
    return sorted(re.findall(r"\{(\w+)\}", text))


def test_every_key_is_translated_with_the_same_placeholders():
    tables = _load("-", {})["tables"]
    en, de = tables["en"], tables["de"]
    assert sorted(de) == sorted(en)
    for key, text in en.items():
        assert _placeholders(de[key]) == _placeholders(text), key
    assert sorted(k for k in en if de[k] == en[k]) == sorted(SAME_WORD)


def test_no_german_is_written_outside_the_string_tables():
    """Lexical backstop: a German letter in page or server code is a string
    that skipped the tables (it shows in the English UI)."""
    files = [*DASH.glob("*.html"), *DASH.glob("*.py"), *(DASH / "assets").glob("*.js")]
    hits = [f"{p.name}:{n}" for p in files if p != I18N
            for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
            if re.search("[äöüÄÖÜß]", line)]
    assert not hits


def test_the_chat_writes_no_literal_activity_text():
    src = (DASH / "assets" / "shell.js").read_text(encoding="utf-8")
    assert re.findall(r"setActivity\('([^']+)'\)", src) == []
    assert 'class="chat-empty">' not in src, "the chat's empty state is keyed and marked"


@pytest.mark.parametrize("page", ["coverage.html", "login.html", "reset_password.html", "brain_globe.html"])
def test_a_keyed_page_opts_in_and_sets_no_language_itself(page):
    html = (DASH / page).read_text(encoding="utf-8")
    assert '<html lang="en" data-i18n-page>' in html
    assert "documentElement.lang" not in html


# Runs an auth page's own script under a stub DOM in a 'de' UI and submits
# its forms against scripted answers; prints the message element's text and
# lang after each submit.
_AUTH = """
const fs = require("fs"), vm = require("vm");
const [i18n, file, plan] = process.argv.slice(1);
const page = fs.readFileSync(file, "utf8");
const src = page.slice(page.lastIndexOf("<script>") + 8, page.lastIndexOf("</script>"));
const els = {};
const el = (id) => (els[id] ||= { id, textContent: "", value: "", title: "", style: {}, listeners: {},
  classList: { add() {}, remove() {} }, reset() {},
  addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); } });
const answers = [];
const ctx = {
  localStorage: { getItem: (k) => (k === "atlas.lang" ? "de" : null), setItem() {} },
  document: { documentElement: { dataset: { i18nPage: "" } }, getElementById: el },
  window: { location: { search: "", href: "" } }, location: { reload() {} },
  URLSearchParams, URL, setTimeout: () => 0,
  fetch: async () => {
    const a = answers.shift() || [200, {}];
    if (a === "reject") throw new TypeError("Failed to fetch");
    return { ok: a[0] < 400, status: a[0], json: async () => a[1] };
  },
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(i18n, "utf8"), ctx);
vm.runInContext(src, ctx);
const flush = () => new Promise((r) => setImmediate(r));
(async () => {
  await flush();
  const out = [];
  for (const step of JSON.parse(plan)) {
    for (const [id, v] of Object.entries(step.values || {})) el(id).value = v;
    els["auth-error"] && (els["auth-error"].textContent = "", delete els["auth-error"].lang);
    els["auth-notice"] && (els["auth-notice"].textContent = "");
    answers.push(...(step.answers || []));
    el(step.form).listeners.submit[0]({ preventDefault() {} });
    await flush(); await flush();
    out.push({ error: el("auth-error").textContent, lang: el("auth-error").lang ?? null,
               notice: el("auth-notice").textContent });
  }
  process.stdout.write(JSON.stringify({ html: ctx.document.documentElement.lang, out }));
})();
"""


def _submit(page: str, plan: list) -> dict:
    done = subprocess.run(["node", "-e", _AUTH, str(I18N), str(DASH / page), json.dumps(plan)],
                          capture_output=True, text=True, check=True, timeout=60)
    return json.loads(done.stdout)


def test_the_reset_page_keys_its_own_texts_and_marks_server_text_english():
    de = _load("-", {})["tables"]["de"]
    got = _submit("reset_password.html", [
        # The server's constant sentence is shown in its keyed form.
        {"form": "request-form", "answers": [[200, {"success": True,
                                                   "message": "If that email is registered, a reset link has been sent."}]]},
        {"form": "request-form", "answers": [[500, {}]]},
        {"form": "request-form", "answers": [[400, {"error": "invalid address"}]]},
        {"form": "confirm-form", "values": {"f-password": "a", "f-password2": "b"}},
    ])
    assert got["html"] == "de"
    sent, failed, server, mismatch = got["out"]
    assert sent["notice"] == de["auth.resetSent"]
    assert (failed["error"], failed["lang"]) == (de["auth.requestFailed"].replace("{status}", "500"), "de")
    assert (server["error"], server["lang"]) == ("invalid address", "en")
    assert (mismatch["error"], mismatch["lang"]) == (de["auth.passwordsDontMatch"], "de")


def test_the_login_page_marks_server_and_browser_errors_english():
    de = _load("-", {})["tables"]["de"]
    got = _submit("login.html", [
        {"form": "auth-form", "answers": [[500, {}]]},
        {"form": "auth-form", "answers": [[401, {"error": "invalid credentials"}]]},
        {"form": "auth-form", "answers": ["reject"]},
    ])
    keyed, server, browser = got["out"]
    assert (keyed["error"], keyed["lang"]) == (de["auth.requestFailed"].replace("{status}", "500"), "de")
    assert (server["error"], server["lang"]) == ("invalid credentials", "en")
    assert (browser["error"], browser["lang"]) == ("Failed to fetch", "en")


# Runs the Case Findings page's script under a stub shell in a 'de' UI and
# renders one untimed belief in the Time layout and in the List layout.
_CLAIMS = """
const fs = require("fs"), vm = require("vm");
const [i18n, file] = process.argv.slice(1);
const page = fs.readFileSync(file, "utf8");
const src = page.slice(page.lastIndexOf("<script>") + 8, page.lastIndexOf("</script>"));
const stub = () => ({ innerHTML: "", value: "", addEventListener() {}, focus() {}, setSelectionRange() {},
  classList: { add() {}, remove() {} }, querySelector: () => stub(), querySelectorAll: () => [] });
const app = stub();
const ctx = { localStorage: { getItem: (k) => (k === "atlas.lang" ? "de" : null), setItem() {} },
  document: { documentElement: { dataset: {} }, getElementById: () => app, addEventListener() {},
              querySelector: () => null, querySelectorAll: () => [] },
  location: { search: "" }, URLSearchParams, setTimeout: () => 0, clearTimeout() {} };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(i18n, "utf8"), ctx);
vm.runInContext(`const AtlasShell = { esc: (s) => String(s ?? "").replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";"),
  t: AtlasI18n.t, lang: AtlasI18n.getLang, activeCase: () => "CASE-A", init() {}, poll() { return () => {}; },
  api: async () => ({}), isTransient: () => false };`, ctx);
vm.runInContext(src, ctx);
const out = {};
for (const layout of ["time", "list"]) {
  vm.runInContext(`State.layout = ${JSON.stringify(layout)}; State.data = { graph: { nodes: { C0001: { id: "C0001",
    kind: "claim", status: "new", confidence: "LIKELY", statement: "jane.doe signed in to CORP-WS01" } }, edges: [] },
    board: {}, counts: {}, hosts: [] }; rerender();`, ctx);
  out[layout] = app.innerHTML;
}
process.stdout.write(JSON.stringify(out));
"""


def test_the_time_layout_marks_its_keyed_words_with_the_ui_language():
    done = subprocess.run(["node", "-e", _CLAIMS, str(I18N), str(DASH / "claim_view.html")],
                          capture_output=True, text=True, check=True, timeout=60)
    out = json.loads(done.stdout)
    time, listing = out["time"], out["list"]
    assert re.search(r'<div class="time-foot" lang="de">', time)
    assert re.search(r'<div class="state-empty" lang="de">', time)
    assert re.search(r'data-layout="time" lang="de" title=', time)
    assert re.search(r'<span class="meta">CASE-A · <span lang="de">', time)
    assert re.search(r'data-layout="time" lang="de" title=', listing)
    assert not re.search(r'<span class="meta">[^<]*<span lang=', listing), "the list's meta text is English"
