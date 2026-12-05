// Loads dashboard/assets/shell.js under node with a stub DOM and a scripted
// fetch, and checks the network policy every page relies on: the request
// timeout, the offline threshold, visibility-aware polling and the
// expired-session redirect; the language marks of the chrome it renders;
// and the run pill, drawn from the cached run list and the case on screen.
// Run by test_shell_js.py.
'use strict';
const fs = require('fs');
const assert = require('assert');

const src = fs.readFileSync(process.argv[2], 'utf8');

class El {
  constructor() {
    this.cls = new Set(); this.textContent = ''; this.innerHTML = '';
    this.hidden = false; this.style = {}; this.dataset = {};
    this.classList = {
      add: (c) => this.cls.add(c), remove: (c) => this.cls.delete(c),
      toggle: (c, on) => (on ? this.cls.add(c) : this.cls.delete(c)),
      contains: (c) => this.cls.has(c),
    };
  }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  addEventListener() {}
  appendChild() {}
  prepend() {}
}
const els = {};
const created = [];
const docListeners = {};
globalThis.document = {
  hidden: false,
  documentElement: { dataset: {} },
  body: new El(),
  getElementById: (id) => (els[id] ||= new El()),
  querySelector: () => null,
  querySelectorAll: () => [],
  createElement: () => { const e = new El(); created.push(e); return e; },
  addEventListener: (ev, fn) => (docListeners[ev] ||= []).push(fn),
  removeEventListener: (ev, fn) => {
    docListeners[ev] = (docListeners[ev] || []).filter((f) => f !== fn);
  },
};
globalThis.window = globalThis;
globalThis.addEventListener = () => {};
globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
globalThis.sessionStorage = globalThis.localStorage;
globalThis.location = {
  pathname: '/_dashboard/overview.html', search: '?case=x', hash: '#runs', href: '',
};
globalThis.history = { replaceState() {} };
// A text is its key, followed by its parameters when the shell passes any.
globalThis.AtlasI18n = {
  t: (k, p) => (p ? `${k} ${JSON.stringify(p)}` : k),
  getLang: () => 'en', setLang() {}, getTheme: () => 'dark', setTheme() {},
};
// The shell asks for its real timeout; shorten it so the harness stays fast.
const realTimeout = AbortSignal.timeout.bind(AbortSignal);
AbortSignal.timeout = () => realTimeout(30);
// A fake clock, so "the server has been silent for 10s" is a number the
// test moves rather than a wait.
let clock = 1_000_000_000_000;
Date.now = () => clock;

// Scripted fetch. Each queued step is one of: 'ok' | 'fail' | 'hang' |
// 'redirect' | an HTTP status number.
// A route answer (path suffix -> JSON body) wins over the queue.
const steps = [];
const routes = {};
globalThis.fetch = (url, init) => {
  const route = Object.keys(routes).find((k) => String(url).split('?')[0].endsWith(`/${k}`));
  if (route) {
    return Promise.resolve({ ok: true, status: 200, redirected: false, url, json: async () => routes[route] });
  }
  const step = steps.length ? steps.shift() : 'ok';
  if (step === 'fail') return Promise.reject(new TypeError('Failed to fetch'));
  if (step === 'hang') {
    return new Promise((_resolve, reject) => {
      init.signal.addEventListener('abort', () => reject(init.signal.reason));
    });
  }
  const status = typeof step === 'number' ? step : 200;
  return Promise.resolve({
    ok: status < 400, status,
    redirected: step === 'redirect',
    url: step === 'redirect' ? '/_dashboard/login.html?next=x' : url,
    json: async () => ({}),
  });
};

// Stub EventSource: the shell opens one; the test drives it.
class FakeEventSource {
  constructor(url) { this.url = url; this.listeners = {}; FakeEventSource.last = this; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  emit(type, data) { (this.listeners[type] || []).forEach((fn) => fn({ data })); }
}
globalThis.EventSource = FakeEventSource;

const AtlasShell = new Function(`${src}\nreturn AtlasShell;`)();
const chip = document.getElementById('atlas-activity');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  // 1. A request nobody answers is abandoned, and counts as a miss.
  steps.push('hang');
  await assert.rejects(AtlasShell.api('x'),
    (e) => e.network === true && /15s/.test(e.message));

  // 2. Offline needs the server silent for 10s, however many requests miss
  //    inside that window; one answer clears it. (The hang above opened the
  //    silent window.)
  steps.push('fail', 'fail', 'fail');
  for (let i = 0; i < 3; i++) {
    await assert.rejects(AtlasShell.api('x'), (e) => AtlasShell.isTransient(e));
  }
  assert.ok(!chip.classList.contains('offline'), 'a burst of misses must not show offline yet');
  clock += 10_000;
  steps.push('fail');
  await assert.rejects(AtlasShell.api('x'), (e) => !AtlasShell.isTransient(e));
  assert.ok(chip.classList.contains('offline'), 'silent for 10s shows offline');
  steps.push('ok');
  await AtlasShell.api('x');
  assert.ok(!chip.classList.contains('offline'), 'one answer clears offline');

  // 3. An answer we don't like is an error, never "offline".
  steps.push(500);
  await assert.rejects(AtlasShell.api('x'), (e) => e.status === 500 && !e.network);
  assert.ok(!chip.classList.contains('offline'));

  // 4. poll(): runs at once, skips while hidden, catches up on visibility,
  //    never overlaps, stops cleanly.
  let runs = 0, inFlight = 0, overlap = false;
  const stop = AtlasShell.poll(async () => {
    inFlight += 1; if (inFlight > 1) overlap = true;
    runs += 1; await sleep(15); inFlight -= 1;
  }, 5);
  await sleep(2);
  assert.strictEqual(runs, 1, 'first round runs immediately');
  await sleep(60);
  assert.ok(runs >= 2, 'keeps polling while visible');
  assert.ok(!overlap, 'a slow round never overlaps the next');
  document.hidden = true;
  await sleep(25);
  const atHide = runs;
  await sleep(60);
  assert.strictEqual(runs, atHide, 'no work while hidden');
  document.hidden = false;
  docListeners.visibilitychange.forEach((f) => f());
  await sleep(2);
  assert.strictEqual(runs, atHide + 1, 'visible again -> immediate round');
  stop();
  const atStop = runs;
  await sleep(40);
  assert.strictEqual(runs, atStop, 'stopped');
  assert.strictEqual((docListeners.visibilitychange || []).length, 0, 'listener removed');

  // 5. The change stream: a connected stream runs a poll at once on a
  //    change (hidden tab included) and backs its timer off; a dropped
  //    stream puts the timer back on the fast cadence.
  let liveRuns = 0;
  const stopLive = AtlasShell.poll(async () => { liveRuns += 1; }, 5, { everyCase: true });
  await sleep(2);
  AtlasShell.live.connect();
  const es = FakeEventSource.last;
  assert.ok(es && /\/api\/events$/.test(es.url), 'one EventSource on the events endpoint');
  es.onopen();
  const atOpen = liveRuns;
  await sleep(60);
  assert.ok(liveRuns - atOpen <= 1, 'timer backs off while the stream is live');
  document.hidden = true;
  es.emit('change', JSON.stringify({ case: 'x' }));
  await sleep(2);
  assert.strictEqual(liveRuns, atOpen + 1, 'a change runs the poll even in a hidden tab');
  document.hidden = false;
  es.onerror();
  const atDrop = liveRuns;
  await sleep(60);
  assert.ok(liveRuns > atDrop + 3, 'a dropped stream returns to the fast timer');
  stopLive();

  // 6. An expired session goes to the login page, once, with a return path
  // that keeps the page's fragment.
  steps.push(401);
  await Promise.race([AtlasShell.api('x'), sleep(10)]);
  assert.strictEqual(location.href,
    'login.html?next=%2F_dashboard%2Foverview.html%3Fcase%3Dx%23runs');
  location.href = '';
  steps.push('redirect');
  await Promise.race([AtlasShell.fetchJson('/case/analysis/x_trace.json'), sleep(10)]);
  assert.strictEqual(location.href, '', 'a second redirect is not re-fired');

  // 7. Language marks in a 'de' UI: the header and the chat panel's own
  //    words carry it, the messages container does not, a run's activity
  //    line (code text) is English, an error carries it only when keyed.
  AtlasI18n.getLang = () => 'de';
  Object.assign(routes, {
    whoami: { authenticated: true, user: { username: 'jane.doe', role: 'admin', email: 'jane.doe@example.com' } },
    'runs/active': { running: [{ case_dir: 'CASE-A', case_id: 'CASE-A', activity: 'Intake: reading' }] },
  });
  await AtlasShell.init({ page: 'overview' });
  await sleep(5);
  const header = created.find((e) => e.className === 'atlas-shell');
  assert.strictEqual(header.lang, 'de', 'the header carries the UI language');
  const panel = created.find((e) => e.id === 'atlas-chat').innerHTML;
  assert.match(panel, /class="chat-head" lang="de"/);
  assert.match(panel, /class="chat-activity" id="atlas-chat-activity" lang="de"/);
  assert.match(panel, /class="chat-input-row" lang="de"/);
  assert.match(panel, /<div class="chat-messages" id="atlas-chat-messages"><\/div>/, 'the messages keep the page language');
  assert.strictEqual(created.find((e) => e.className === 'chat-fab').lang, 'de');
  assert.match(els['atlas-activity-pop'].innerHTML, /<span class="ap-what" lang="en">Intake: reading<\/span>/);
  assert.match(els['atlas-chat-messages'].innerHTML, /^<div class="chat-empty" lang="de">chat\.empty(No)?Case<\/div>$/);
  const errLang = (ev, keyed) => { AtlasShell.chat.appendEvent(ev, keyed); return created.at(-1); };
  const keyedErr = errLang({ type: 'error' });
  assert.strictEqual(keyedErr.textContent, 'chat.error');
  assert.strictEqual(keyedErr.lang, 'de', 'the keyed fallback carries the UI language');
  assert.strictEqual(errLang({ type: 'error', message: 'model unavailable' }).lang, undefined,
    "a server's error text stays unmarked");
  assert.strictEqual(errLang({ type: 'error', message: 'chat.sendFailedStatus' }, true).lang, 'de');

  // The Markdown preview: three or more of one of - * _ alone on a line is
  // a rule and ends an open list; list items, emphasis and a table's
  // separator row keep their rendering, and near-rules stay text.
  const rm = AtlasShell.renderMarkdown;
  const HR = '<hr class="divider">';
  for (const rule of ['* * *', '---', '- - -', '___', '***', '   - - - -  ', '-\t-\t-']) {
    assert.strictEqual(rm(rule), HR, JSON.stringify(rule));
  }
  assert.strictEqual(rm('- a\n- - -\nb'), `<ul>\n<li>a</li>\n</ul>\n${HR}\n<p>b</p>`, 'a rule ends the list before it');
  assert.strictEqual(rm('- a\n* b'), '<ul>\n<li>a</li>\n<li>b</li>\n</ul>');
  assert.strictEqual(rm('**b**'), '<p><strong>b</strong></p>');
  assert.strictEqual(rm('| a | b |\n|---|---|\n| c | d |'),
    '<table class="md-table">\n<tr><td>a</td><td>b</td></tr>\n<tr><td>c</td><td>d</td></tr>\n</table>');
  for (const text of ['--', '- -', '---a', '*-*', '_ _', '    ---', '--- | ---', '- - a', '- '.repeat(100000) + 'x']) {
    assert.ok(!rm(text).includes('<hr'), JSON.stringify(text.slice(0, 20)));
  }

  // 8. The run pill has two inputs, the cached list of live runs and the
  //    case on screen. Picking a case redraws it at once from the cache,
  //    with no request (each pill read below comes before any await, so no
  //    poll round can have drawn it); a change on the stream, in any case,
  //    fetches the list and redraws it. A run belongs to the case on screen
  //    by its folder name and is shown by its case id. The card is built as
  //    markup from the run list, whose activity line carries names read from
  //    the evidence, so every value it shows or links is escaped.
  location.href = 'http://localhost/_dashboard/overview.html';   // a pick rewrites the page's link
  let listFetches = 0;
  const scriptedFetch = globalThis.fetch;
  globalThis.fetch = (url, init) => {
    if (String(url).split('?')[0].endsWith('/runs/active')) listFetches += 1;
    return scriptedFetch(url, init);
  };
  const pill = () => els['atlas-activity-text'].textContent;
  const card = () => els['atlas-activity-pop'].innerHTML;
  const here = (id) => new RegExp(`<span class="ap-name">${id}<span class="ap-here">shell\\.thisCase</span></span>`);
  const runsNow = async (running) => {      // the list changes and the stream says so
    routes['runs/active'] = { running };
    FakeEventSource.last.emit('change', JSON.stringify({ case: 'case-z' }));
    await sleep(5);
  };
  const runA = { case_dir: 'case-a', case_id: 'CASE-A', activity: 'Intake: reading' };
  const runB = { case_dir: 'case-b', case_id: 'CASE-B', activity: '' };
  const elsewhereA = 'shell.workingElsewhere {"case":"CASE-A"}';
  await runsNow([runA]);
  assert.strictEqual(AtlasShell.activeCase(), null);
  assert.strictEqual(pill(), elsewhereA, 'no case on screen: the pill names the working case by its id');
  let fetched = listFetches;

  AtlasShell.setActiveCase('case-a');
  assert.strictEqual(pill(), 'shell.working', 'picking the working case redraws the pill at once');
  assert.ok(chip.classList.contains('working') && chip.classList.contains('has-runs'), 'the chip shows work and opens its card');
  assert.match(card(), here('CASE-A'), "the card marks the run of the case on screen");
  assert.match(card(), /href="overview\.html\?case=case-a"/, "the card links the run by its folder name");
  AtlasShell.setActiveCase('case-b');
  assert.strictEqual(pill(), elsewhereA, 'picking another case names the case that works');
  assert.ok(chip.classList.contains('working'));
  assert.ok(!card().includes('ap-here'), 'no run of the case on screen, no mark');
  assert.strictEqual(listFetches, fetched, 'a pick draws from the cached list, with no request');

  await runsNow([]);
  assert.strictEqual(listFetches, fetched + 1, 'a change on the stream fetches the list once');
  assert.strictEqual(pill(), 'shell.idle', 'the last run ended: idle, for the case on screen');
  assert.ok(!chip.classList.contains('working') && !chip.classList.contains('has-runs'), 'no run, no work shown and no card');
  AtlasShell.setActiveCase(null);
  assert.strictEqual(pill(), 'shell.noCase', 'no case and no run');

  await runsNow([runA, runB]);
  assert.strictEqual(pill(), 'shell.workingN {"n":2}', 'several runs are counted, not named');
  assert.ok(chip.classList.contains('working') && chip.classList.contains('has-runs'));
  fetched = listFetches;
  AtlasShell.setActiveCase('case-b');
  assert.strictEqual(pill(), 'shell.workingN {"n":2}');
  assert.match(card(), here('CASE-B'), 'the card moves its mark to the picked case');
  assert.ok(!here('CASE-A').test(card()));
  assert.ok(card().includes('<div class="ap-head">shell.runningMany {&quot;n&quot;:2}</div>'), 'the card counts its runs');
  assert.strictEqual(listFetches, fetched);

  await runsNow([{ case_dir: 'case c"<i>', case_id: '<b>CASE-C</b>', activity: 'triage <img src=x>' }]);
  assert.ok(card().includes('<span class="ap-name">&lt;b&gt;CASE-C&lt;/b&gt;</span>'), 'a case id with markup is shown as text');
  assert.ok(card().includes('<span class="ap-what" lang="en">triage &lt;img src=x&gt;</span>'), 'an activity line with markup is shown as text');
  assert.ok(card().includes('href="overview.html?case=case%20c%22%3Ci%3E"'), 'a folder name cannot end the link');
  assert.ok(!/<(b|i|img)\b/.test(card()), 'no tag from the run list reaches the card');
  assert.strictEqual(pill(), 'shell.workingElsewhere {"case":"<b>CASE-C</b>"}', 'the pill is text, so it shows the id as it is');

  console.log('shell harness: ok');
}
// Node unrefs the timer behind AbortSignal.timeout, so without a ref'd
// timer the process would exit silently mid-test. This also caps a hung run.
setTimeout(() => { console.error('shell harness: timed out'); process.exit(2); }, 20000);
main().then(() => process.exit(0), (e) => { console.error((e && e.stack) || e); process.exit(1); });
