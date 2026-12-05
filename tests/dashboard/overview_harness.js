// Runs the Overview's own script under node with a stub shell and DOM.
// Run options dialog: after the page has shown two cases, one Start sends
// one start, for the case on screen; reopening the dialog and dismissing it
// (Esc leaves returnValue as it was) starts nothing; the dialog's header
// names that case, escaped. Start-over confirmation: a start the server
// refuses until the case is named again asks once, sends what was typed
// (never the page's own case name) with the same mode and options, sends
// nothing on a cancel, and shows any other refusal. Start button: under
// start mode resume it reads "Resume", under any other the mode's label.
// Run strip: how a run
// this dashboard started is said to have ended (finished, stopped by a
// user, stopping while the report is written, the documented exit codes in
// words, any other code as a number), with the user name escaped. Answer
// card: the summary carries the report's language, the verdict label and a
// card without an answer carry none. Run by test_overview_js.py.
'use strict';
const fs = require('fs');
const assert = require('assert');

const html = fs.readFileSync(process.argv[2], 'utf8');
const src = html.slice(html.lastIndexOf('<script>') + '<script>'.length,
                       html.lastIndexOf('</script>'));

class El {
  constructor() { this.innerHTML = ''; this.textContent = ''; this.dataset = {}; this.style = {};
    this.value = ''; this.options = []; this.listeners = {}; this.returnValue = ''; this.open = false;
    this.classList = { add() {}, remove() {}, toggle() {}, contains: () => false }; }
  addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); }
  fire(ev) { (this.listeners[ev] || []).forEach((fn) => fn({})); }
  showModal() { this.open = true; }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  setAttribute() {}
}
const els = {};
globalThis.document = { getElementById: (id) => (els[id] ||= new El()), querySelector: () => null,
  querySelectorAll: () => [], addEventListener() {}, body: new El(), hidden: false };
globalThis.window = globalThis;
globalThis.setInterval = () => 0;
// alert and prompt record what the page said; prompt answers from a script.
// prefills holds prompt's second argument, the text a browser puts in the
// field before the user types.
const alerts = [];
const prompts = [];
const prefills = [];
let promptAnswer = null;
globalThis.alert = (m) => { alerts.push(String(m)); };
globalThis.prompt = (m, prefill) => { prompts.push(String(m)); prefills.push(prefill); return promptAnswer; };
const starts = [];
const posts = [];          // every case/run/start body, in order
const startAnswers = [];   // scripted refusals, one per request; none left = accepted
let optionFields = [];     // what case/run/options lists
let modeList = [];         // the modes case/run/options names
// The error the shell's fetchJson throws for a 400: the message is the
// answer's "error", and the answer itself rides on .data.
const refusal = (data) => Object.assign(new Error(data.error), { status: 400, data });
const needsConfirm = (c) => refusal({
  error: `starting over removes the working files of '${c}'; confirm the case name`,
  confirm_case_required: true, case: c });
globalThis.AtlasShell = {
  esc: (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;'),
  roleAtLeast: () => true,
  activeCase: () => null,
  cases: () => [],           // the refresh after a start draws the no-case state
  isTransient: () => false,
  timeAgo: () => 'now',
  api: async (route) => (route === 'case/run/options' ? { options: optionFields, modes: modeList } : {}),
  apiPost: async (route, body) => {
    if (route !== 'case/run/start') return {};
    starts.push(body.case);
    posts.push(body);
    const refused = startAnswers.shift();
    if (refused) throw refused;
    return {};
  },
  poll: () => () => {},
  init: () => {},
};
// The page's functions live in its script's scope; the harness reads them
// through one line appended to that script.
new Function(src + '\n;globalThis.__overview = { ensureRunOptionsHost, wireRunControls, runStripHtml, stopLineHtml, questionRow };')();
const { ensureRunOptionsHost, wireRunControls, runStripHtml, stopLineHtml, questionRow } = globalThis.__overview;
const flush = () => new Promise((r) => setImmediate(r));

async function dialog() {
  const host = els['run-options-panel-host'];
  ensureRunOptionsHost('CASE-A', 'run');
  ensureRunOptionsHost('CASE-B', 'run');      // an in-page case switch
  wireRunControls('CASE-B');
  assert.strictEqual((host.listeners.close || []).length, 1, 'the static dialog has one close handler, whatever the cases shown');
  const open = () => els['run-options-toggle'].listeners.click.at(-1)();
  open();
  host.returnValue = 'start';                 // the Start button closes the form with "start"
  host.fire('close');
  await flush();
  assert.deepStrictEqual(starts, ['CASE-B'], 'one Start, one start request, for the case on screen');
  open();
  host.fire('close');                         // Esc: no new returnValue
  await flush();
  assert.deepStrictEqual(starts, ['CASE-B'], 'dismissing the reopened dialog starts nothing');
}

// The page half of the start-over guard. The server refuses a start that
// removes a case's working files until the request names the case twice;
// the page has to ask the user for that name and send what was typed. A
// page that filled the name in itself would confirm every wipe unseen.
async function confirm() {
  const host = els['run-options-panel-host'];
  const startBtn = els['run-start-btn'];      // wired for CASE-B by dialog()
  const title = () => (host.innerHTML.match(/<span class="rod-title">([\s\S]*?)<\/span>/) || [])[1];
  const fresh = () => { posts.length = 0; alerts.length = 0; prompts.length = 0; prefills.length = 0; startAnswers.length = 0; };
  const startFromDialog = async () => {
    els['run-options-toggle'].listeners.click.at(-1)();
    host.returnValue = 'start';
    host.fire('close');
    await flush();
  };
  const startFromButton = async () => { startBtn.fire('click'); await flush(); };
  const ask = needsConfirm('CASE-B').message;

  // The header names the case the dialog will start, escaped.
  assert.strictEqual(title(), 'Run options: CASE-B', 'after an in-page switch the header names the case on screen');
  ensureRunOptionsHost('<b>CASE-C</b>', 'run');
  assert.strictEqual(title(), 'Run options: &lt;b&gt;CASE-C&lt;/b&gt;', 'a case name with markup is escaped');
  await flush();
  optionFields = [{ id: 'start_mode', type: 'select', group: 'basic', label: 'Start', choices: ['', 'fresh'] }];
  ensureRunOptionsHost('CASE-B', 'run');
  await flush();                              // the options answer fills the form
  document.getElementById('run-opt-start_mode').value = 'fresh';
  assert.strictEqual(title(), 'Run options: CASE-B');

  // Dialog Start, refused once, the case typed: the same start again with
  // the typed name, trimmed.
  fresh();
  startAnswers.push(needsConfirm('CASE-B'));
  promptAnswer = '  CASE-B ';
  await startFromDialog();
  assert.strictEqual(posts.length, 2, 'the refused start is sent again once the case is typed');
  assert.deepStrictEqual(posts[0], { case: 'CASE-B', mode: 'run', options: { start_mode: 'fresh' } },
    'the first request carries no confirmation');
  assert.strictEqual(prompts.length, 1);
  assert.ok(prompts[0].includes(ask), "the prompt carries the server's reason");
  assert.ok(prompts[0].includes('"CASE-B"') && !prompts[0].includes('CASE-A'), 'the prompt names the case on screen');
  // A field that already holds the name is confirmed by one Enter press.
  assert.ok(prefills.length === 1 && [undefined, ''].includes(prefills[0]), 'the field starts empty: the user types the name');
  assert.deepStrictEqual(posts[1], { ...posts[0], confirm_case: 'CASE-B' }, 'same mode and options, plus the typed name');
  assert.deepStrictEqual(alerts, [], 'a confirmed start ends without an error');

  // Cancelled prompt: nothing more is sent and the button is usable again.
  fresh();
  startAnswers.push(needsConfirm('CASE-B'));
  promptAnswer = null;
  await startFromDialog();
  assert.strictEqual(posts.length, 1, 'a cancelled prompt sends nothing more');
  assert.strictEqual(prompts.length, 1);
  assert.deepStrictEqual(alerts, [], 'a cancel is not an error');
  assert.strictEqual(startBtn.disabled, false, 'the Start button is usable again');

  // Any other refusal is shown, never turned into a confirmation.
  fresh();
  startAnswers.push(refusal({ error: 'a run of this case is already active' }));
  promptAnswer = 'CASE-B';
  await startFromDialog();
  assert.deepStrictEqual(prompts, [], 'only a start-over refusal asks for the case name');
  assert.strictEqual(posts.length, 1, 'and it is not sent again');
  assert.deepStrictEqual(alerts, ['a run of this case is already active'], 'the refusal is shown');
  assert.strictEqual(startBtn.disabled, false);

  // The primary Start button, another case typed: the request carries what
  // was typed, the server refuses again, and the page shows that and stops.
  fresh();
  startAnswers.push(needsConfirm('CASE-B'), needsConfirm('CASE-B'));
  promptAnswer = ' CASE-A ';
  await startFromButton();
  assert.strictEqual(posts.length, 2, 'one start, one confirmed start, no third request');
  assert.deepStrictEqual(posts[0], { case: 'CASE-B', mode: 'run', options: {} });
  assert.deepStrictEqual(posts[1], { ...posts[0], confirm_case: 'CASE-A' },
    "the confirmation is what the user typed, never the page's own case name");
  assert.strictEqual(prompts.length, 1, 'the user is asked once');
  assert.ok(prompts[0].includes('"CASE-B"'));
  assert.ok([undefined, ''].includes(prefills[0]), 'the field starts empty here too');
  assert.deepStrictEqual(alerts, [ask], 'the second refusal is shown');
  assert.strictEqual(startBtn.disabled, false);
}

// The start mode field sits under the mode labelled "Start over"; with
// resume chosen the start wipes nothing, and the button has to say so.
async function resumeLabel() {
  optionFields = [{ id: 'start_mode', type: 'select', group: 'basic', label: 'Start', choices: ['', 'fresh', 'resume'] }];
  modeList = [{ id: 'run', label: 'Start over', help: '' }];
  ensureRunOptionsHost('CASE-D', 'run');
  await flush();                              // the options answer fills the form
  const sel = els['run-opt-start_mode'];
  const go = els['run-opt-start'];
  const pick = (v) => { sel.value = v; sel.listeners.change.at(-1)(); };
  assert.strictEqual(go.textContent, 'Start over', 'a blank start mode shows the mode label');
  pick('resume');
  assert.strictEqual(go.textContent, 'Resume', 'start mode resume is named on the button');
  pick('fresh');
  assert.strictEqual(go.textContent, 'Start over', 'any other start mode gives the mode label back');
  pick('resume');
  pick('');
  assert.strictEqual(go.textContent, 'Start over');
}

function strip() {
  const label = (st) => runStripHtml({ dashboard_tracked: true, ...st }, {}).html
    .match(/<span class="rb-state"><span class="rb-dot"><\/span>([^<]*)<\/span>/)[1];
  assert.strictEqual(label({ running: false, returncode: -15, stop_requested_by: 'jane.doe',
    stop_requested_at: '2031-03-01T10:00:00Z' }), 'Run stopped by jane.doe');
  assert.strictEqual(label({ running: false, returncode: 0, finished_itself: true, stopped_reason: 'finished',
    stop_requested_by: 'jane.doe', stop_requested_at: '2031-03-01T10:00:00Z' }), 'Run finished',
    'a run that reached an ending stays finished');
  // A requested stop also writes a finish_status ("interrupted"): that is no
  // ending, and the server's flag says so.
  assert.strictEqual(label({ running: false, returncode: 130, finished_itself: false,
    stopped_reason: 'stop_requested', finish_status: 'interrupted',
    stop_requested_by: 'jane.doe', stop_requested_at: '2031-03-01T10:00:00Z' }), 'Run stopped by jane.doe');
  assert.strictEqual(label({ running: false, returncode: 1, finished_itself: false,
    stopped_reason: 'crashed', finish_status: 'error' }), 'Run stopped — unexpected error');
  // The loop's own ending word with content classes undecided: the server's
  // flags say a stop, and the strip names it, whatever the loop's reason.
  for (const stopped_reason of ['finished', 'closed_out', 'quiet', 'finish_deferred']) {
    assert.strictEqual(label({ running: false, returncode: 2, finished_itself: false, undecided_end: true,
      stopped_reason, finish_status: 'stopped_undecided' }),
      'Run stopped — content classes have neither a read nor a reason', stopped_reason);
  }
  assert.strictEqual(label({ running: false, returncode: 2, finished_itself: false, undecided_end: false,
    stopped_reason: 'finish_deferred', finish_status: 'incomplete_coverage' }),
    'Run stopped — the finish was held back and nothing followed');
  assert.strictEqual(label({ running: true, stop_requested_by: 'jane.doe',
    stop_requested_at: '2031-03-01T10:00:00Z' }), 'Stopping: the run writes its report');
  assert.strictEqual(label({ running: false, returncode: 0 }), 'Run finished');
  assert.strictEqual(label({ running: false, returncode: 1 }), 'Run ended: model or configuration error');
  assert.strictEqual(label({ running: false, returncode: 2 }), 'Run stopped before it finished');
  assert.strictEqual(label({ running: false, returncode: 4, finished_itself: true }),
    'Run finished, coverage incomplete');
  assert.strictEqual(label({ running: false, returncode: 2, stopped_reason: 'stop_requested' }),
    'Run stopped on request');
  assert.strictEqual(label({ running: false, returncode: 9 }), 'Run ended (exit code 9)');
  assert.strictEqual(label({ running: false, returncode: -15, stop_requested_by: '<b>x</b>',
    stop_requested_at: '2031-03-01T10:00:00Z' }), 'Run stopped by &lt;b&gt;x&lt;/b&gt;');
  // The same record with no session (a dashboard restart): the strip is idle
  // and the activity panel says the stop, not in the error colour.
  assert.strictEqual(runStripHtml({ running: false, dashboard_tracked: false }, {}).html
    .match(/<span class="rb-state"><span class="rb-dot"><\/span>([^<]*)<\/span>/)[1], 'Idle');
  const line = stopLineHtml({ last_stop: { reason: 'stop_requested', finish_status: 'interrupted', error: '' } });
  assert.match(line, /Run stopped on request/);
  assert.ok(!/var\(--bad\)/.test(line), 'a requested stop is not an error');
  assert.match(stopLineHtml({ last_stop: { reason: 'llm_error', error: 'context length exceeded' } }), /var\(--bad\)/);
  assert.strictEqual(stopLineHtml({ last_stop: null }), '');
  // Every recorded stop is said in words, by the strip and by the panel,
  // and the panel shows the record's own text under it.
  for (const [reason, words] of [
    ['llm_transport', 'Run stopped — the model call stayed lost after the retries'],
    ['report_stall', 'Run stopped — the report phase stalled after the wrap-up'],
    ['loop_mode_refused', 'Run not started — the loop mode (ATLAS_LOOP) was refused']]) {
    assert.strictEqual(label({ running: false, returncode: 2, finished_itself: false, stopped_reason: reason,
      finish_status: reason }), words);
    const said = stopLineHtml({ last_stop: { reason, finish_status: reason, error: 'what the record says' } });
    assert.ok(said.includes(`<strong>${words}</strong>`) && said.includes('what the record says'), reason);
  }
  // A word the table does not hold, on a record a run wrote at its end (it
  // carries a finish_status): said as itself, escaped, in both places. A
  // table key no writer has any more and an inherited property name are
  // such words.
  for (const reason of ['<b>halt</b>', 'token_cap', 'constructor']) {
    const words = AtlasShell.esc(`Run stopped (${reason})`);
    assert.strictEqual(label({ running: false, returncode: 2, finished_itself: false, stopped_reason: reason,
      finish_status: reason }), words);
    const said = stopLineHtml({ last_stop: { reason, finish_status: reason, error: '<i>why</i>' } });
    assert.ok(said.includes(`<strong>${words}</strong>`) && said.includes('&lt;i&gt;why&lt;/i&gt;'), reason);
    assert.ok(!/<b>|<i>/.test(said), 'no markup from the record reaches the page');
  }
  // The same word on a record with no finish_status (live, or about to
  // start) is no ending: exit-code words in the strip, no line on the panel.
  assert.strictEqual(label({ running: false, returncode: 2, stopped_reason: 'halt' }), 'Run stopped before it finished');
  assert.strictEqual(stopLineHtml({ last_stop: { reason: 'halt', finish_status: '', error: 'x' } }), '');
  // No reason is never an empty pair of brackets.
  assert.strictEqual(label({ running: false, returncode: 2, finish_status: 'error' }), 'Run stopped before it finished');
  assert.strictEqual(stopLineHtml({ last_stop: { reason: '', finish_status: 'error', error: 'x' } }), '');
  // The run's activity is free text of any length: it is its own fact, which
  // may fold within itself on a phone, while the numeric facts stay whole.
  const live = runStripHtml({ running: true, dashboard_tracked: true, turns: 12, duration_seconds: 90,
    input_tokens: 1000, output_tokens: 200,
    activity: 'Intake: fingerprinting evidence 4/9 under /cases/CASE-A/evidence/<b>' }, {}).html;
  assert.match(live, /<span class="rb-activity"><b>Intake: fingerprinting evidence 4\/9 under \/cases\/CASE-A\/evidence\/&lt;b&gt;<\/b><\/span>/,
    'the activity is its own folding fact, escaped');
  assert.match(live, /<span>turn <b>12<\/b><\/span>/, 'a numeric fact keeps the plain, unbreakable item');
  assert.strictEqual((live.match(/class="rb-activity"/g) || []).length, 1);
  assert.match(stopLineHtml({ last_stop: { reason: 'undecided_evidence', finish_status: 'stopped_undecided',
    error: '3 content class(es) with neither a read nor a reason: CORP-WS01 3.' } }),
    /var\(--bad\)[\s\S]*neither a read nor a reason[\s\S]*CORP-WS01 3/);
}

function answers() {
  const row = questionRow('CASE-A', { id: 'task-0001', text: 'Did jane.doe sign in to CORP-WS01?', bucket: 'answered',
    status: 'answered', status_label: 'Answered',
    answer: { has_answer: true, language: 'de', verdict: 'Answer', confidence: 'LIKELY',
      summary: 'jane.doe hat sich an CORP-WS01 angemeldet.', supporting: [], conflicts: [], gaps: [] } });
  assert.match(row, /<div class="ans" lang="de">jane\.doe hat sich/, 'the summary carries the report language');
  assert.match(row, /<div class="verdict">Answer<\/div>/, 'the verdict label keeps the page language');
  const none = questionRow('CASE-A', { id: 'task-0002', text: 'Was data copied?', bucket: 'open', status: 'open',
    status_label: 'Open', answer: { has_answer: false, language: 'de', supporting: [], conflicts: [] } });
  assert.ok(!/\slang=/.test(none), 'a card without an answer carries no language mark');
}

dialog().then(confirm).then(resumeLabel).then(strip).then(answers).then(() => { console.log('overview harness: ok'); process.exit(0); },
  (e) => { console.error((e && e.stack) || e); process.exit(1); });
