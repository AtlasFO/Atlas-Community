// Runs the Questions page's own script under node with a stub shell and
// DOM and renders question cards: an answer carries the report's language
// on its summary (teaser and body), a card without an answer carries no
// language mark. Run by test_overview_js.py.
'use strict';
const fs = require('fs');
const assert = require('assert');

const html = fs.readFileSync(process.argv[2], 'utf8');
const src = html.slice(html.lastIndexOf('<script>') + '<script>'.length,
                       html.lastIndexOf('</script>'));
const el = () => ({ innerHTML: '', addEventListener() {}, querySelectorAll: () => [], querySelector: () => null });
globalThis.document = { getElementById: el, querySelector: () => null, querySelectorAll: () => [],
  addEventListener() {} };
globalThis.window = globalThis;
globalThis.location = { search: '', hash: '' };
globalThis.AtlasShell = {
  esc: (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;'),
  activeCase: () => 'CASE-A', isTransient: () => false, timeAgo: () => 'now',
  api: async () => ({}), poll: () => () => {}, init: () => {}, roleAtLeast: () => true,
};
new Function(src + '\n;globalThis.__questions = { card };')();
const { card } = globalThis.__questions;

const answered = card({ id: 'task-0001', text: 'Did jane.doe sign in to CORP-WS01?', bucket: 'answered',
  status: 'answered', status_label: 'Answered',
  answer: { has_answer: true, language: 'de', verdict: 'Indicators found', confidence: 'LIKELY',
    summary: 'jane.doe hat sich an CORP-WS01 angemeldet.', supporting: [], conflicts: [], gaps: [] } });
assert.match(answered, /<div class="q-sub" lang="de">jane\.doe hat sich/, 'the teaser carries the report language');
assert.match(answered, /<div class="q-answer" lang="de">jane\.doe hat sich/, 'the answer carries the report language');
const open = card({ id: 'task-0002', text: 'Was data copied?', bucket: 'open', status: 'open',
  status_label: 'Open', answer: { has_answer: false, language: 'de', supporting: [], conflicts: [] } });
assert.ok(!/\slang=/.test(open), 'a card without an answer carries no language mark');
console.log('questions harness: ok');
