import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

const root = new URL('../../../', import.meta.url);
const read = file => readFileSync(new URL(file, root), 'utf8');

// Only **Menu → Action** in a single bold span. Single labels and other separators
// are ignored. A literal can be stale or missing for a label built at runtime.
// This cannot check the order of steps or which roles see them.
test('guide paths use the words shown in the console', () => {
  const labels = new Set();
  for (const file of readdirSync(new URL('web/static/', root)).filter(f => f.endsWith('.js'))) {
    for (const [word] of read('web/static/' + file).matchAll(/(?<=['"`>])[^'"`<>\r\n]+(?=['"`<])/g))
      labels.add(word.trim());
  }
  const docs = readdirSync(new URL('docs/', root), { recursive: true })
    .filter(f => f.endsWith('.md')).map(f => 'docs/' + f.replaceAll('\\', '/'));
  const missing = [];
  for (const file of ['README.md', ...docs]) {
    const text = read(file);
    for (const match of text.matchAll(/\*\*([^*]+)\*\*/g)) {
      const path = match[1].replace(/\s+/g, ' ');
      // Some individual labels include an arrow, e.g. the Windows certificate store.
      if (!path.includes('→') || labels.has(path)) continue;
      for (const word of path.split(/ *→ */)) {
        if (!labels.has(word)) missing.push(`${file}:${text.slice(0, match.index).split('\n').length}: ${word}`);
      }
    }
  }
  if (missing.length) assert.fail([
    'These labels in bold guide paths were not found in web/static.',
    ...missing,
    'If the console is correct, fix the guide. Otherwise change the console and guide together.',
    'Use italics for paths in other products.',
  ].join('\n'));
});

test('the guides distinguish removing a system from removing one place', () => {
  for (const file of ['docs/RUNBOOK.md', 'docs/consumers/README.md']) {
    const instructions = read(file).split('\n').find(line => line.includes('Settings and removal') && line.includes('whole system'));
    assert.ok(instructions?.includes('Remove this system…'), file);
  }
});

test('instructions match the CA settings, Windows tray and Alerts filters', () => {
  const adcs = read('web/static/views-adcs.js');
  assert.ok(adcs.includes('Settings → Server settings → Certificate authorities → Roots of internal CAs'));
  assert.ok(!adcs.includes('Server settings → Roots of internal CAs'));
  for (const view of ['views-requests', 'views-address'])
    assert.ok(read('web/static/' + view + '.js').includes('Requests → Request a certificate…'), view);
  const dashboard = JSON.parse(read('docs/operations/grafana/vernimp.json'));
  assert.ok(dashboard.panels.some(p => p.description?.includes('Activity → Alerts') && p.description.includes('Show to Open')));
});
