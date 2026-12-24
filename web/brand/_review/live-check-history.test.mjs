import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function reports(role, mode = 'live') {
  const now = Date.parse('2026-01-02T12:00:00Z');
  const app = { app: { mode, session: { user: { role } } }, actions: { register() {} }, current: { loadedAt: now }, customerReports: { tabs: () => '' } };
  const ctx = vm.createContext({ window: { Vernimp: app } });
  for (const file of ['ui.js', 'tables.js', 'views-overview.js', 'views-reports.js']) {
    vm.runInContext(readFileSync(new URL('../../static/' + file, import.meta.url), 'utf8'), ctx);
  }
  app.ui.clock.now = () => now;
  return app.views['reports-inventory'];
}

const data = { certificates: [], alerts: [], probes: [] };

test('Live history has its own date range and both formats for global and scoped readers', () => {
  for (const role of ['viewer', 'scoped']) {
    const view = reports(role);
    const markup = view.render(data).text;
    const history = markup.match(/<form class="report-range report-history"[\s\S]*?<\/form>/)?.[0];
    assert.match(history, /action="\/api\/v1\/reports\/certificates" method="get"/);
    assert.match(history, /name="view" value="history"/);
    assert.match(history, /name="format" value="html" formtarget="_blank"/);
    assert.match(history, /Print \/ PDF for live check history/);
    assert.match(markup, /view=compliance&amp;format=html" target="_blank" rel="noopener" aria-label="Print \/ PDF for certificate compliance/);
    assert.match(history, /name="format" value="csv"/);
    assert.match(history, /Before \(UTC\)/);
    assert.match(history, /cannot establish uptime/);
    assert.doesNotMatch(history, /disabled/);
    assert.equal(markup.includes('/api/v1/reports/audit'), role === 'viewer');
    assert.doesNotMatch(view.render({ noAccess: true }).text, /report-history/);
  }
  assert.match(reports('viewer', 'sample').render(data).text, /report-history[^]*?<fieldset class="report-download-row" disabled/);
});

test('Printing reuses the complete report and waits for an explicit click', () => {
  const source = readFileSync(new URL('../../static/report-print.js', import.meta.url), 'utf8');
  for (const state of ['empty', 'interrupted', 'unsupported', 'ready']) {
    let clicks = 0;
    const events = {};
    const button = {
      disabled: true, parentElement: {},
      addEventListener(name, fn) { events[name] = fn; },
    };
    const document = {
      getElementById(id) {
        if (id === 'report-print') return state === 'empty' ? null : button;
        if (id === 'report-end' && state !== 'interrupted') return {};
        return null;
      },
    };
    const window = state === 'unsupported' ? {} : { print() { clicks++; } };
    vm.runInNewContext(source, { window, document });
    assert.equal(clicks, 0);
    assert.equal(button.disabled, state !== 'ready');
    if (state === 'interrupted') assert.match(button.parentElement.textContent, /incomplete/);
    if (state === 'ready') {
      events.click();
      assert.equal(clicks, 1);
    } else assert.equal(events.click, undefined);
  }
});

function rangeForm(history) {
  const events = {};
  const error = {};
  const from = {
    focus() { this.focused = true; },
    setAttribute(name, value) { this[name] = value; },
    removeAttribute(name) { delete this[name]; },
  };
  return {
    classList: { contains: (name) => history && name === 'report-history' },
    elements: { from, to: {} },
    querySelector: (selector) => selector === '.field-error' ? error : null,
    addEventListener(name, fn) { events[name] = fn; },
    submit(start, end) {
      this.elements.from.value = start;
      this.elements.to.value = end;
      events.input();
      let blocked = false;
      events.submit({ preventDefault() { blocked = true; } });
      assert.equal(blocked, Boolean(error.textContent));
      assert.equal(from['aria-invalid'] === 'true', blocked);
      if (blocked) assert.ok(from.focused);
      return error.textContent;
    },
  };
}

test('Invalid dates prevent navigation and history filters survive refresh independently of audit', () => {
  const view = reports('viewer');
  const params = {};
  function bind() {
    const history = rangeForm(true);
    const audit = rangeForm(false);
    const page = {
      querySelector: () => ({ addEventListener() {} }),
      querySelectorAll: (selector) => selector === '.report-range' ? [history, audit] : [],
      addEventListener() {},
    };
    view.bind({ querySelector: () => page }, data, params);
    return { history, audit };
  }
  const { history, audit } = bind();
  assert.match(history.submit('2026-01-01', '2026-01-01'), /before/);
  assert.match(history.submit('2026-02-01', '2026-03-01'), /past/);
  assert.match(history.submit('2024-01-01', '2025-01-02'), /366/);
  assert.equal(history.submit('', ''), '');
  assert.equal(history.submit('2024-01-01', '2025-01-01'), '');
  assert.match(audit.submit('2026-03-03', '2026-03-02'), /before/);
  assert.equal(audit.submit('2026-03-03', '2026-03-10'), '');
  const after = bind();
  assert.equal(after.history.elements.from.value, '2024-01-01');
  assert.equal(after.history.elements.to.value, '2025-01-01');
  assert.equal(after.audit.elements.from.value, '2026-03-03');
  assert.equal(after.audit.elements.to.value, '2026-03-10');
});
