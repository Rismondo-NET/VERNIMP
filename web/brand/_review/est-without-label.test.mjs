import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

// F221: an EST client that cannot enter a label uses the address without one (RFC 7030 3.2.2).
// The real html, chip, table and panel helpers, so escaping and markup are the ones people get.
function load({ role = 'admin', api = {}, overrides = {} } = {}) {
  const handlers = new Map();
  const forms = [];
  const choosers = [];
  const node = () => ({ classList: { toggle() {}, remove() {}, add() {} }, addEventListener() {}, removeEventListener() {}, focus() {}, showModal() {}, close() {}, querySelector: node, closest: node, querySelectorAll: () => [] });
  const document = { querySelector: node, getElementById: node, createElement: node, addEventListener() {}, documentElement: { dataset: {} } };
  const window = { Vernimp: {
    api: { isSample: () => false, keyed: () => () => 'key', call: async (name, options) => api[name]?.(options) },
    views: {}, model: {}, pieces: {}, app: { session: { user: { id: 'u', role } }, reload: async () => {} },
    actions: { handlers, register: (name, handler) => handlers.set(name, handler) }, current: { data: null, token: 1 },
  }, addEventListener() {}, matchMedia: () => ({ matches: false, addEventListener() {} }) };
  const context = vm.createContext({ window, document, location: { hash: '' }, navigator: {}, setTimeout, clearTimeout, URL, URLSearchParams, Intl, Date, console, CSS: { escape: (s) => s } });
  const run = (file) => vm.runInContext(readFileSync(new URL('../../static/' + file, import.meta.url), 'utf8'), context);
  run('ui.js');
  run('parts.js');
  const V = window.Vernimp;
  V.settingsTitle = (_, description, actions) => V.ui.html`${description}${actions}`;
  V.forms = { mount: (_, spec) => forms.push(spec), explain: (e) => e.message };
  Object.assign(V.ui, overrides);
  V.adcs = { chooser: (spec) => { choosers.push(spec); return () => {}; } };
  run('views-scep.js');
  return { V, forms, handlers, choosers };
}

const plain = (value) => JSON.parse(JSON.stringify(value));
const names = { dns: ['*.example.test'], commonNames: [], ipRanges: [], emailDomains: [], upnSuffixes: [], uriPrefixes: [], subject: {} };
const ca = { id: 'ca_1', name: 'Lab issuing CA', source: 'vernimp', environment: 'lab' };
const est = { id: 'est_1', name: 'Access points', protocol: 'est', caId: 'ca_1', environment: 'lab', enabled: true, authorization: 'one_time', names, keyTypes: ['ecdsa-p256'],
  keyUsages: ['digital_signature'], extendedKeyUsages: ['client_auth'], validityDays: 90, allowRenewal: true, renewalDays: 18, maxPerHour: 60, status: 'active', pending: 0,
  url: 'https://est.example.test:8443/.well-known/est/est_1', withoutLabel: false, withoutLabelOffered: true, withoutLabelUrl: 'https://est.example.test:8443/.well-known/est' };
const page = (V, profile) => V.views['settings-scep-profile'].render({ profile, ca, caProfiles: [ca], requests: [], challenges: [] }).text;
const row = (out) => out.match(/<dt>Address without a label<\/dt><dd>(.*?)<\/dd>/s)?.[1] || '';

test('the address without a label is off by default and names the profile that answers there', () => {
  const { V } = load();
  const off = row(page(V, est));
  assert.match(off, /Off\./);
  assert.match(off, /No profile answers there now/);
  assert.match(off, /data-action="scep-without-label" data-on="1"/);
  const taken = row(page(V, { ...est, withoutLabelNow: { id: 'est_2', name: '<Phones>', enabled: true } }));
  assert.match(taken, /href="#settings\/scep\/est_2">&lt;Phones&gt;<\/a> answers there now/);
});

test('a profile that answers there shows the address and can stop', () => {
  const { V } = load();
  const on = row(page(V, { ...est, withoutLabel: true, withoutLabelNow: { id: 'est_1', name: 'Access points', enabled: true } }));
  assert.match(on, /https:\/\/est\.example\.test:8443\/\.well-known\/est<\/code>/);
  assert.match(on, /Stop answering there/);
  assert.doesNotMatch(on, /answers there now/);
});

test('where tenants share the address, the page says why it is not offered and offers nothing', () => {
  const { V } = load();
  const out = row(page(V, { ...est, withoutLabelOffered: false, withoutLabelUrl: undefined }));
  assert.match(out, /Not offered on this server/);
  assert.match(out, /Tenants share its EST address/);
  assert.doesNotMatch(out, /data-action/);
});

test('viewers see the state without the action, and SCEP profiles have no such row', () => {
  const { V } = load({ role: 'viewer' });
  assert.doesNotMatch(row(page(V, est)), /data-action/);
  const { V: admin } = load();
  assert.equal(row(page(admin, { ...est, protocol: 'scep', url: 'https://pki.example.test/scep/est_1' })), '');
});

test('turning it on sends the profile that answers there now, so a stale page is refused', async () => {
  const calls = [];
  let shown;
  const buttons = {};
  const { V, handlers } = load({ api: { setSCEPWithoutLabel: (o) => { calls.push(o); } }, overrides: {
    openModal: (content) => { shown = content.text; return {}; }, closeModal() {}, $: (selector) => (buttons[selector] ||= { focus() {} }) } });
  V.current.data = { profile: { ...est, withoutLabelNow: { id: 'est_2', name: 'Phones', enabled: true } }, ca };
  handlers.get('scep-without-label')({ dataset: { on: '1' } });
  assert.match(shown, /Phones answers there now/);
  assert.equal(calls.length, 0, 'the dialog alone changes nothing');
  await buttons['#scep-decision-confirm'].onclick();
  assert.deepEqual(plain(calls[0]), { params: { id: 'est_1' }, body: { on: true, current: 'est_2' } });
  V.current.data = { profile: { ...est, withoutLabel: true, withoutLabelNow: { id: 'est_1', name: 'Access points', enabled: true } }, ca };
  handlers.get('scep-without-label')({ dataset: { on: '' } });
  assert.match(shown, /are then refused, as if the address did not exist/);
  await buttons['#scep-decision-confirm'].onclick();
  assert.deepEqual(plain(calls[1]), { params: { id: 'est_1' }, body: { on: false, current: 'est_1' } });
});

test('a profile that is off says that nobody gets an answer, and offers the way out', () => {
  const { V } = load();
  const own = row(page(V, { ...est, enabled: false, withoutLabel: true, withoutLabelNow: { id: 'est_1', name: 'Access points', enabled: false } }));
  assert.match(own, /Nobody gets an answer there now/);
  assert.match(own, /data-on=""[^>]*>Clear the choice…/);
  assert.doesNotMatch(own, /Stop answering there/, 'nobody gets an answer that could stop');
  const other = row(page(V, { ...est, withoutLabelNow: { id: 'est_2', name: 'Phones', enabled: false } }));
  assert.match(other, /Phones<\/a> is chosen for it and turned off, so nobody gets an answer there now/);
  assert.match(other, /data-on="1"/);
  const off = row(page(V, { ...est, enabled: false, withoutLabelNow: { id: 'est_2', name: 'Phones', enabled: true } }));
  assert.match(off, /Turn on this profile first/);
  assert.match(off, /data-action="start-scep-profile"/);
  assert.doesNotMatch(off, /data-action="scep-without-label"/);
});

test('a stored choice can be cleared where the server cannot answer there', () => {
  const { V } = load();
  const mine = { ...est, withoutLabel: true, withoutLabelNow: { id: 'est_1', name: 'Access points', enabled: true }, withoutLabelUrl: undefined };
  const converted = row(page(V, { ...mine, withoutLabelOffered: false }));
  assert.match(converted, /still chosen for the address from before\. It answers nobody there/);
  assert.match(converted, /data-action="scep-without-label" data-on=""[^>]*>Clear the choice…/);
  assert.match(row(page(V, mine)), /until the EST listener is set[^]*Stop answering there/);
  const { V: viewer } = load({ role: 'viewer' });
  assert.doesNotMatch(row(page(viewer, { ...mine, withoutLabelOffered: false })), /data-action/);
});
