// After a failed delivery the older version is still served. The list and the page show its end date, not that of the newest
// version, and fall back to the newest one while nothing was seen. The overview gets the date from GET /incidents.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const NOW = Date.parse('2026-12-13T10:00:00Z');
const V = {
  views: {}, current: { data: {}, name: 'overview' }, api: { isSample: () => false, keyed: () => ({}) }, actions: { register: () => {} },
  app: { session: { user: { role: 'viewer' } }, reload: () => {} }, settingsTitle: () => '', confirm: { note: () => '' },
};
const localStorage = { getItem: () => null, setItem: () => {} };
const ctx = vm.createContext({ window: { Vernimp: V }, location: { origin: 'https://console.example.test', hash: '#certificates' }, URL, URLSearchParams, Intl, localStorage });
for (const script of ['ui', 'tables', 'model', 'pieces', 'parts', 'causes', 'causes/generic', 'approvals', 'views-teams', 'views-monitor', 'views-templates', 'views-certs', 'views-certificates', 'views-overview'])
  vm.runInContext(readFileSync(new URL(`../../static/${script}.js`, import.meta.url), 'utf8'), ctx);
V.ui.clock.now = () => NOW;

const certificate = (id, fields = {}) => ({ id, name: id + '.example.test', names: [id + '.example.test'], environment: 'production', caProfile: 'CA', caProfileId: 'ca',
  state: 'valid', currentVersion: 2, notAfter: '2027-03-01T00:00:00Z', renewalSource: 'fraction', renewalStartsAt: '2027-01-30T00:00:00Z', dnsProfiles: [],
  totalBindings: 1, verifiedBindings: 0, unprobedBindings: 0, failedBindings: 0, inProgressBindings: 0, notVerifiedBindings: 1, bindingIds: ['b-' + id], systems: [{ id: 's', name: 'Load balancer' }], status: { level: 'green', code: 'ok' }, next: { kind: 'renew', at: null }, ...fields });
const certificates = [
  certificate('newest', { servedNotAfter: '2027-02-01T00:00:00Z', notAfter: '2027-02-01T00:00:00Z' }),
  certificate('unseen', { servedNotAfter: null, notAfter: '2027-02-20T00:00:00Z' }),
  certificate('behind', { servedNotAfter: '2026-12-29T00:00:00Z' }),
  certificate('ended', { servedNotAfter: '2026-12-12T00:00:00Z' }),
];
const rowOf = (page, id) => page.slice(page.indexOf(`${id}.example.test</`)).split('</tr>')[0];

test('the certificate list shows the served date, and says so when nobody saw what is served', () => {
  const page = String(V.views.certificates.render({ certificates }).text).replaceAll('<wbr>', '');
  const expires = (id) => rowOf(page, id).match(/data-label="Until">(.*?)<\/td>/s)[1].replace(/<[^>]+>/g, "");
  assert.deepEqual(['behind', 'ended', 'newest', 'unseen'].map(expires), ['29 Dec 2026', '12 Dec 2026', '1 Feb 2027', 'Newest ends 20 Feb 2027']);
});

