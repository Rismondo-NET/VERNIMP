// The Windows service catalogue on a host page: what each service serves, when it expires and how it
// is renewed. Synthetic data, no browser and no server.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const read = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8');
const V = { views: {}, current: {}, app: { session: { user: { role: 'admin' } } }, actions: { register() {} }, api: { isSample: () => false } };
const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl });
for (const script of ['ui', 'forms', 'model', 'pieces', 'causes', 'host-issuers', 'views-hosts']) vm.runInContext(read(`web/static/${script}.js`), ctx);
V.ui.clock.now = () => Date.parse('2027-01-01T00:00:00Z');

const sql = 'ab'.repeat(32);
const ftp = 'cd'.repeat(32);
const base = { coverage: { personal_store: 'read' }, uses: [] };
const page = (services, host = { id: 'h' }) => V.hostInventory.usageReport({ ...base, services }, host).text;

test('each service names its place, certificate, expiry and way of renewal, soonest expiry first', () => {
  const out = page([
    { service: 'sql_server', state: 'partial', uses: [
      { place: 'Instance MSSQLSERVER', fingerprint: sql, not_after: '2027-06-01T00:00:00Z' }, { place: 'Instance OLD', note: 'missing' }] },
    { service: 'iis_ftp', state: 'read', uses: [{ place: 'Files *:21:', fingerprint: ftp, not_after: '2026-12-01T00:00:00Z' }] },
    { service: 'wsus', state: 'read', uses: [{ place: 'Updates *:8531:', fingerprint: ftp, not_after: '2026-12-01T00:00:00Z' }] },
    { service: 'veeam', state: 'present', uses: [] },
  ]);
  assert.ok(out.indexOf('IIS FTP') < out.indexOf('Instance MSSQLSERVER'), 'soonest expiry first');
  assert.match(out, /Expired/);
  assert.match(out, /Partly read/);
  assert.match(out, /The selected certificate is not in a certificate store the agent can read/);
  assert.match(out, /Renews with the IIS binding of the same site/);
  assert.match(out, /SQL Server Configuration Manager/);
  assert.match(out, /Veeam Backup &amp; Replication/);
  assert.match(out, /Installed · certificate not read/);
});

test('an older agent, an empty catalogue and a hostile report each read as what they are', () => {
  assert.match(page(undefined), /Not reported\. Windows agent 1\.1\.40 or later/);
  assert.match(page([]), /found none of the other services/);
  const out = page([{ service: '<img src=x>', state: 'read', uses: [{ place: '<script>', note: '<b>' }] }]);
  assert.doesNotMatch(out, /<img|<script|<b>/);
  assert.doesNotMatch(V.hostInventory.usageReport({ coverage: { tomcat: 'read' }, uses: [] }, { id: 'h', linux: {} }).text, /Other services/);
});

test('the console names every service the agent can report', () => {
  const list = /\$script:WorkerServiceCatalogue = @\(([\s\S]*?)\n\)/.exec(read('worker/windows/Services.ps1').replaceAll('\r', ''))[1];
  assert.deepEqual([...list.matchAll(/'([a-z0-9_]+)'/g)].map((m) => m[1]).sort(), Object.keys(V.hostInventory.catalogue).sort());
});

const app = '7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10';
test('an HTTP.sys application is offered when the inspection found one, and never hidden on a guess', () => {
  const presence = (discovery) => V.model.placePresence('http_sys_app', V.model.windowsInspection({ observations: { inventory: { result: { discovery } } } }));
  const coverage = { http_sys: 'read' };
  const uses = [{ place: `ip 0.0.0.0:8443 app ${app}`, fingerprint: sql }];
  assert.equal(presence({ coverage, services: [{ service: 'http_sys_app', state: 'read', uses }] }), 'found');
  assert.equal(presence({ coverage, services: [{ service: 'http_sys_app', state: 'unavailable', uses: [] }] }), 'unknown');
  assert.equal(presence({ coverage, services: [] }), 'absent');
  assert.equal(presence({ coverage: { http_sys: 'partial' }, services: [] }), 'unknown');
  assert.equal(presence({ coverage }), 'unknown', 'an older agent');
});

test('the role is offered only for an agent that knows it', () => {
  const roles = (version) => V.views.host.render({ host: { id: 'h', hostname: 'server.example.test', state: 'active', mode: 'deliver', agent_version: '0.1.32',
    windows_payload_version: version, windows_role_report: 'local:iis', observations: { bindings: [] } }, services: [], alerts: [], connectionProfiles: [], consumers: [] }).text;
  for (const version of ['1.1.40', '1.1.41', '1.2.3', '2.0.0']) assert.match(roles(version), /name="service-role" value="http_sys_app"/, version);
  for (const version of ['1.1.39', '1.1.9', '', undefined, '1.1']) {
    assert.doesNotMatch(roles(version), /value="http_sys_app"/, String(version));
    assert.match(roles(version), /HTTP\.sys applications need Windows agent 1\.1\.40/);
  }
});
