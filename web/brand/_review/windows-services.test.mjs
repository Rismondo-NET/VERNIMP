// The Windows service catalogue on a computer page: what each service serves, when it expires and how it
// is renewed. Synthetic data, no browser and no server.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const read = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8');
const V = { secure: { href: (id, { place }) => `#secure/system/${id}?place=${place}` }, views: {}, current: {}, app: { session: { user: { role: 'admin' } } }, actions: { register() {} }, api: { isSample: () => false } };
const ctx = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl });
for (const script of ['ui', 'forms', 'model', 'pieces', 'causes', 'host-issuers', 'secure-model', 'views-hosts']) vm.runInContext(read(`web/static/${script}.js`), ctx);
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
  assert.match(out, /could not read the selected certificate, so VERNIMP cannot tell when it ends/);
  assert.match(out, /Renews with the IIS binding of the same site/);
  assert.match(out, /Renews when this instance is a place in VERNIMP/);
  assert.match(out, /Veeam Backup &amp; Replication/);
  assert.match(out, /Installed · certificate not read/);
});

test('an older agent, an empty catalogue and a hostile report each read as what they are', () => {
  assert.match(page(undefined), /The last inspection did not report them\. Windows agent 1\.1\.40 or later/);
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

test('SQL Server is offered when the inspection found an instance', () => {
  const presence = (discovery) => V.model.placePresence('sql_server', V.model.windowsInspection({ observations: { inventory: { result: { discovery } } } }));
  assert.equal(presence({ coverage: {}, services: [{ service: 'sql_server', state: 'read', uses: [{ place: 'Instance PROD01' }] }] }), 'found');
  assert.equal(presence({ coverage: {}, services: [] }), 'absent');
  assert.equal(presence({ coverage: {} }), 'unknown', 'an older agent');
});

test('a host offers SQL Server only for a system that takes it', () => {
  const host = { id: 'h', state: 'active', connection_profile_id: 'p' };
  const services = [{ service: 'sql_server', state: 'read', uses: [{ place: 'Instance PROD01', fingerprint: sql }] }];
  const offer = (...consumers) => V.hostInventory.usageReport({ ...base, services }, host, consumers).text;
  const add = /#secure\/system\/p\?place=sql_server/;
  const web = { id: 'web', name: 'Web', bindings: [{ id: 'b', kind: 'iis' }] };
  assert.match(offer(web), add);
  assert.doesNotMatch(offer(web), /#consumers\/web\/bind/);
  assert.match(offer(web, { id: 'sql', name: 'Databases', bindings: [] }), /#consumers\/sql\/bind\?kind=sql_server/);
  assert.match(offer({ id: 'other', name: 'Other', bindings: [{ id: 'b', kind: 'sql_server' }] }), add, 'a second instance needs another one');
});

test('a network policy is offered only when the agent can change it', () => {
  const services = [{ service: 'nps', state: 'read', uses: [
    { place: 'Network policy B_ro _ Gast:443:', policy: 'Büro & Gast:443:', fingerprint: sql }, { place: 'Network policy Smart card VPN', policy: 'Smart card VPN', manual: 'form', fingerprint: ftp },
    { place: 'Network policy Wi_Fi', manual: 'name', note: 'missing' }] }];
  const offer = (version) => V.hostInventory.usageReport({ ...base, services }, { id: 'h', state: 'active', connection_profile_id: 'p', windows_payload_version: version }).text;
  const now = offer('1.1.46');
  assert.match(now, /Network policy Büro &amp; Gast:443:[\s\S]*Renews when this policy is a place in VERNIMP\.[\s\S]*place=nps[\s\S]*Smart card VPN/);
  assert.match(now, /Smart card VPN[\s\S]*Select the certificate of this policy in nps\.msc\./);
  assert.match(now, /Wi_Fi[\s\S]*cannot use the name of this policy/, 'a name that cannot be used does not vanish');
  assert.equal(now.match(/place=nps/g).length, 1);
  const older = offer('1.1.44');
  assert.match(older, /Update the Windows agent to 1\.1\.46 or later/);
  assert.doesNotMatch(older, /place=nps/);
});

test('the computer page names each mail connector, and the website of Exchange once', () => {
  const [mail, relay, own] = ['ab'.repeat(32), 'cd'.repeat(32), 'ef'.repeat(32)];
  const site = (place, fingerprint) => [{ provider: 'iis', place, fingerprint }, { provider: 'exchange', place: 'IIS ' + place, fingerprint }];
  const discovery = { coverage: { iis: 'read', exchange: 'partial' },
    uses: [...site('Default Web Site *:443:', mail), ...site('Exchange Back End *:444:', own), { provider: 'exchange', place: 'Exchange SMTP send Old', fingerprint: relay }],
    services: [{ service: 'exchange', state: 'partial', uses: [{ place: 'Receive connector on port 25: B_ro', policy: 'Büro $1', fingerprint: mail }, { place: 'Receive connector on port 587: Client', policy: 'Client' },
      { place: 'Receive connector between servers on port 2525: Default', fingerprint: own }, { place: 'Receive connector on port 25: Scanner', policy: 'Scanner', note: 'automatic' }, { place: 'POP', note: 'no_tls' },
      { place: 'Receive connector on port 25: Printer', policy: 'Printer', names: '<I>CN=Example CA<S>CN=<b>mail</b>' }, { place: 'Send connector: B_ro', policy: 'Büro', names: '<I>CN=Example CA<S>CN=mail.example.test' }] }] };
  const host = { id: 'h', hostname: 'ex1.example.test', state: 'active', mode: 'deliver', windows_payload_version: '1.1.46', windows_role_report: 'managed:iis' };
  const inventory = { job_id: 'j', result: { certificates: [mail, relay, own].map((fingerprint) => ({ fingerprint, not_after: '2027-06-01T00:00:00Z' })), discovery } };
  const page = V.hostInventory.usageReport(discovery, { ...host, observations: { inventory } }).text;
  const row = (place) => page.split('<tr role="row">').find((r) => r.includes(place));
  assert.equal(page.match(/Default Web Site/g).length, 1);
  assert.match(row('Default Web Site'), /Default Web Site \*:443<\/span><small>Website of Exchange<\/small>[^]*Manage with VERNIMP/, 'the website is a place of IIS');
  assert.match(row('Exchange Back End'), /Normally it keeps its own certificate/);
  for (const place of ['SMTP, connector Büro $1, port 25', 'SMTP between servers, connector Default, port 2525']) {
    assert.match(row(place), /Update the Windows agent to 1\.1\.48 or later/, place);
    assert.doesNotMatch(row(place), /Manage with VERNIMP/, place);
  }
  for (const place of ['POP</span>', 'Send connector: Büro', 'Exchange SMTP send Old']) assert.doesNotMatch(row(place), /<a |Manage with VERNIMP/, place);
  // The link says which of the certificates is meant.
  const ready = V.hostInventory.usageReport(discovery, { ...host, connection_profile_id: 'p', windows_payload_version: '1.1.48', observations: { inventory } }).text.split('<tr role="row">');
  for (const [place, fingerprint] of [['SMTP, connector Büro $1, port 25', mail], ['SMTP between servers, connector Default, port 2525', own]]) {
    const at = ready.find((r) => r.includes(place));
    assert.match(at, /Renews when the mail services of this server are a place in VERNIMP\./, place);
    assert.ok(decodeURIComponent(at.replace(/&amp;/g, '&')).includes('place=exchange?option.replaces=' + fingerprint), at);
  }
  assert.match(row('SMTP, connector Client, port 587'), /The agent could not read a certificate\./);
  assert.match(row('SMTP, connector Scanner, port 25'), /names no certificate, and the agent cannot ask its port/);
  assert.match(row('POP</span>'), /STARTTLS was not advertised to this agent\./);
  assert.match(row('connector Printer, port 25'), /Names CN=&lt;b&gt;mail&lt;\/b&gt; of issuer CN=Example CA; its port cannot be asked\./);
  assert.match(row('Send connector: Büro'), /Names CN=mail\.example\.test of issuer CN=Example CA\./);
  const gone = V.hostInventory.usageReport({ ...discovery, uses: [], services: [{ service: 'exchange', state: 'absent', uses: [] }] }, { ...host, observations: { inventory } }).text;
  assert.match(gone, /found none of the other services/);
  assert.doesNotMatch(gone, /IMAP/);
  const website = V.hostInventory.usageReport({ ...discovery, coverage: { exchange: 'read', adfs: 'read' }, uses: site('Default Web Site *:443:', mail) }, { ...host, observations: { inventory } }).text;
  assert.equal(website.match(/Read · no references/g).length, 1, 'the website is a reference of Exchange, although it stands under IIS');
  // The list of certificates and the services that the agent may change.
  const whole = V.views.host.render({ host: { ...host, observations: { bindings: [], inventory } }, services: [], alerts: [], connectionProfiles: [], consumers: [] }).text;
  assert.match(whole, /SMTP, connector Büro \$1, port 25/);
  assert.doesNotMatch(whole, /value="exchange"|Exchange · IIS Default/);
});

test('a restart is chosen separately and says what it does', () => {
  const page = (version, report) => V.views.host.render({ host: { id: 'h', hostname: 'server.example.test', state: 'active', mode: 'deliver', agent_version: '0.1.32',
    windows_payload_version: version, windows_role_report: report, windows_roles: report.split(':')[1], observations: { bindings: [] } }, services: [], alerts: [], connectionProfiles: [], consumers: [] }).text;
  const current = page('1.1.41', 'managed:sql_server');
  assert.match(current, /Windows agent 1\.1\.43 or later is needed for: AD FS\./);
  assert.match(current, /Windows agent 1\.1\.46 or later is needed for: Network Policy Server\./);
  assert.doesNotMatch(current, /value="adfs"/);
  assert.match(current, /value="sql_server" checked/);
  assert.match(current, /<label class="check dependent"><input type="checkbox" name="service-role" value="sql_server_restart"\s*\/>/);
  assert.match(current, /Every connection to its databases ends/);
  assert.match(current, /Only this selection can allow Report server, SQL Server, Web Application Proxy, IIS Management Service\. The local settings of the computer never do/);
  const older = page('1.1.40', 'managed:iis');
  assert.doesNotMatch(older, /value="sql_server|Only this selection/);
  assert.match(older, /Windows agent 1\.1\.41 or later is needed for: Report server, SQL Server, Web Application Proxy, IIS Management Service\./);
  const farm = page('1.1.43', 'managed:adfs');
  assert.match(farm, /value="adfs" checked[^>]*><span>AD FS<small>Lets the agent on the primary server change the certificate on every server of the farm/);
  assert.match(farm, /Only this selection can allow AD FS, Report server/);
  assert.match(farm, /Windows agent 1\.1\.46 or later is needed for: Network Policy Server\./);
  const radius = page('1.1.46', 'managed:adfs');
  assert.match(radius, /Windows agent 1\.1\.48 or later is needed for: Exchange\./);
  assert.doesNotMatch(radius, /value="exchange"/);
  const mail = page('1.1.48', 'managed:adfs');
  assert.doesNotMatch(mail, /or later is needed for/);
  assert.match(mail, /value="exchange"\s*\/><span>Exchange<small>[^<]*hide the old one\. It does not change the settings of Exchange\./);
  assert.match(radius, /value="nps"\s*\/><span>Network Policy Server<small>[^<]*shared secrets of the RADIUS clients[^<]*only SYSTEM can read it/);
  assert.doesNotMatch(radius, /nps_restart/, 'the agent never restarts this service');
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
