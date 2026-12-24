// Render the shipped report and markup helpers with synthetic, read-only responses.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';

const checked = '2026-12-10T12:00:00Z';
const expiry = '2027-03-04T00:00:00Z';
const certificate = { id: 'cert', name: 'Service', caProfile: 'Configured only', bindingIds: ['binding'], totalBindings: 1 };
const probe = {
  bindingId: 'binding', host: 'service.example', port: 443, sni: 'dns.example', checkedAt: checked,
  servedFingerprint: 'fp', servedNotAfter: expiry, servedIssuer: 'CN=Wire', chainResult: 'untrusted',
  fingerprintMatch: true, nameMatch: true,
};
const delivery = {
  id: 'one/two', certificateId: 'cert', versionNumber: 3, versionFingerprint: 'fp', consumerName: 'Test',
  bindings: [{ bindingId: 'binding', verifiable: true }], endpoints: [probe],
};
const monitor = {
  id: 'test/monitor', name: 'Test monitor', address: 'test.example:443', protocol: 'tls',
  lastCheckedAt: checked, lastExpiry: expiry, lastStatus: 'observed',
  lastTrust: { issuer: 'CN=<em>Test</em>', chainResult: 'trusted', nameMatches: false, trustRoots: ['installation_ca'] },
};

function fixture(overrides = {}, role = 'viewer', teams = [{}]) {
  const responses = {
    reportCertificates: { certificates: [certificate] }, deployments: { deployments: [delivery] },
    monitorEndpoints: { endpoints: [monitor] }, ...overrides,
  };
  const calls = [];
  const V = {
    app: { session: { user: { role } } }, teamAccess: async () => ({ teams }), customerReports: { tabs: () => '' },
    api: {
      isSample: () => false,
      async call(name) {
        calls.push(name);
        const reply = responses[name];
        if (reply instanceof Error) throw reply;
        return reply;
      },
    },
  };
  const context = { window: { Vernimp: V } };
  for (const file of ['ui', 'parts', 'model', 'pieces', 'views-overview', 'views-reports']) {
    const url = new URL(`../../static/${file}.js`, import.meta.url);
    runInNewContext(readFileSync(url, 'utf8'), context, { filename: file });
  }
  V.ui.clock.now = () => Date.parse('2026-12-12T12:00:00Z');
  const view = V.views['service-trust'];
  return { calls, render: async () => view.render(await view.load()).text, V };
}

test('service trust separates server chain, TLS name, fingerprint and configured CA', async () => {
  const { calls, render } = fixture();
  const body = await render();
  assert.deepEqual(calls, ['reportCertificates', 'monitorEndpoints', 'deployments']);
  assert.match(body, /Trust on other machines, browsers and applications is unknown/);
  assert.match(body, /#deployments\/one%2Ftwo/);
  assert.match(body, /#discovery\/monitored-endpoints\/test%2Fmonitor/);
  assert.match(body, /CN=Wire[\s\S]*Configured CA · Configured only[\s\S]*Not trusted[\s\S]*Matches v3/);
  assert.match(body, /CN=&lt;em&gt;Test&lt;\/em&gt;[\s\S]*Trusted[\s\S]*installation ca[\s\S]*Mismatch/);
  assert.match(body, /0 trusted · 1 failed · 0 unknown/);
  assert.match(body, /1 trusted · 0 failed · 0 unknown/);
  assert.ok(body.includes(checked) && body.includes(expiry));
  assert.doesNotMatch(body, /<em>|Verified|<form|download=/);
});

test('unusable, missing and older checks never promote stale trust or a CA profile to issuer', async () => {
  const { render } = fixture({
    deployments: { deployments: [{ ...delivery, endpoints: [{ ...probe, configuredReadAt: expiry }] }, delivery] },
    monitorEndpoints: { endpoints: [
      { ...monitor, lastStatus: 'unreachable' }, { ...monitor, paused: true },
      { ...monitor, lastTrust: undefined }, { ...monitor, lastStatus: '' },
    ] },
  });
  const body = await render();
  for (const label of ['Check predates read-back', 'Unreachable', 'Paused', 'Probe details unavailable', 'Awaiting first probe'])
    assert.ok(body.includes(label), label);
  assert.match(body, /Unknown[\s\S]*Configured CA · Configured only/);
  assert.match(body, /0 trusted · 0 failed · 4 unknown/);
  assert.doesNotMatch(body, /CN=|>Trusted<|Matches v3|2027-03-04/);
});

test('team-only access omits global monitors and empty teams load nothing', async () => {
  const team = fixture({}, 'scoped');
  assert.doesNotMatch(await team.render(), /Monitored endpoints|Test monitor/);
  assert.deepEqual(team.calls, ['reportCertificates', 'deployments']);
  const none = fixture({}, 'scoped', []);
  assert.match(await none.render(), /need read access/);
  assert.deepEqual(none.calls, []);
});

test('one unavailable source preserves the other and session failures reach the shell', async () => {
  const down = new Error('private response');
  const partial = await fixture({ reportCertificates: down }).render();
  assert.match(partial, /Results unavailable[\s\S]*Test monitor/);
  assert.match(partial, /data-action="reload-view"/);
  assert.doesNotMatch(partial, /private response/);
  assert.match(await fixture({ monitorEndpoints: down }).render(), /CN=Wire[\s\S]*Results unavailable/);
  await assert.rejects(fixture({ monitorEndpoints: Object.assign(new Error(), { status: 401 }) }).render(), { status: 401 });
});

test('rollback ties, unknown chain codes and missing name evidence stay uncertain', async () => {
  const { render } = fixture({
    deployments: { deployments: [{ ...delivery, rollbackEndpoints: [probe] }] },
    monitorEndpoints: { endpoints: [{ ...monitor, lastTrust: { chainResult: 'future', nameMatches: null } }] },
  });
  const body = await render();
  assert.match(body, /Rollback · review delivery/);
  assert.equal(body.match(/0 trusted · 0 failed · 1 unknown/g)?.length, 2);
  assert.doesNotMatch(body, /CN=Wire|>Mismatch<|>Matches<|>Trusted</);
});

test('a retired delivery cannot revive trust from an earlier plan', async () => {
  const { render } = fixture({ deployments: { deployments: [{ ...delivery, retired: true }, delivery] } }, 'scoped');
  const body = await render();
  assert.match(body, /Historical delivery/);
  assert.doesNotMatch(body, /CN=Wire|Matches v3/);
});

test('empty reports link to service trust and distinguish missing evidence from a source failure', async () => {
  const { V, render, calls } = fixture({
    reportCertificates: { certificates: [] }, monitorEndpoints: { endpoints: [] }, alerts: { alerts: [] },
  });
  const report = V.views['reports-inventory'];
  assert.match(report.render(await report.load()).text, /href="#reports\/trust">Service trust/);
  const body = await render();
  assert.match(body, /No delivery probes to show/);
  assert.match(body, /No watched services/);
  assert.doesNotMatch(body, /Results unavailable/);
  assert.deepEqual(calls, ['reportCertificates', 'alerts', 'monitorEndpoints', 'reportCertificates', 'monitorEndpoints']);
});

test('an unfinished restore cannot display a previously trusted chain', async () => {
  const { render } = fixture({
    deployments: { deployments: [{ ...delivery, state: 'needs_attention',
      bindings: [{ ...delivery.bindings[0], state: 'restoring' }],
      endpoints: [{ ...probe, chainResult: 'trusted' }] }] },
    monitorEndpoints: { endpoints: [] },
  });
  const body = await render();
  assert.match(body, /Rollback · review delivery/);
  assert.doesNotMatch(body, /CN=Wire|>Trusted<|Matches v3/);
});
