import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

function consoleViews(role = 'admin', data = {}) {
  const V = {
    app: { session: { user: { role } } }, views: {}, current: { data },
    api: { isSample: () => false, keyed() {}, async call(name, options) {
      if (name === 'claimDiscovery') return options.body;
      return { [name]: data[name] || [] };
    } },
    forms: { mount(host, options) { V.form = options; } },
    templates: { certificateTemplateDetail: () => '', templateButton: () => '' },
  };
  const context = vm.createContext({ window: { Vernimp: V }, URL, URLSearchParams, Intl });
  for (const script of ['ui', 'tables', 'model', 'pieces', 'causes', 'causes/generic', 'causes/dns', 'approvals',
    'views-ops', 'views-certs', 'views-overview', 'views-settings', 'views-discovery']) {
    if (script === 'views-discovery') {
      const element = { isConnected: true, focus() {}, closest: () => ({ open: true }) };
      Object.assign(V.ui, { openModal: () => element, $: () => element, put: (_, msg) => { V.notice = msg.text; } });
    }
    vm.runInContext(readFileSync(new URL('../../static/' + script + '.js', import.meta.url), 'utf8'), context, { filename: script });
  }
  V.ui.clock.now = () => Date.parse('2026-01-03T00:00:00Z');
  return V;
}

const when = '2026-01-02T00:00:00Z';
const failure = { code: 'credential_rejected', summary: 'The DNS provider rejected the credential.', evidence: { dnsProfileId: 'dns_2' } };
const job = { id: 'order', kind: 'issue', subjectType: 'certificate', subjectId: 'cert', state: 'failed',
  names: new Map(), steps: [], createdAt: when, cause: failure };
const cert = { id: 'cert', name: 'site', names: ['site.example.test'], environment: 'staging', caProfile: 'CA', caProfileId: 'ca',
  dnsProfiles: [], rows: [], totalBindings: 0, bindingIds: [], versions: [], approvals: [], actions: {}, issueJob: job };
const alert = { id: 'alert', state: 'open', condition: 'issuance_failed', objectType: 'certificate', objectId: 'cert',
  title: 'Issuance failed', objectName: 'site', openedAt: when, severity: 'error', cause: failure, message: failure.summary };
const data = { certificates: [cert], caProfiles: [], dnsProfiles: [], connectionProfiles: [], consumers: [], deployments: [],
  alerts: [alert], jobs: [job], approvals: [], hosts: [] };
const dnsLink = /href="#settings\/dns\?profile=dns_2"/;
const queue = page => page.text.match(/<section [^>]*aria-labelledby="panel-needs-attention"[^]*?<\/section>/)?.[0] || '';

test('DNS rejection leads to its profile on orders, certificates, alerts and both Overview paths', () => {
  const V = consoleViews();
  for (const issueRecovery of ['', 'closed', 'collect']) {
    const order = { ...job, issueRecovery };
    for (const view of [V.views.job.render(order), V.views.certificate.render({ ...cert, issueJob: order }),
      V.alertList([alert], [cert], { jobs: [order] }), V.views.overview.render({ ...data, jobs: [order] }),
      V.views.overview.render({ ...data, jobs: [order], alerts: [] })]) {
      const content = queue(view) || view.text;
      assert.match(content, dnsLink);
      assert.ok(content.includes(failure.summary));
      assert.doesNotMatch(content, /href="#consumers\/connections/);
    }
    if (issueRecovery === 'closed') assert.doesNotMatch(V.views.job.render(order).text, /data-action="retry-job"/);
  }
});

test('address remedies distinguish the installed lab networks, loopback and private directory pins', () => {
  const V = consoleViews();
  for (const [reason, link, hint] of [
    ['lab_networks', '#settings/devices', 'lab_networks'],
    ['loopback', '#settings/ca?profile=ca', 'loopback option'],
    ['private_directory', '#settings/ca?profile=ca', 'private_acme_directories'],
    ['private_configuration', '#settings/ca?profile=ca', 'trust roots'],
    ['public_only', '#settings/ca?profile=ca', 'directory URL'],
    ['blocked', '#settings/ca?profile=ca', 'cannot allow this range'],
  ]) {
    const cause = { code: 'issuance_address_refused', summary: 'VERNIMP blocked the request.', evidence: { caProfileId: 'ca', reason } };
    const page = V.views.job.render({ ...job, cause }).text;
    assert.ok(page.includes(hint) && page.includes(link));
    const overview = queue(V.views.overview.render({ ...data, alerts: [{ ...alert, cause, message: cause.summary }] }));
    assert.ok(overview.includes(link) && overview.includes(cause.summary));
    assert.doesNotMatch(page + overview, /the system refused|#consumers\/connections|netguard/);
  }
});

test('profile actions respect access and preserve connection and CA credential routing', () => {
  const V = consoleViews();
  for (const code of ['dns_provider_authentication_failed', 'dns_tsig_key_rejected', 'credential_rejected']) {
    const cause = { ...failure, code };
    assert.match(V.causes.block(cause).text, dnsLink);
    const scoped = consoleViews('scoped').views.job.render({ ...job, cause }).text;
    assert.match(scoped, /Ask an administrator/);
    assert.doesNotMatch(scoped, /#settings|#consumers\/connections/);
  }
  assert.match(V.causes.block({ ...failure, evidence: { caProfileId: 'ca' } }).text, /#settings\/ca\?profile=ca/);
  assert.match(V.causes.block({ ...failure, evidence: {} }, { credentialHref: '#consumers/connections/one' }).text, /#consumers\/connections\/one/);
  const viewer = consoleViews('viewer').views.job.render(job).text;
  assert.match(viewer, /Ask an administrator/);
  assert.match(viewer, dnsLink);
});

test('the requested DNS provider appears first with its own action, and a missing profile is explicit', () => {
  const V = consoleViews();
  const dnsProfiles = ['dns_1', 'dns_2'].map(id => ({ id, name: id + ' name', zones: ['example.test'], provider: 'provider', environment: 'lab', status: 'credential_rejected' }));
  const render = profile => V.views['settings-dns'].render({ dnsProfiles, providers: [] }, { profile }).text;
  const page = render('dns_2');
  assert.ok(page.indexOf('data-id="dns_2"') >= 0 && page.indexOf('data-id="dns_2"') < page.indexOf('data-id="dns_1"'));
  assert.match(page, /data-action="replace-dns" data-id="dns_2"/);
  assert.match(render('deleted'), /no longer available/);
  assert.equal(dnsProfiles[0].id, 'dns_1');
  const caProfiles = dnsProfiles.map(p => ({ ...p, source: 'acme', directoryUrl: 'https://ca.example.test/directory' }));
  const authorities = V.views['settings-ca'].render({ caProfiles, entries: [] }, { profile: 'dns_2' }).text;
  assert.match(authorities, /Showing <strong>dns_2 name<\/strong> first/);
  assert.ok(authorities.indexOf('data-id="dns_2"') >= 0 && authorities.indexOf('data-id="dns_2"') < authorities.indexOf('data-id="dns_1"'));
});

test('Discovery asks for DNS only for ACME and drops stale choices after issuer changes', async () => {
  const sighting = { id: 's1', names: cert.names };
  const caProfiles = ['manual', 'unknown', 'acme', 'vernimp', 'adcs-agent'].map(source => ({ id: source, name: source, source, environment: 'staging' }));
  for (const dnsProfiles of [[], [{ id: 'dns', name: 'DNS', zones: ['example.test'] }]]) {
    const V = consoleViews('admin', { sighting, caProfiles, dnsProfiles });
    await V.actions.run('discovery-claim');
    assert.ok(V.form.redrawOn.includes('caProfileId'));
    for (const caProfileId of ['vernimp', 'adcs-agent', ...(dnsProfiles.length ? ['acme'] : [])]) {
      const values = { caProfileId, dnsProfileIds: ['dns'], name: 'site' };
      const fields = V.form.fields(values);
      const choices = fields.find(f => f.name === 'caProfileId').options.map(o => o.value);
      assert.equal(choices.includes('acme'), !!dnsProfiles.length);
      assert.ok(!choices.includes('manual') && !choices.includes('unknown'));
      assert.equal(fields.some(f => f.name === 'dnsProfileIds' && f.required), caProfileId === 'acme');
      const body = await V.form.onSubmit(values);
      assert.equal('dnsProfileIds' in body, caProfileId === 'acme');
    }
  }
  const blocked = consoleViews('admin', { sighting, caProfiles: caProfiles.slice(0, 3) });
  await blocked.actions.run('discovery-claim');
  assert.match(blocked.notice, /#settings\/dns/);
  assert.equal(blocked.form, undefined);
});
