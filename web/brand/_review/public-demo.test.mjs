// The contract of the public demo: what it may contain, and that nothing in it can reach a server.
// The last tests open the built files in Edge or Chrome. The release workflow runs all of it again on the tag.
// How every page looks is public-demo-walk.mjs.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { extname, join } from 'node:path';
import { after, before, test } from 'node:test';
import vm from 'node:vm';
import { assemble } from '../../../tools/public-demo.mjs';
import { launch } from './browser.mjs';

const script = (name) => readFileSync(new URL(`../../static/${name}.js`, import.meta.url), 'utf8');

function fixture(publicDemo = 'true') {
  const context = vm.createContext({
    window: {}, crypto,
    document: { documentElement: { dataset: { publicDemo } } },
    fetch: () => assert.fail('The public demo tried to use the network.'),
  });
  vm.runInContext(script('api'), context, { filename: 'api.js' });
  vm.runInContext(script('sample'), context, { filename: 'sample.js' });
  const { api, sample } = context.window.Vernimp;
  return { api, ...sample(Date.UTC(2026, 11, 25)) };
}

test('public demo transport fails closed before fixture setup and refuses every write after it', async () => {
  const { api, handler } = fixture();
  await assert.rejects(api.call('health'), { sample: true });
  await assert.rejects(api.call('signIn', { body: {} }), { sample: true });
  api.useSample(handler);
  assert.equal((await api.call('certificates')).certificates.length, 6);
  for (const [name, [method]] of Object.entries(api.ENDPOINTS)) {
    if (method !== 'GET') await assert.rejects(api.call(name), { sample: true }, name);
  }
  await assert.rejects(api.call('deployment', { params: { id: 'missing' } }), { status: 404 });
});

test('the fixture signs in a viewer and offers no change on any certificate or system', async () => {
  const { api, handler, session } = fixture();
  api.useSample(handler);
  assert.equal(session.user.role, 'viewer');
  assert.equal(fixture('').session.user.role, 'admin', '?sample keeps its administrator');
  const get = (name, id) => api.call(name, { params: { id } });
  const allowed = (actions) => Object.entries(actions).filter(([, action]) => action?.allowed).map(([name]) => name);
  const { certificates } = await api.call('certificates');
  for (const { id } of certificates) assert.deepEqual(allowed((await get('certificate', id)).actions), [], id);
  for (const id of ['cns_fw', 'cns_vpn']) {
    const { actions, bindings } = await get('consumer', id);
    assert.deepEqual(allowed(actions), [], id);
    for (const { forceRenew, rollback } of bindings) assert.deepEqual(allowed({ forceRenew, rollback }), [], id);
  }
  const { actions } = await get('deployment', 'dep_vpn2');
  assert.deepEqual(allowed(actions), []);
});

test('the VPN investigation and shop approval agree across the shared sample records', async () => {
  const { api, handler } = fixture();
  api.useSample(handler);
  const get = (name, id) => api.call(name, { params: { id } });
  const delivery = await get('deployment', 'dep_vpn2');
  const [{ systems: [system], versions }, { bindings: [binding] }, job, consumer] = await Promise.all([
    get('certificate', delivery.certificateId), get('consumer', delivery.consumerId),
    get('job', delivery.jobId), get('system', delivery.consumerId),
  ]);
  const [endpoint] = delivery.endpoints;
  const { evidence } = delivery.failure;
  assert.equal(delivery.state, 'needs_attention');
  assert.equal(endpoint.fingerprintMatch, false);
  assert.equal(evidence.endpoint, `${endpoint.host}:${endpoint.port}`);
  assert.equal(evidence.expectedFingerprint, endpoint.configuredFingerprint);
  assert.equal(evidence.expectedFingerprint, versions[0].fingerprint);
  assert.equal(evidence.servedFingerprint, endpoint.servedFingerprint);
  assert.equal(evidence.servedFingerprint, versions[1].fingerprint);
  assert.equal(binding.deployment.id, delivery.id);
  assert.equal(job.subjectId, delivery.id);
  assert.equal(job.cause.evidence.servedFingerprint, endpoint.servedFingerprint);
  assert.equal(system.id, consumer.id);
  assert.equal(consumer.places[0].servedVersion, versions[1].number);
  const search = await api.call('search', { params: { q: endpoint.servedFingerprint.slice(0, 12) } });
  assert.equal(search.groups[0].results[0].version.id, versions[1].id);

  const shop = await get('certificate', 'crt_prod');
  const { approvals } = await get('approvals');
  const { caProfiles } = await get('caProfiles');
  const standing = approvals.find((approval) => approval.kind === 'standing');
  const consumed = approvals.find((approval) => approval.state === 'used');
  assert.equal(shop.caProfileId, standing.caProfileId);
  assert.equal(shop.renewal, 'renew');
  assert.ok(Date.parse(standing.expiresAt) > Date.parse(shop.renewalStartsAt));
  assert.equal(caProfiles.find((ca) => ca.id === shop.caProfileId).environment, shop.environment);
  assert.equal((await get('job', consumed.usedBy)).subjectId, shop.id);
});

test('live renewal, unmanaged discovery and device requests agree with the inventory', async () => {
  const { api, handler } = fixture();
  api.useSample(handler);
  const get = (name, id) => api.call(name, { params: { id } });
  const fw = await get('certificate', 'crt_fw');
  assert.equal(fw.verifiedBindings, 2);
  assert.equal(fw.versions[0].use.live, 2);
  assert.ok(fw.versions[0].number > 1);
  const delivery = await get('deployment', 'dep_fw3');
  assert.equal(new Set(fw.places.map((p) => p.bindingId)).size, 2);
  for (const p of fw.places) {
    const endpoint = delivery.endpoints.find((e) => e.bindingId === p.bindingId);
    assert.equal(endpoint.servedFingerprint, fw.versions[0].fingerprint);
    assert.equal(p.servedVersion, fw.currentVersion);
    assert.equal(p.seen, 'right');
    assert.equal(p.chainResult, 'trusted');
    assert.equal(p.nameMatch, true);
  }
  const { items: [found] } = await api.call('discoverySightings', { query: { sort: '-seen', match: 'unmanaged', q: 'archive' } });
  assert.equal((await get('discoverySighting', found.id)).fingerprint, found.fingerprint);
  assert.equal(found.match.status, 'unmanaged');
  assert.equal((await api.call('discoverySightings', { query: { match: 'matched' } })).total, 0);
  const { certificates, counts } = await get('certificates');
  assert.ok(certificates.every((c) => !c.names.includes(found.names[0])));
  const enrollment = await get('scepProfiles');
  assert.equal(enrollment.estAvailable, true);
  assert.equal(enrollment.serverAddressSet, true);
  const { devices, certificates: other } = await api.call('certificatesOf', { params: { category: 'devices' } });
  assert.equal(other.length, 0);
  assert.equal(counts.deviceProfiles.length, devices.length);
  assert.equal(counts.total, counts.services + devices.length);
  assert.deepEqual(Array.from(devices, (d) => d.enrollmentProtocol), ['scep', 'est']);
  for (const device of devices) {
    const profile = await get('scepProfile', device.enrollmentProfile.id);
    const { requests: [request] } = await get('scepRequests', profile.id);
    const c = await get('certificate', device.id);
    assert.equal(c.category, 'devices');
    assert.equal(counts.deviceProfiles.find((p) => p.profile.id === profile.id).states.in_order, 1);
    assert.deepEqual(Array.from(profile.extendedKeyUsages), ['client_auth']);
    assert.equal((await get('issuingCa', profile.caId)).policy.ekuTemplate, 'tls_client');
    assert.equal(c.source, profile.protocol);
    assert.equal(c.renewal, 'by_client');
    assert.equal(request.certificateId, c.id);
    assert.equal(request.versionId, c.versions[0].id);
    assert.equal(request.notAfter, device.notAfter);
    assert.equal(c.caProfileId, profile.caId);
    assert.equal(request.names[0], device.name);
  }
});

test('the built files name nobody real, hold no credential and allow no connection', async () => {
  const assets = await assemble({ tag: 'v0.0.0', commit: 'a'.repeat(40) });
  const page = assets.get('index.html');
  assert.match(page, /<html lang="en" data-public-demo="true" data-demo-tag="v0\.0\.0" data-demo-commit="a{40}">/);
  const policy = /<meta http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(page);
  assert.ok(policy.index < page.search(/<(script|link|style)\b/), 'The policy must stand before everything it governs.');
  for (const rule of ["default-src 'none'", "script-src 'self'", "connect-src 'none'", "form-action 'none'", "base-uri 'none'"])
    assert.ok(policy[1].split('; ').includes(rule), rule);
  assert.doesNotMatch(page, /<script(?![^>]*\bsrc=)/, 'An inline script would need a weaker policy.');
  for (const [, address] of page.matchAll(/\b(?:src|href|action)="([^"]*)"/g))
    assert.match(address, /^(#[\w/-]*|(?:[\w-]+\/)*[\w.-]+)$/, address);

  const reserved = /(^|\.)(example|test)(\.(com|net|org))?$/;
  for (const [path, contents] of assets) {
    if (path.startsWith('legal/') || !/\.(html|css|js|svg)$/.test(path)) continue; // license texts name their authors
    // Both destinations use the sample repository. Match only these two exact link templates.
    const written = contents.replaceAll('href="https://github.com/${s.repository}/releases/tag/v${version}"', '')
      .replaceAll('href="https://github.com/${s.repository}/releases"', '');
    for (const [, host] of written.matchAll(/(?:https?|wss?):\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi))
      assert.ok(host === 'www.w3.org' || /^[\d.]+$/.test(host) || reserved.test(host), `${path} names ${host}`);
    for (const [, host] of contents.matchAll(/[\w.+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi))
      assert.match(host, reserved, `${path} has an address at ${host}`);
    for (const [address] of contents.matchAll(/(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/g))
      assert.match(address, /^(0\.0\.0\.0|127\.|10\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/, `${path} has ${address}`);
    assert.doesNotMatch(contents, /BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/]{20}|\bgh[a-z]_\w{20}|\beyJ[\w-]{20}|\bAKIA[A-Z0-9]{12}/, path);
  }
  const hosts = [...assets.get('sample.js').matchAll(/[\w-]+(?:\.[\w-]+)*\.(?:test|com|net|org|at|de|eu|io|local|lan)\b/g)].map(([name]) => name);
  assert.ok(hosts.length > 20);
  // The adapters name the public addresses of the cloud services they are made for. The last one is a property in the code.
  const services = new Set(['amazonaws.com', 'login.microsoftonline.com', 'vault.azure.net', 'graph.microsoft.com', 'row.at']);
  assert.deepEqual(hosts.filter((name) => !name.endsWith('example.test') && !services.has(name)), [], 'Everything the fixture invents is under example.test.');
});

test('nothing in a real server can turn the demo on', () => {
  const console = new URL('../../static/', import.meta.url);
  assert.doesNotMatch(readFileSync(new URL('index.html', console), 'utf8'), /public-?demo/i);
  const uses = {};
  for (const name of readdirSync(console, { recursive: true }).filter((file) => file.endsWith('.js'))) {
    const found = readFileSync(new URL(name.replaceAll('\\', '/'), console), 'utf8').match(/^.*(?:public-demo|dataset\S*publicDemo).*$/gm);
    if (found) uses[name] = found.map((line) => line.trim());
  }
  // Each reads the attribute that only tools/public-demo.mjs writes. None looks at the address or at storage, and none sets it.
  assert.deepEqual(Object.keys(uses).sort(), ['api.js', 'app.js', 'sample.js']);
  for (const [name, lines] of Object.entries(uses)) {
    assert.equal(lines.length, 1, name);
    assert.match(lines[0], /document\??\.documentElement\?\.dataset\?\.publicDemo [!=]== 'true'/, name);
    assert.doesNotMatch(lines[0], /location|Storage/, name);
  }
});

// ---- the built files in a browser -------------------------------------------------------------
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };
const TAKES = 'input[type=password], input[type=file], textarea.secret-text';
let server, browser, entry, withoutSample = false;

before(async () => {
  const demo = await assemble({ tag: 'v0.0.0', commit: 'a'.repeat(40) });
  // Under /console/ is the console of a server, which has the same files and another first page.
  const plain = readFileSync(new URL('../../static/index.html', import.meta.url), 'utf8').replaceAll('../brand/', 'brand/');
  server = createServer((request, response) => {
    if (request.url.startsWith('/api/')) return request.socket.destroy();
    const [, place, name] = /^\/(demo|console)\/([^?]*)/.exec(request.url) || [];
    const path = name || 'index.html';
    const body = place === 'console' && path === 'index.html' ? plain : place && demo.get(path);
    if (body === undefined || (withoutSample && path === 'sample.js')) return response.writeHead(404).end();
    response.writeHead(200, { 'Content-Type': TYPES[extname(path)] || 'application/octet-stream', 'Cache-Control': 'no-store' }).end(body);
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  entry = `http://127.0.0.1:${server.address().port}/`;
  browser = await launch({ shots: join(tmpdir(), 'vernimp-public-demo') });
});
after(async () => {
  await browser?.close();
  await new Promise((done) => server.close(done));
});

async function opened(address, ready = `Vernimp.current?.hash === location.hash && !!Vernimp.current.data`) {
  const page = await browser.newPage();
  await page.goto(entry + address);
  await page.wait(ready, address);
  await page.settle();
  return page;
}
const closed = (page, within = 'body') => page.eval(`[...document.querySelectorAll('${within} [data-demo-closed]')].filter((e) => e.getClientRects().length).map((e) => e.textContent)`);
const SENTENCE = 'This part is closed in the public demo. On a server it asks for a password, a secret or a file. The demo takes none of them.';

test('the address without a query opens the sample as a viewer', async () => {
  const page = await opened('demo/', `document.querySelector('#main h1')?.textContent.includes('Overview')`);
  assert.equal(await page.eval('Vernimp.app.mode'), 'sample');
  assert.match(await page.text('#operator-identity'), /sample-viewer.*Viewer/s);
  assert.match(await page.text('#banners'), /Public demo/);
  assert.equal(page.requests.some(({ url }) => url.includes('/api/')), false, 'The demo asked for a server.');
  assert.deepEqual(page.problems, []);
});

test('a demo whose sample data is missing says so, asks for nothing and opens on the next try', async () => {
  withoutSample = true;
  try {
    const page = await opened('demo/', `document.querySelector('#gate h1')?.textContent`);
    assert.equal(await page.text('#gate h1'), 'The demo could not open');
    assert.match(await page.text('#gate'), /Its sample data did not load\. Try again\./);
    assert.equal(await page.exists('#gate :is(input:not([type=radio]), textarea)'), false);
    assert.equal(page.requests.some(({ url }) => url.includes('/api/')), false, 'The demo asked for a server.');
    withoutSample = false;
    await page.click('#gate [data-action="reload-view"]');
    await page.wait(`document.querySelector('#main h1')?.textContent.includes('Overview')`, 'the overview after the next try');
  } finally {
    withoutSample = false;
  }
});

test('a server that does not answer is named once and offers a retry', async () => {
  const page = await opened('console/', `document.querySelector('#gate [data-action="reload-view"]')`);
  assert.equal((await page.text('#gate')).match(/The VERNIMP server did not answer/g)?.length, 1);
  assert.match(await page.text('#gate'), /Try again/);
});

test('the demo has a consistent update check', async () => {
  const page = await opened('demo/#settings/updates');
  assert.doesNotMatch(await page.text('#main'), /Up to date[^]*Not checked yet/);
  assert.match(await page.text('#main'), /Checked |Not checked yet/);
});

test('demo token rows offer permissions alone, including revoked tokens', async () => {
  const page = await opened('demo/#settings/mcp');
  assert.equal(await page.exists('#main [data-action="delete-mcp-token"]'), false);
  assert.equal(await page.exists('#main [data-action="revoke-mcp-token"]'), false);
  assert.equal(await page.visible('[data-action="mcp-token-permissions"][data-id="mcpt_revoked"]'), true);
});

test('Settings, MCP offers no new token, on the page and inside the permissions of a token', async () => {
  const page = await opened('demo/#settings/mcp');
  const offers = (where) => page.eval(`document.querySelectorAll('${where} [data-action="new-mcp-token"]').length`);
  assert.equal(await offers('#main'), 0);
  assert.match(await page.text('#main'), /The public demo creates no tokens\./);
  await page.click('[data-action="mcp-token-permissions"][data-id="mcpt_sample"]');
  assert.match(await page.text('#modal-title'), /Permissions of Certificate inventory/);
  assert.equal(await offers('#modal'), 0);
  assert.match(await page.text('#modal-body'), /The public demo creates no tokens\./);
  assert.doesNotMatch(await page.text('#modal-body'), /make a new token/i);

  // The dialog behind that button, should another way lead to it.
  await page.eval(`Vernimp.actions.run('new-mcp-token', document.createElement('button'))`);
  await page.settle();
  assert.equal(await page.text('#modal-title'), 'New MCP token');
  assert.deepEqual(await closed(page, '#modal'), [SENTENCE]);
  assert.equal(await page.exists(TAKES), false);
  assert.equal(await page.visible('#mcp-token-form'), false);
  assert.equal(await page.eval(`document.activeElement.matches('#modal [data-demo-closed]')`), true, 'The focus goes to the sentence.');
  assert.deepEqual(page.problems, []);
});

// Each way in which the console draws such a field, whoever calls it.
const WAYS = {
  'a question for the password': `Vernimp.confirm.dialog({ heading: 'Try', body: '', confirm: 'Go', change: { action: 'x' }, send() {}, done() {} })`,
  'a secret in a form': `Vernimp.forms.mount(host, { id: 'try', submit: 'Go', fields: [{ name: 'key', label: 'Key', type: 'secret' }] })`,
  'a private key as text': `Vernimp.forms.mount(host, { id: 'try', submit: 'Go', fields: [{ name: 'key', label: 'Key', type: 'secretText' }] })`,
  'acme-dns registrations': `Vernimp.forms.mount(host, { id: 'try', submit: 'Go', fields: [{ name: 'rows', label: 'Rows', type: 'accountRows' }] })`,
  'a file outside a form': `void (host.innerHTML = '<div class="field"><label for="f">Logo <span>optional</span></label><input type="file" id="f"></div>')`,
  'a file field made by script': `(() => { const file = document.createElement('input'); file.type = 'file'; host.append(file); })()`,
  'a text field that becomes a file field': `(() => { host.innerHTML = '<form><input></form>'; setTimeout(() => { host.querySelector('input').type = 'file'; }); })()`,
};
const attempt = async (page, way) => {
  await page.eval(`(async () => { Vernimp.ui.closeModal(); document.querySelector('#try-host')?.remove();
    const host = document.createElement('div'); host.id = 'try-host'; document.querySelector('#main').append(host); await ${way}; })()`);
  await page.settle();
};

test('no way of drawing a password, secret, key or file field gets one into the demo', async () => {
  const page = await opened('demo/#settings/mcp');
  for (const [name, way] of Object.entries(WAYS)) {
    await attempt(page, way);
    assert.equal(await page.exists(TAKES), false, name);
    assert.deepEqual(await closed(page), [name === 'a file outside a form' ? SENTENCE.replace('This part', '“Logo”') : SENTENCE], name);
    assert.equal(await page.visible('#try-host :is(input, textarea, button), #confirm-host :is(input, textarea, button)'), false, name);
  }
  assert.deepEqual(page.problems, []);
});

test('the console of a server keeps every one of these fields', async () => {
  const page = await opened('console/?sample#settings/mcp');
  assert.equal(await page.eval('Vernimp.app.publicDemo'), false);
  assert.equal(await page.exists('#main [data-action="delete-mcp-token"]'), true);
  assert.equal(await page.exists('#main [data-action="revoke-mcp-token"]'), true);
  await page.click('#main [data-action="new-mcp-token"]');
  assert.equal(await page.visible('#mcp-token-form-ownPassword'), true);
  await page.eval('Vernimp.ui.closeModal()');
  await page.click('[data-action="mcp-token-permissions"][data-id="mcpt_sample"]');
  await page.click('#modal [data-action="new-mcp-token"]');
  assert.equal(await page.visible('#mcp-token-form-ownPassword'), true);
  for (const [name, way] of Object.entries(WAYS)) {
    await attempt(page, way);
    assert.equal(await page.eval(`[...document.querySelectorAll('${TAKES}')].some((e) => e.getClientRects().length > 0)`), true, name);
    assert.deepEqual(await closed(page), [], name);
  }
});

test('the built examples and console sample show the same evidence without requests or publication links', async () => {
  for (const start of ['demo/', 'console/?sample']) {
    const page = await opened(start + '#overview');
    for (const [route, evidence] of [
      ['deployments/dep_fw3', 'fw.example.test:443'],
      ['deployments/dep_vpn2', 'vpn.example.test:10428'], ['certificates/crt_fw', 'Authentication portal'],
      ['discovery', 'archive.example.test'], ['certificates?list=devices', 'printer.example.test'],
      ['settings/scep', 'Access switches'], ['settings/scep/scp_scep', 'switch.example.test'],
      ['settings/scep/scp_est', 'printer.example.test'], ['settings/ca/vernimp/ca_devices', 'Device CA'],
    ]) {
      await page.eval(`location.hash = '#${route}'`);
      await page.wait(`Vernimp.current?.hash === '#${route}' && document.querySelector('#main').innerText.includes('${evidence}')`, start + route);
      if (route === 'deployments/dep_fw3') {
        const panel = await page.text('.panel:has(#place-bnd_fw_admin)');
        assert.match(panel, /Intended.*Served on the wire.*Serves version 3.*Trusted.*Covers the name/);
      }
      assert.equal(await page.exists('#main a[href*="/api/"]'), false, route);
    }
    await page.eval("location.hash = '#certificates?entry=crt_vpn'");
    await page.wait("document.querySelector('.entry-drawer .facts')", start + 'details');
    // The demo keeps the pictures in another folder than a server.
    assert.equal(await page.eval("document.querySelector('.entry-summary img').decode().then(() => true, () => false)"), true, start);
    assert.equal(page.requests.some(({ url }) => url.includes('/api/')), false, start);
    assert.deepEqual(page.problems, []);
  }
});

test('documentation pairs each console capture with a distinct dark image of the same size', () => {
  const docs = new URL('../../../docs/', import.meta.url);
  for (const [file, names, folder = file.includes('/') ? '../' : ''] of [
    ['installation/README.md', ['administrator', 'setup-guide', 'certificate-source', 'test-certificate', 'verified-delivery']],
    ['agents/README.md', ['install-agent', 'confirm-computer']],
    ['operations/README.md', ['certificate', 'failed-delivery']],
    ['RUNBOOK.md', ['discovery']],
    ['../README.md', ['overview'], 'docs/'],
  ]) {
    const guide = readFileSync(new URL(file, docs), 'utf8');
    for (const name of names) {
      const pair = guide.split('<picture>').slice(1).map((part) => part.split('</picture>')[0])
        .find((part) => part.includes(`images/${name}.png"`));
      assert.ok(pair?.includes(`(prefers-color-scheme: dark)" srcset="${folder}images/${name}-dark.png"`), name);
      assert.match(pair, /alt="[^"]+"/);
      const [light, dark] = ['', '-dark'].map((suffix) => readFileSync(new URL(`images/${name}${suffix}.png`, docs)));
      assert.equal(light.toString('ascii', 1, 4), 'PNG');
      assert.deepEqual(light.subarray(0, 24), dark.subarray(0, 24), name);
      assert.ok(!light.equals(dark), name);
    }
  }
});
