export async function requestsWalk({ page, browser, server, api, get, check, hash, enter, signIn, selectLabel, dialogGone, ADMIN, CONTRAST, OVERFLOW }) {
  const member = { username: 'request-review-user', password: 'request-review-password-12' };
  async function create(path, body) {
    const r = await api.call('POST', '/api/v1/' + path, body);
    if (r.status !== 201) throw new Error(`Request review setup for ${path} answered ${r.status}`);
    return r.body.id;
  }
  const user = await create('users', { ...member, role: 'requester', ownPassword: ADMIN.password });
  const [authority, dns] = await Promise.all([
    get('/api/v1/ca-profiles').then((r) => r.caProfiles.find((p) => p.name === 'Lab CA' && p.environment === 'lab')),
    get('/api/v1/dns-profiles').then((r) => r.dnsProfiles.find((p) => p.name === 'Lab DNS' && p.environment === 'lab' && p.zones.includes(server.zone))),
  ]);
  if (!authority || !dns) throw new Error('The review requires the lab ACME CA and DNS profile');
  const team = await create('teams', { name: 'Request review team', allowedNamePatterns: ['*.' + server.zone],
    caProfileIds: [authority.id], dnsProfileIds: [dns.id], memberSources: [{ source: 'local', principal: user, access: 'read' }] });
  const certificate = 'Request review certificate';
  await create('certificates', { name: certificate, names: ['request-review.' + server.zone], caProfileId: authority.id,
    dnsProfileIds: [dns.id], environment: 'lab', ownerTeamId: team });
  const context = await browser.newContext();
  const requester = await browser.newPage({ context });
  try {
    await enter(requester);
    await signIn(requester, member);
    await requester.wait(`location.hash === '#requests' && document.querySelector('#main h1')?.textContent === 'My requests'`, 'the requester landing page');
    check('Requester navigation exposes Requests alone', await requester.eval(`(() => {
      const links = [...document.querySelectorAll('#main-navigation a:not([hidden])')];
      return links.length === 1 && links[0].hash === '#requests';
    })()`));
    await hash(requester, 'requests?host=unassigned.example.test');
    await requester.wait(`document.querySelector('#main').textContent.includes('doesn’t have team access to request certificates for unassigned.example.test')`, 'the unauthorized host notice');
    check('An agent link cannot select an unassigned host; the agent code is the one way on', await requester.eval(`!document.querySelector('[data-action=new-portal-request]') &&
      document.querySelector('[data-action=request-with-code]')?.classList.contains('primary')`));
    check('An unassigned requester receives no administrator shortcuts', !await requester.visible('#main a[href^="#certificates"], #main a[href^="#hosts"]'));
    const host = 'server.example.test';
    const fixture = { teams: [{ id: team, name: 'Request review team', caProfiles: [authority], templates: [], certificates: [],
      consumers: [{ id: 'target-one', name: 'Target one', hostname: host, environment: 'lab' },
        { id: 'target-two', name: 'Target two', hostname: 'other.example.test', environment: 'lab' }] }] };
    await requester.rules([{ match: (url, method) => url.endsWith('/api/v1/requests/options') && method === 'GET', fulfill: { code: 200, body: fixture } }]);
    try {
      await hash(requester, 'requests?host=' + host);
      await requester.wait(`document.querySelector('#main').textContent.includes('Confirm the server and team')`, 'the agent host prompt');
      await requester.click('[data-action=new-portal-request]');
      await requester.wait(`document.querySelector('#portal-request-consumerId')`, 'managed target selection');
      check('The host filter selects only the matching managed system and explains the separate delivery', await requester.eval(`(() => {
        const target = document.querySelector('#portal-request-consumerId');
        return target.value === 'target-one' && !target.textContent.includes('Target two') &&
          document.querySelector('#portal-request-csr').closest('[data-field]').hidden && document.querySelector('#modal-body').textContent.includes('delivery separately');
      })()`));
      check('An assigned host suggests its enrolled DNS name and label', await requester.eval(`document.querySelector('#portal-request-name').value === '${host}' &&
        document.querySelector('#portal-request-names').value === '${host}'`));
      await requester.fill('#portal-request-names', 'web.example.test');
      await requester.eval(`document.querySelector('#portal-request-teamId').dispatchEvent(new Event('change', { bubbles: true }))`);
      check('Changing team options preserves edited DNS names', await requester.eval(`document.querySelector('#portal-request-names').value === 'web.example.test'`));
      await requester.click('#portal-request-cancel');
      await dialogGone(requester, 'cancel the agent request');
      fixture.teams[0].caProfiles = [];
      await hash(requester, 'requests?host=' + host.toUpperCase());
      check('A missing issuer explains the team configuration instead of inviting an unusable request', await requester.eval(`!document.querySelector('[data-action=new-portal-request]:not([disabled])') &&
        document.querySelector('#main').textContent.includes('certificate authority')`));
    } finally { await requester.rules([]); }
    await adminAgentWalk({ page, check, hash, host, OVERFLOW, CONTRAST });
    await hash(requester, 'requests');
    await requester.wait(`document.querySelector('[data-action=new-portal-request]')?.textContent.includes('New request')`, 'unfiltered requests');
    await requester.eval(`document.querySelector('[data-action=new-portal-request]').focus()`);
    await requester.key('Enter', 13, '\r');
    check('New request focuses its request type', await requester.eval(`document.querySelector('#modal').open && document.activeElement.id === 'portal-request-type'`));
    await selectLabel(requester, '#portal-request-environment', 'Lab');
    check('Self-installation asks for a CSR file', await requester.eval(`document.querySelector('#portal-request-csr')?.type === 'file'`));
    await selectLabel(requester, '#portal-request-type', 'Renew now');
    await selectLabel(requester, '#portal-request-certificateId', certificate);
    for (const [width, height] of [[1280, 900], [390, 844]]) {
      await requester.size(width, height);
      for (const theme of ['light', 'dark']) {
        await requester.scheme(theme);
        const layout = await requester.eval(OVERFLOW);
        check(`Request dialog fits at ${width}px in ${theme}`, layout.scroll <= 1 && !layout.over.length, JSON.stringify(layout));
        const contrast = await requester.eval(CONTRAST);
        check(`Request dialog contrast at ${width}px in ${theme}`, contrast.judged > 0 && !contrast.bad.length, contrast.bad.join(', '));
        await requester.shot(`portal-request-${theme}-${width}`);
      }
    }
    await requester.click('#portal-request-submit');
    await dialogGone(requester, 'the request to submit');
    await requester.wait(`document.querySelector('#main').textContent.includes('Submitted')`, 'the submitted request');
    await hash(page, 'requests');
    const { requests } = await get('/api/v1/requests');
    const req = requests.find((entry) => entry.name === certificate);
    await page.click(`[data-action=open-request][data-id="${req.id}"]`);
    await page.wait(`document.querySelector('#review-request')`, 'the review dialog');
    check('Review shows the submitter and their current team grant', await page.eval(`document.querySelector('#modal-body').textContent.includes('${member.username}') &&
      document.querySelector('#modal-body').textContent.includes('Has a team grant')`));
    await page.click('#review-request button[name=reject]');
    check('Rejecting without a reason focuses the reason field', await page.eval(`document.activeElement.id === 'request-reason' && document.querySelector('#review-request-error').textContent === 'Enter a rejection reason.'`));
    await page.fill('#request-reason', 'Use the scheduled renewal.');
    await page.click('#review-request button[name=reject]');
    await dialogGone(page, 'the rejection to save');
    await hash(requester, 'requests');
    await requester.click(`[data-action=open-request][data-id="${req.id}"]`);
    await requester.wait(`document.querySelector('#modal-body').textContent.includes('Use the scheduled renewal.')`, 'the visible rejection reason');
    check('Requester sees the rejection and has no review controls', await requester.eval(`document.querySelector('#modal-body').textContent.includes('Rejected') && !document.querySelector('#review-request')`));
    check('Requester console avoids global endpoints', !requester.problems.some((problem) => problem.includes('403')), requester.problems.join(' | '));
    check('Request portal keeps all browser requests local', requester.external().length === 0, requester.external().join(', '));
  } finally {
    await requester.close();
    await browser.disposeContext(context);
  }
}

async function adminAgentWalk({ page, check, hash, host, OVERFLOW, CONTRAST }) {
  // A Windows host inspected with IIS present and LDAPS absent; SSTP could not be read.
  const inventory = { observed_at: '2026-12-12T08:00:00Z', result: { certificates: [], discovery: {
    coverage: { personal_store: 'read', iis: 'read', ldaps: 'absent', sstp: 'unavailable' },
    uses: [{ provider: 'iis', place: 'IIS Default Web Site', fingerprint: 'cd'.repeat(32) }] } } };
  const active = { id: 'agent', hostname: host, state: 'active', mode: 'deliver', connection_profile_id: 'conn', agent_version: '1.4.0',
    environment: 'lab', observations: { inventory, bindings: [] } };
  const first = { id: 'one', name: 'Web service', connectionProfileId: 'conn', environment: 'lab', adapterType: 'hostagent' };
  const adapter = { type: 'hostagent', capabilities: { async_external_actor: true }, binding_kinds: [
    { kind: 'windows_store', description: 'Windows certificate store', agent_platform: 'windows', certificate_store: true, read_back_only: true },
    { kind: 'iis', description: 'IIS HTTPS site binding', agent_platform: 'windows', params: ['site'] },
    { kind: 'ldaps', description: 'Active Directory LDAPS', agent_platform: 'windows', params: ['dc_fqdn'], endpoint_from_target: true },
    { kind: 'sstp', description: 'RRAS SSTP VPN', agent_platform: 'windows' },
  ] };
  const hosts = [active, { ...active, id: 'old', state: 'revoked', connection_profile_id: 'retired' }];
  const consumers = [first, { ...first, id: 'unrelated', connectionProfileId: 'other' }];
  const device = { id: 'drq', hostname: host, hostId: active.id, environment: 'lab', destination: 'windows_ldaps', createdAt: '2026-12-12T08:00:00Z' };
  const answers = { 'requests/options': { teams: [] }, hosts: { hosts }, consumers: { consumers }, 'hosts/agent': active,
    'connection-profiles': { connectionProfiles: [{ id: 'conn', name: 'Agent connection', adapter: 'hostagent', environment: 'lab' }] },
    adapters: { adapters: [adapter] }, 'device-requests': { items: [device] }, requests: { requests: [] } };
  const writes = [];
  // Any write answers 409: opening links and choosing never writes, and a decision that lost a race is shown as such.
  await page.rules([{ match(url, method) {
    if (method === 'GET' || !url.includes('/api/v1/') || url.endsWith('/api/v1/dns-plan')) return false;
    writes.push(method + ' ' + new URL(url).pathname);
    // The competing decision also removes this request from the pending list.
    if (url.endsWith('/device-requests/drq/decision')) answers['device-requests'].items = [];
    return true;
  }, fulfill: { code: 409, body: { error: 'conflict: device request drq is not pending' } } }, ...Object.entries(answers).map(([path, body]) => ({
    match: (url, method) => method === 'GET' && new URL(url).pathname === '/api/v1/' + path, fulfill: { code: 200, body },
  }))]);
  const route = 'requests?host=' + host;
  const place = () => page.eval(`document.querySelector('#request-place')?.value ?? null`);
  const main = () => page.eval(`document.querySelector('#main').innerText`);
  const rawIds = /\b(crt|cns|wrk|bnd|con|drq)_[0-9a-f]{8,}\b|\bconflict:|\binvalid request:/;
  try {
    await hash(page, route.replace(host, host.toUpperCase()));
    check('An administrator opening an agent link gets the direct certificate choices, not a team request',
      await page.visible('[data-action=choose-device-certificate][data-use=new]') && !await page.visible('[data-action=new-portal-request]') &&
      await page.eval(`document.querySelector('#main h1').textContent.startsWith('Certificate for')`), await main());
    check('Only the inspected services and the store are offered, nothing preselected without a request',
      await page.eval(`[...document.querySelectorAll('#request-place option')].map(o => o.value).join()`) === ',windows_store,iis' && await place() === '');

    await hash(page, route + '&destination=iis');
    check('A requested, confirmed service is named and preselected', await place() === 'iis' &&
      (await main()).includes('Requested: IIS'));
    await hash(page, route + '&destination=windows_ldaps');
    const absent = await main();
    check('A requested service the inspection did not find is explained, never replaced by the store',
      await place() === '' && /wasn’t found on .* during the last inspection/.test(absent) && await page.visible('#requested-destination [data-action=inspect-host]'), absent.slice(0, 300));
    await hash(page, route + '&destination=sstp');
    check('A requested service that could not be confirmed stays choosable and is marked',
      await place() === '' && await page.eval(`document.querySelector('#request-place option[value=sstp]')?.textContent.includes('not confirmed')`));
    await hash(page, route + '&destination=auto');
    check('"Let the administrator choose" never picks the store by itself', await place() === '');

    await hash(page, route + '&destination=windows_ldaps');
    await page.click('[data-action=choose-device-certificate][data-use=existing]');
    await page.wait(`location.hash.startsWith('#consumers/one/bind')`, 'binding with the requested destination');
    check('The requested destination travels to the binding step when none was chosen',
      new URLSearchParams((await page.eval('location.hash')).split('?')[1]).get('requested') === 'windows_ldaps');
    await hash(page, route + '&destination=iis');
    await page.click('[data-action=choose-device-certificate][data-use=new]');
    await page.wait(`location.hash.startsWith('#certificates/new?')`, 'new certificate for the requested service');
    const query = new URLSearchParams((await page.eval('location.hash')).split('?')[1]);
    check('A new certificate keeps the host, the service and the chosen destination',
      query.get('consumer') === 'one' && query.get('kind') === 'iis' && query.get('host') === host, query.toString());

    consumers.push({ ...first, id: 'two', name: 'Gateway' });
    await hash(page, route);
    await page.click('[data-action=choose-device-certificate][data-use=new]');
    check('Several services ask which one before continuing', await page.eval(`document.querySelector('#destination-error')?.textContent === 'Choose a service to continue.' &&
      document.activeElement?.id === 'request-service'`));
    for (const [width, height] of [[390, 844], [1280, 900]]) {
      await page.size(width, height);
      const layout = await page.eval(OVERFLOW);
      check(`Agent destinations fit at ${width}px`, layout.scroll <= 1 && !layout.over.length, JSON.stringify(layout));
      const contrast = await page.eval(CONTRAST);
      check(`Agent destination contrast at ${width}px`, contrast.judged > 0 && !contrast.bad.length, contrast.bad.join(', '));
    }
    first.paused = true;
    await hash(page, route);
    check('A paused service is not offered while the other can proceed', !await page.visible('#request-service') && (await main()).includes('Gateway'));
    first.paused = false;
    consumers.splice(0, consumers.length);
    await hash(page, route);
    check('An active host without a service says continuing adds it to Systems', (await main()).includes('to your systems so VERNIMP can deliver to this computer'));
    consumers.push(first);

    active.mode = 'inspect';
    await hash(page, route + '&destination=iis');
    check('An inspect-only host offers Allow delivery in place and still keeps the request', await page.visible('#main [data-action=host-mode][data-mode=deliver]') && await place() === 'iis');
    active.mode = 'deliver';
    const reported = { agent_version: active.agent_version, observations: active.observations };
    delete active.agent_version;
    active.observations = {};
    await hash(page, route + '&destination=iis');
    check('A host that has not reported its platform asks for an inspection instead of guessing',
      (await main()).includes('hasn’t reported its platform yet') && await page.eval(`!document.querySelector('#request-place')`));
    Object.assign(active, reported);
    active.state = 'suspended';
    await hash(page, route);
    check('A suspended host goes to host recovery', await page.eval(`!document.querySelector('#request-place')`) && await page.visible('#main a[href="#hosts/agent"]'));
    active.state = 'active';
    hosts.push({ ...active, id: 'other', connection_profile_id: 'other' });
    await hash(page, route);
    check('A repeated host name does not select a machine', (await main()).includes('Several computers have this name') && await page.visible('#main a[href="#hosts"]'));
    hosts.pop();
    await hash(page, route + '.unrelated');
    check('A similar name never matches a managed service', (await main()).includes('No computer with the agent has this name'));
    check('No identifiers or raw server prefixes on the agent pages', !rawIds.test(await main()));

    // Review of an incoming request: the dialog footer stays reachable, and a decision that lost a race says so once.
    await hash(page, 'requests');
    check('An administrator’s list is the tab Requests of Approvals and has no disabled New request', await page.eval(`document.querySelector('#main h1').textContent === 'Approvals' && document.querySelector('.section-tabs [aria-current=page]')?.textContent.trim() === 'Requests' &&
      ![...document.querySelectorAll('#main button')].some(b => b.disabled && b.textContent.includes('New request'))`), await main());
    await page.click('[data-action=review-device-request][data-id=drq]');
    await page.wait(`document.querySelector('#modal[open] [data-decision=approve]')`, 'device request review');
    check('Review names the requested destination', (await page.text('#modal-body')).includes('Requested: Active Directory LDAPS'));
    for (const [width, height] of [[1024, 768], [1280, 720], [390, 520]]) {
      await page.size(width, height);
      const box = await page.eval(`(() => {
        const dialog = document.querySelector('#modal').getBoundingClientRect();
        const footer = document.querySelector('#modal .dialog-footer').getBoundingClientRect();
        return { footer: footer.bottom, dialog: dialog.bottom, view: innerHeight, top: footer.top };
      })()`);
      check(`The dialog footer stays visible at ${width}×${height}`, box.footer <= box.dialog + 1 && box.dialog <= box.view + 1 && box.top >= 0, JSON.stringify(box));
    }
    await page.size(1280, 900);
    await page.click('[data-decision=decline]');
    await page.wait(`document.querySelector('[data-refresh-requests]')`, 'the stale decision explained');
    const stale = await page.text('#modal-body');
    check('A decision that lost a race is explained once in plain words, with one way on',
      stale.includes('no longer waiting for review') && !rawIds.test(stale) && !await page.visible('[data-decision]') &&
      await page.eval(`document.activeElement?.hasAttribute('data-refresh-requests')`), stale);
    await page.click('[data-refresh-requests]');
    await page.wait(`!document.querySelector('#modal').open`, 'the refreshed list');
    check('Opening agent links and choosing performs no other writes', writes.length === 1 && writes[0] === 'POST /api/v1/device-requests/drq/decision', writes.join(', '));
  } finally { await page.rules([]); }
}
