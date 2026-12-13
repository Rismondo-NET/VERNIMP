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
      return links.length === 1 && links[0].dataset.section === 'requests';
    })()`));
    await hash(requester, 'requests?host=unassigned.example.test');
    await requester.wait(`document.querySelector('#main').textContent.includes('No authorized consumer')`, 'the unauthorized host notice');
    check('An agent link cannot select an unassigned host', await requester.eval(`document.querySelector('[data-action=new-portal-request]')?.disabled === true`));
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
      check('The host filter selects only the matching managed consumer and explains the separate delivery', await requester.eval(`(() => {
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
      check('A missing issuer explains the team configuration instead of inviting an unusable request', await requester.eval(`document.querySelector('[data-action=new-portal-request]')?.disabled &&
        document.querySelector('#main').textContent.includes('certificate authority')`));
    } finally { await requester.rules([]); }
    await adminAgentWalk({ page, check, hash, host, fixture, OVERFLOW, CONTRAST });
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

async function adminAgentWalk({ page, check, hash, host, fixture, OVERFLOW, CONTRAST }) {
  const active = { id: 'agent', hostname: host, state: 'active', mode: 'deliver', connection_profile_id: 'conn' };
  const first = { id: 'one', name: 'Web service', connectionProfileId: 'conn', environment: 'lab' };
  const options = { teams: [] };
  const hosts = [active, { ...active, id: 'old', state: 'revoked', connection_profile_id: 'retired' }];
  const consumers = [first, { ...first, id: 'unrelated', connectionProfileId: 'other' }];
  const answers = { 'requests/options': options, hosts: { hosts }, consumers: { consumers } };
  const writes = [];
  await page.rules([{ match(url, method) {
    if (method === 'GET' || !url.includes('/api/v1/') || url.endsWith('/api/v1/dns-plan')) return false;
    writes.push(method);
    return true;
  }, fulfill: { code: 409, body: {} } }, ...Object.entries(answers).map(([path, body]) => ({
    match: (url, method) => method === 'GET' && url.endsWith('/api/v1/' + path), fulfill: { code: 200, body },
  }))]);
  const direct = '#main a[href^="#certificates/new?"]';
  const links = () => page.eval(`[...document.querySelectorAll('${direct}')].map(a => a.hash)`);
  const route = 'requests?host=' + host;
  try {
    await hash(page, 'requests?host=' + host.toUpperCase());
    check('A global administrator can start a certificate or bind one without a team', (await links()).join() === '#certificates/new?consumer=one&host=' + host &&
      await page.visible('#main a[href="#consumers/one/bind"]'));
    check('An administrator sees the direct workflow instead of a disabled team request', !await page.visible('[data-action=new-portal-request]'));
    await page.click(direct);
    await page.wait(`document.querySelector('#modal #certificate-form-name')`, 'certificate editor for the enrolled host');
    check('The certificate editor confirms the service and suggests the enrolled name', await page.eval(`document.querySelector('#certificate-form-name').value === '${host}' &&
      document.querySelector('#certificate-form [data-dns-name]').value === '${host}' && document.querySelector('#certificate-form').textContent.includes('Web service')`));
    await page.click('#certificate-form-cancel');
    for (const [object, field, changed, reason] of [[first, 'connectionProfileId', 'changed', 'a service moved to another host'],
      [active, 'state', 'suspended', 'an agent suspended since the link appeared']]) {
      await hash(page, route);
      const before = object[field];
      object[field] = changed;
      await page.click(direct);
      await page.wait(`document.querySelector('#modal [data-action=cancel-editor]')`, 'the changed destination warning');
      check('The editor refuses ' + reason, !await page.visible('#certificate-form') && await page.visible('#modal a[href="#hosts"]'));
      object[field] = before;
      await page.click('#modal [data-action=cancel-editor]');
    }
    options.teams = fixture.teams;
    consumers.push({ ...first, id: 'two', name: 'Gateway' });
    await hash(page, route);
    check('Multiple services stay distinct even when the team lacks a CA', (await links()).length === 2 &&
      await page.eval(`document.querySelector('#main').textContent.includes('Gateway') && document.querySelector('#main').textContent.includes('Web service')`));
    for (const [width, height] of [[390, 844], [1280, 900]]) {
      await page.size(width, height);
      const layout = await page.eval(OVERFLOW);
      check(`Agent destinations fit at ${width}px`, layout.scroll <= 1 && !layout.over.length, JSON.stringify(layout));
      const contrast = await page.eval(CONTRAST);
      check(`Agent destination contrast at ${width}px`, contrast.judged > 0 && !contrast.bad.length, contrast.bad.join(', '));
    }
    first.paused = true;
    await hash(page, route);
    check('A paused service links to review while the other can proceed', (await links()).join() === '#certificates/new?consumer=two&host=' + host &&
      await page.visible('#main a[href="#consumers/one"]'));
    first.paused = false;
    consumers.length = 0;
    await hash(page, route);
    check('An active host without a service links to its own connection', await page.visible('#main a[href="#consumers/new?connection=conn"]'));
    consumers.push(first);
    active.state = 'suspended';
    await hash(page, route);
    check('Suspended hosts go to host recovery', !(await links()).length && await page.visible('#main a[href="#hosts/agent"]'));
    active.state = 'active';
    hosts.push({ ...active, id: 'other', connection_profile_id: 'other' });
    await hash(page, route);
    check('A repeated host name does not select a machine', !(await links()).length && await page.visible('#main a[href="#hosts"]'));
    hosts.pop();
    await hash(page, route + '.unrelated');
    check('A similar name never matches a managed service', !(await links()).length);
    options.disabled = true;
    await hash(page, route);
    check('Disabling requests also hides the agent shortcut', !(await links()).length &&
      await page.eval(`document.querySelector('[data-action=new-portal-request]')?.disabled === true`));
    check('Opening agent links performs no writes', writes.length === 0, writes.join(', '));
  } finally { await page.rules([]); }
}
