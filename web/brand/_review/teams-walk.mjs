export async function teamsWalk({ page, browser, server, enter, signIn, check, hash, selectLabel, dialogGone, api, ADMIN, get, CONTRAST, OVERFLOW }) {
  const member = { username: 'team-review-user', password: 'team-review-password-12' };
  const response = await api.call('POST', '/api/v1/users', { ...member, role: 'scoped', ownPassword: ADMIN.password });
  if (response.status !== 201) throw new Error(`Team review user creation answered ${response.status}`);
  const { connectionProfiles } = await get('/api/v1/connection-profiles');
  const connection = connectionProfiles.find((item) => item.name === 'Lab firewall' && item.environment === 'lab');
  const [authority, dns] = await Promise.all([
    get('/api/v1/ca-profiles').then((r) => r.caProfiles.find((item) => item.name === 'Lab CA' && item.environment === 'lab')),
    get('/api/v1/dns-profiles').then((r) => r.dnsProfiles.find((item) => item.name === 'Lab DNS' && item.environment === 'lab' && item.zones.includes(server.zone))),
  ]);
  if (!connection || !authority || !dns) throw new Error('The review requires a lab connection, CA and DNS profile');
  const hidden = await api.call('POST', '/api/v1/connection-profiles', {
    name: 'Other team firewall', adapter: server.adapterType, host: connection.host, port: connection.port === 65535 ? 65534 : 65535,
    environment: 'lab', pins: [server.device.pin], token: server.device.token, allowLoopback: true,
  });
  if (hidden.status !== 201) throw new Error(`Other team's connection creation answered ${hidden.status}`);
  const otherTeam = await api.call('POST', '/api/v1/teams', { name: 'Other review team', connectionProfileIds: [hidden.body.id] });
  if (otherTeam.status !== 201) throw new Error(`Other team creation answered ${otherTeam.status}`);
  const capture = async (target, name) => {
    for (const [width, height] of [[1280, 900], [390, 844]]) {
      await target.size(width, height);
      for (const theme of ['light', 'dark']) {
        await target.scheme(theme);
        const layout = await target.eval(OVERFLOW);
        check(`${name} fits at ${width}px in ${theme}`, layout.scroll <= 1 && !layout.over.length, JSON.stringify(layout));
        const contrast = await target.eval(CONTRAST);
        check(`${name} contrast at ${width}px in ${theme}`, contrast.judged > 0 && !contrast.bad.length, contrast.bad.join(', '));
        await target.shot(`${name}-${theme}-${width}`);
      }
    }
    await target.size(1280, 900);
  };

  await hash(page, 'settings/teams');
  const newTeam = '[data-action=edit-team]';
  await page.eval(`document.querySelector('${newTeam}').focus()`);
  await page.key('Enter', 13, '\r');
  check('Team dialog focuses the team name', await page.eval(`document.querySelector('#modal').open && document.activeElement.id === 'team-policy-name'`));
  await page.key('Escape', 27);
  check('Team dialog restores focus to New team', await page.eval(`!document.querySelector('#modal').open && document.activeElement.matches('${newTeam}')`));
  await page.click(newTeam);
  await page.fill('#team-policy-name', 'Review team');
  await page.click('[data-add-member]');
  await selectLabel(page, '[data-member-source]', 'Entra');
  check('Team member source changes its label and focus', await page.eval(`document.activeElement.matches('[data-member-principal]') && document.activeElement.closest('label').textContent.includes('Entra group object ID')`));
  await selectLabel(page, '[data-member-source]', 'Local user');
  await selectLabel(page, '[data-member-principal]', member.username);
  await selectLabel(page, '[data-member-access]', 'Manage');
  await page.fill('#team-policy-allowedNamePatterns', '*.' + server.zone);
  await page.click(`input[name=caProfileIds][value="${authority.id}"]`);
  await page.click(`input[name=dnsProfileIds][value="${dns.id}"]`);
  await page.click(`input[name=connectionProfileIds][value="${connection.id}"]`);
  await capture(page, 'new-team-dialog');
  await page.click('#team-policy-submit');
  await dialogGone(page, 'team policy to save');
  await page.wait(`document.querySelector('#main').textContent.includes('Review team')`, 'the saved team');
  const team = (await get('/api/v1/teams')).teams.find((item) => item.name === 'Review team');
  check('Team dialog saves the member grant and target connection', team?.memberSources[0]?.access === 'manage' && team.connectionProfileIds.includes(connection.id));
  await hash(page, 'certificates');
  check('Global administrator certificate actions include both CSR flows', await page.eval(`document.querySelector('#main a[href="#certificates/sign-csr"]') &&
    document.querySelector('#main').textContent.includes('Create a CSR by hand')`));
  await capture(page, 'certificate-actions-admin');

  const context = await browser.newContext();
  const scoped = await browser.newPage({ context });
  try {
    await enter(scoped);
    await signIn(scoped, member);
    await hash(scoped, 'certificates');
    check('Team manager certificate actions use team creation only', await scoped.eval(`!!document.querySelector('[data-action=team-certificate-new]') &&
      !document.querySelector('#main a[href="#certificates/sign-csr"]') && !document.querySelector('#main').textContent.includes('Create a CSR by hand')`));
    await capture(scoped, 'certificate-actions-team-manager');
    await scoped.click('[data-action=team-certificate-new]');
    const allowedCertificates = ['Review scoped certificate'];
    await scoped.fill('#team-certificate-name', allowedCertificates[0]);
    await scoped.fill('#team-certificate-names', 'team-review.' + server.zone);
    await scoped.click(`input[name=dnsProfileIds][value="${dns.id}"]`);
    await scoped.click('#team-certificate-submit');
    await scoped.wait(`!document.querySelector('#modal').open || document.querySelector('#team-certificate-error')?.textContent.trim()`, 'the scoped certificate result');
    const createError = await scoped.text('#team-certificate-error');
    if (createError) throw new Error(`Scoped certificate creation failed: ${createError}`);
    await scoped.wait(`location.hash.startsWith('#certificates/') && document.querySelector('#main h1')?.textContent === ${JSON.stringify(allowedCertificates[0])}`, 'the new scoped certificate');
    await scoped.click('#certificate-more [data-action=show-renewal]');
    await scoped.wait(`document.querySelector('#modal').open && document.querySelector('#modal [data-action=pause-certificate]')`, 'the renewal options');
    check('Team manager can pause renewal on an owned certificate', await scoped.eval(`document.querySelector('#modal [data-action=pause-certificate]').disabled === false && !document.querySelector('#modal').textContent.includes('Admin only')`));
    await scoped.key('Escape', 27);
    await dialogGone(scoped, 'the renewal options');
    check('Team manager can rename an owned certificate', await scoped.exists('#certificate-more [data-action=rename-certificate]'));
    check('Scoped certificate uses its team and derives the environment from the allowed profiles', (await get('/api/v1/certificates')).certificates.some((item) => item.name === allowedCertificates[0] && item.ownerTeamId === team.id && item.environment === 'lab'));
    await hash(scoped, 'systems');
    check('Team systems offer no way to add or open a connection of the installation', !await scoped.exists('#main a[href^="#consumers/connections"], #main a[href="#secure/new"]'));
    const ownCertificate = (await get('/api/v1/certificates')).certificates.find((item) => item.name === allowedCertificates[0]);
    await hash(scoped, `certificates/${ownCertificate.id}`);
    await scoped.click('#main a[href^="#secure?certificate="]');
    await scoped.wait(`document.querySelector('#secure-systems a')`, 'the systems of the team');
    check('A team manager can choose only the systems its team may use', await scoped.eval(`(() => {
      const main = document.querySelector('#main'), rows = [...document.querySelectorAll('#secure-systems a')];
      return rows.length === 1 && rows[0].textContent.includes(${JSON.stringify(connection.name)}) && !main.textContent.includes('Other team firewall') && !main.querySelector('a[href="#secure/new"]');
    })()`));
    await capture(scoped, 'scoped-secure-systems');
    await scoped.click('#secure-systems a');
    await scoped.wait(`document.querySelector('[data-place]')`, 'the places a team can choose');
    check('A team manager is told why the system is not read, and can name the place', /Only a global administrator can read what this system uses/.test(await scoped.text('#secure-places')));
    await scoped.click('[data-place]');
    await scoped.wait(`document.querySelector('input[name=secure-certificate]:not([value=""])')`, 'the certificate of the team');
    check('Only a certificate of the team is offered for its system', await scoped.eval(`(() => {
      const offered = [...document.querySelectorAll('input[name=secure-certificate]:not([value=""])')].map((input) => input.closest('label').textContent);
      return offered.length === 1 && offered[0].includes(${JSON.stringify(allowedCertificates[0])});
    })()`));
    check('The certificate the team manager came with is chosen', await scoped.eval(`document.querySelector('input[name=secure-certificate]:checked').value`) === ownCertificate.id);
    await capture(scoped, 'scoped-secure-places');
    await scoped.clickText('Review', '#main');
    await scoped.wait(`document.querySelector('#secure-confirm')`, 'the review of the team manager');
    check('The review names the team and says that an administrator approves', /Belongs to\s*Review team/.test(await scoped.text('#main')) && /An administrator has to approve this/.test(await scoped.text('#main')) && !await scoped.exists('#secure-password'), await scoped.text('#main'));
    await scoped.click('#secure-confirm button[type=submit]');
    await scoped.wait(`/Waits for approval/.test(document.querySelector('#main').textContent) && document.querySelector('[data-copy-link]')`, 'the wait for the approval');
    // The address on the page is what the administrator gets.
    await hash(page, (await scoped.eval('location.hash')).slice(1));
    await page.wait(`document.querySelector('#secure-confirm button[type=submit]')`, 'the approval of the administrator');
    if (await page.exists('#secure-password')) await page.fill('#secure-password', ADMIN.password);
    await page.click('#secure-confirm button[type=submit]');
    await scoped.wait(`/The certificate is on|is secured/.test(document.querySelector('#main h1')?.textContent)`, 'the end on the page of the team manager', 60000);
    const own = (await get('/api/v1/consumers')).consumers.find((item) => item.ownerTeamId === team.id);
    check('What the team set up belongs to the team and is seen live', !!own && own.connectionProfileId === connection.id && /serves the new certificate/.test(await scoped.text('#main')), JSON.stringify(own));
    await hash(scoped, `systems/${own.id}`);
    check('A team sees the shared connection by name and nothing that changes it', await scoped.eval(`(() => {
      const main = document.querySelector('#main');
      return main.textContent.includes(${JSON.stringify(connection.name)}) && !main.textContent.includes('Other team firewall') &&
        !main.querySelector('a[href^="#consumers/connections"], [data-action=replace-connection], [data-action=change-management-address], [data-action=remove-system]');
    })()`));
    await scoped.clickText('Add another place…', '#main');
    await scoped.wait(`location.hash.startsWith('#secure/system/${connection.id}') && document.querySelector('[data-place]')`, 'the way from the system to another place');
    check('A team manager gets from the system to its next place', !/could not|not found/i.test(await scoped.text('#main h1')), await scoped.text('#main h1'));
    for (const route of ['consumers/connections', 'consumers/connections/new', `consumers/connections/${hidden.body.id}/edit`, `settings/connections/${hidden.body.id}/pins`]) {
      const before = await scoped.eval('Vernimp.current.token');
      await scoped.eval(`location.hash = ${JSON.stringify('#' + route)}`);
      await scoped.wait(`Vernimp.current.token > ${before} && document.querySelector('#main h1')`, 'the redirected system list');
      check(`Scoped console keeps the global connection route ${route.split('/').at(-1)} closed`, await scoped.eval(`location.hash === '#systems' && !document.querySelector('#modal').open`));
    }
    check('Scoped console does not request global profiles', !scoped.requests.some(({ url }) => /\/api\/v1\/(ca-profiles|connection-profiles)(\/|\?|$)/.test(url)) && !scoped.problems.some((problem) => problem.includes('403')), scoped.problems.join(' | '));
    check('Scoped console keeps all requests local', scoped.external().length === 0, scoped.external().join(', '));
  } finally {
    await scoped.close();
    await browser.disposeContext(context);
  }

  const viewerAccount = { username: 'team-review-viewer', password: 'team-viewer-password-12' };
  const created = await api.call('POST', '/api/v1/users', { ...viewerAccount, role: 'viewer', ownPassword: ADMIN.password });
  if (created.status !== 201) throw new Error(`Team review viewer creation answered ${created.status}`);
  const certificate = (await get('/api/v1/certificates')).certificates.find((item) => item.ownerTeamId === team.id);
  const viewerContext = await browser.newContext();
  const viewer = await browser.newPage({ context: viewerContext });
  try {
    await enter(viewer);
    await signIn(viewer, viewerAccount);
    await hash(viewer, `certificates/${certificate.id}`);
    check('Global viewers see the renewal schedule and no action that changes the certificate', await viewer.eval(`(() => {
      const main = document.querySelector('#main');
      return !!main.querySelector('.answer') && main.querySelector('[data-detail=details]').textContent.includes('Renewal') &&
        !main.querySelector('[data-action=show-renewal], [data-action=force-renew], [data-action=pause-certificate], [data-action=rename-certificate]');
    })()`));
  } finally {
    await viewer.close();
    await browser.disposeContext(viewerContext);
  }
}
