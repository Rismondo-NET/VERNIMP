// Review tool: the way from a server without an administrator to a system that serves its certificate, and what a
// person does when something goes wrong on it (the part "start" of check.mjs).
import { sleep } from './browser.mjs';
import { openReissue } from './renewal-dialog.mjs';
import { accessAction, placeAction, servedRight } from './system-page.mjs';

const VIEWER = { username: 'viewer', password: 'a-viewer-password-12' };

/** @param {object} c everything check.mjs hands over (see walkContext there). The page shows a server that nobody has set up. */
export async function startWalk(c) {
  const { browser, page, server, dev, api, get, askAgain, check, hash, enter, signIn, freshAdminSession, submitForm, selectLabel, confirmDialog, submitDialog, dialogGone, approvalsNow, chips, ADMIN, OVERFLOW, control, wait, pasteNames, problemsOf, screenVariants } = c;
  // =========================================================================================
  // 1. A server with no administrator: the console must not leave a person at a dead end.
  // =========================================================================================
  console.log('\n-- first start --');
  check('first start: the server says it has no administrator, so the first-administrator form is shown at once', (await page.visible('#bootstrap-form')) && !(await page.visible('#sign-in-form')) && !(await page.visible('#shell')));
  check('first start: no sign-in link and no way back to a sign-in nobody can use', !(await page.exists('[data-action=show-bootstrap]')) && !(await page.exists('#bootstrap-form .form-actions a')));
  {
    // The help for the certificate warning holds the CA, its fingerprint and the steps for every system.
    const healthNow = (await api.call('GET', '/api/v1/health')).body;
    const help = await page.eval(`document.querySelector('#gate-ca').textContent`);
    check('first start: the certificate help shows the fingerprint of the internal CA in full and says what to compare', /^[0-9a-f]{64}$/.test(healthNow.internalCaFingerprint || '') && help.replace(/[\s:]+/g, '').toLowerCase().includes(healthNow.internalCaFingerprint) && help.includes('sudo /opt/vernimp/current/vernimp-installer status'), help);
    check('first start: the certificate help covers Windows, macOS, Linux and Firefox and offers the CA', ['Windows', 'macOS', 'Linux', 'Firefox'].every((name) => help.includes(name)) && await page.exists('#gate-ca-download'));
  }
  await page.shot('gate-bootstrap-dark-1280');
  await page.scheme('light');
  await page.shot('gate-bootstrap-light-1280');
  await page.scheme('dark');
  await page.size(390, 844);
  await page.shot('gate-bootstrap-dark-390');
  await page.scheme('light');
  await page.shot('gate-bootstrap-light-390');
  await page.scheme('dark');
  await page.size(1280, 900);
  await page.click('#gate-renew summary');
  check('first start: the lifetime of the link and the commands for a new one are stated', /once, for two hours/.test(await page.text('#gate-renew')) && (await page.text('#gate-renew')).includes('sudo /opt/vernimp/current/vernimp-installer setup-link') && (await page.text('#gate-renew')).includes('/opt/vernimp/current/vernimpd init -config /etc/vernimp/vernimpd.json -new-token'));
  await page.click('#gate-renew summary');

  // Only a server that says nothing about it (an older one) gets the fallback link.
  const withoutField = await browser.newPage();
  await withoutField.rules([{ match: (u) => u.includes('/api/v1/health'), rewrite: (j) => { const { bootstrapRequired, ...rest } = j; void bootstrapRequired; return rest; } }]);
  await withoutField.goto(server.url + '/');
  await withoutField.wait(`document.querySelector('#sign-in-form')`, 'the sign-in page when health does not say');
  check('bootstrapRequired absent: the sign-in page offers the first-administrator link as a fallback', await withoutField.visible('[data-action=show-bootstrap]'));
  await withoutField.shot('gate-sign-in-fallback-dark-1280');
  await withoutField.rules([{ match: (u) => u.includes('/api/v1/health'), rewrite: (j) => ({ ...j, bootstrapRequired: false }) }]);
  await withoutField.goto(server.url + '/');
  await withoutField.wait(`document.querySelector('#sign-in-form')`, 'the sign-in page when an administrator exists');
  check('bootstrapRequired false: the sign-in page has no first-administrator link', !(await withoutField.exists('[data-action=show-bootstrap]')));
  await withoutField.close();

  // The same server answering that it needs an administrator goes straight to the form.
  const detect = await browser.newPage();
  await detect.goto(server.url + '/');
  await detect.wait(`document.querySelector('#bootstrap-form')`, 'the bootstrap form on bootstrapRequired');
  check('bootstrapRequired in health goes straight to the first-administrator form', true);
  await detect.close();

  await page.shot('gate-bootstrap-dark-1280');
  await page.click('#bootstrap-form-submit');
  check('bootstrap: an empty form is refused in words, nothing sent', /fields need attention/.test(await page.text('#bootstrap-form-error')) && !page.requests.some((r) => r.url.endsWith('/bootstrap')));
  await page.fill('#bootstrap-form-token', server.bootstrapToken);
  await page.fill('#bootstrap-form-username', ADMIN.username);
  await page.fill('#bootstrap-form-password', 'short');
  await page.fill('#bootstrap-form-repeat', 'different');
  await page.click('#bootstrap-form-submit');
  const weak = await page.text('#bootstrap-form-password-error');
  const differ = await page.text('#bootstrap-form-repeat-error');
  check('bootstrap: weak password and mismatch are explained next to the field', /at least 12/.test(weak) && /differ/.test(differ), weak + ' / ' + differ);
  check('bootstrap: the secret fields are masked', (await page.eval(`document.querySelector('#bootstrap-form-token').type`)) === 'password');
  await page.fill('#bootstrap-form-password', ADMIN.password);
  await page.fill('#bootstrap-form-repeat', ADMIN.password);
  await page.click('#bootstrap-form-submit');
  await page.wait(`!document.querySelector('#shell').hidden && document.querySelector('[data-setup-step=platform]')`, 'the setup guide after bootstrap');
  check('bootstrap: the new administrator is signed in and the setup guide opens', (await page.text('#operator')) === ADMIN.username);
  const body = JSON.stringify(page.requests.filter((r) => r.url.includes('/bootstrap')).map((r) => r.url));
  check('bootstrap: the token is not in any URL', !body.includes(server.bootstrapToken));
  // The walks below start at sign-in, and one of them opens the guide by itself.
  await page.click('#sign-out');
  await page.wait(`document.querySelector('#sign-in-form')`, 'the sign-in page after signing out');

  // =========================================================================================
  // 2. Sign-in: wrong password, then the rate limit with a visible wait, then the right one.
  // =========================================================================================
  console.log('\n-- sign-in --');
  await page.fill('#signin-username', ADMIN.username);
  await page.fill('#signin-password', 'wrong-password-123');
  await page.click('#sign-in-submit');
  await page.wait(`/wrong/.test(document.querySelector('#sign-in-error').textContent)`, 'the wrong-password message');
  check('sign-in: a wrong password is said plainly and the field is cleared', (await page.eval(`document.querySelector('#signin-password').value`)) === '');
  let limited = false;
  for (let i = 0; i < 5 && !limited; i++) {
    await page.fill('#signin-password', 'wrong-password-123');
    await page.click('#sign-in-submit');
    await sleep(400);
    limited = await page.eval(`document.querySelector('#sign-in-submit').disabled`);
  }
  check('sign-in: 429 disables the button and counts down in words', limited && /Too many sign-in attempts.*Wait \d+ seconds/.test(await page.text('#sign-in-error')) && /Try again in \d+ s/.test(await page.text('#sign-in-submit')), await page.text('#sign-in-error'));
  await page.shot('gate-sign-in-rate-limited-dark-1280');
  await page.wait(`!document.querySelector('#sign-in-submit').disabled`, 'the sign-in wait to end', 20000);
  check('sign-in: the button is back when the wait is over, saying so', /try again now/i.test(await page.text('#sign-in-error')));
  await page.fill('#signin-password', ADMIN.password);
  await page.click('#sign-in-submit');
  await page.wait(`!document.querySelector('#shell').hidden`, 'the shell after the right password');
  check('sign-in: the console opens as the administrator', (await page.text('#operator')) === ADMIN.username && /Administrator.*Local account/.test(await page.text('#operator-access')));
  const session = await api.call('POST', '/api/v1/session', ADMIN);
  check('independent API client can sign in too', session.status === 200);
  await askAgain('always');
  const cookies = await page.cdp('Network.getAllCookies');
  const sessionCookie = cookies.cookies.find((c) => c.name.includes('vernimp_session'));
  check('session cookie is Secure and HttpOnly (the page cannot read it)', !!sessionCookie?.secure && !!sessionCookie?.httpOnly && !(await page.eval('document.cookie')).includes('vernimp'));
  const stored = await page.eval(`JSON.stringify({l:Object.keys(localStorage), s:Object.keys(sessionStorage), url:location.href})`);
  check('no secret in browser storage or the address', !/password|token|secret/i.test(stored), stored);

  console.log('\n-- MCP settings --');
  const mcpPage = await browser.newPage();
  await mcpPage.goto(server.url + '/');
  await mcpPage.wait(`!document.querySelector('#shell').hidden`, 'the shell for Settings MCP');
  await hash(mcpPage, 'settings/mcp');
  check('MCP: off by default with a Streamable HTTP client example',
    await mcpPage.eval(`!document.querySelector('#mcp-enabled').checked && document.querySelector('#mcp-endpoint').textContent.endsWith('/mcp') && document.querySelector('#mcp-client-config').value.includes('Bearer <MCP token>')`));
  await mcpPage.click('#mcp-enabled');
  await mcpPage.wait(`document.querySelector('#confirm-form-ownPassword')`, 'MCP confirmation password');
  await mcpPage.fill('#confirm-form-ownPassword', ADMIN.password);
  await mcpPage.click('#confirm-form-submit');
  await mcpPage.wait(`document.querySelector('#mcp-enabled')?.checked && !document.querySelector('#modal').open`, 'MCP enabled');
  await mcpPage.click('[data-action=new-mcp-token]');
  await mcpPage.fill('#mcp-token-form-name', 'Certificate inventory');
  await mcpPage.fill('#mcp-token-form-ownPassword', ADMIN.password);
  await mcpPage.click('#mcp-token-form-submit');
  await mcpPage.wait(`document.querySelector('#mcp-token-value')`, 'MCP token revealed once');
  check('MCP: creation shows a token, copy control and one-time warning',
    await mcpPage.eval(`/^vmcp_[A-Za-z0-9_-]{43}$/.test(document.querySelector('#mcp-token-value').textContent) && !!document.querySelector('#mcp-copy-token') && document.querySelector('#modal').textContent.includes('shown only once')`));
  await mcpPage.click('#mcp-close-token');
  await mcpPage.wait(`document.querySelector('[data-action=revoke-mcp-token]')`, 'the saved token row');
  check('MCP: the token disappears on close and the table only shows metadata',
    await mcpPage.eval(`!document.querySelector('#mcp-token-value') && document.querySelector('#main table').textContent.includes('Certificate inventory') &&
      !document.querySelector('#main').textContent.includes('vmcp_')`));
  await mcpPage.click('[data-action=revoke-mcp-token]');
  await confirmDialog(mcpPage, 'Revoke Certificate inventory');
  await submitDialog(mcpPage);
  await mcpPage.wait(`document.querySelector('#main table')?.textContent.includes('Revoked')`, 'revoked token state');
  await mcpPage.click('#mcp-enabled');
  await mcpPage.wait(`document.querySelector('#confirm-form-ownPassword')`, 'MCP disable confirmation');
  await mcpPage.fill('#confirm-form-ownPassword', ADMIN.password);
  await mcpPage.click('#confirm-form-submit');
  await mcpPage.wait(`document.querySelector('#mcp-enabled')?.checked === false && !document.querySelector('#modal').open`, 'MCP disabled again');
  check('MCP: a token can be revoked and the endpoint can be turned off', true);
  const mcpProofs = mcpPage.requests.filter((r) => (r.body || '').includes(ADMIN.password));
  check('MCP: the password is sent in the setting and token creation confirmations',
    mcpProofs.length === 3 && mcpProofs.filter((r) => r.method === 'PUT' && r.url.endsWith('/api/v1/settings/mcp')).length === 2 &&
    mcpProofs.filter((r) => r.method === 'POST' && r.url.endsWith('/api/v1/mcp/tokens')).length === 1 &&
    !mcpPage.requests.some((r) => r.url.includes(ADMIN.password)));
  check('MCP: lab and production default to requiring console approval',
    await mcpPage.eval(`document.querySelector('#mcp-lab-approval').checked && document.querySelector('#mcp-production-approval').checked &&
      !document.querySelector('#mcp-production-warning')`));
  check('MCP: the approvals panel explains that standing approvals apply only to scheduled work',
    (await mcpPage.text('#main')).includes('Standing approvals apply only to scheduled work.'));
  await mcpPage.click('#mcp-production-approval');
  await mcpPage.wait(`document.querySelector('#confirm-form-ownPassword')`, 'the production policy confirmation');
  await mcpPage.fill('#confirm-form-ownPassword', ADMIN.password);
  await mcpPage.click('#confirm-form-submit');
  await mcpPage.wait(`document.querySelector('#mcp-production-warning') && !document.querySelector('#modal').open`, 'production auto-approval warning');
  check('MCP: automatic production approval is warned about and leaves lab policy alone',
    await mcpPage.eval(`!document.querySelector('#mcp-production-approval').checked && document.querySelector('#mcp-lab-approval').checked &&
      document.querySelector('#mcp-production-warning').textContent.includes('Administrator tokens')`));
  await mcpPage.click('#mcp-production-approval');
  await mcpPage.wait(`document.querySelector('#confirm-form-ownPassword')`, 'the return to console approval confirmation');
  await mcpPage.fill('#confirm-form-ownPassword', ADMIN.password);
  await mcpPage.click('#confirm-form-submit');
  await mcpPage.wait(`document.querySelector('#mcp-production-approval')?.checked && !document.querySelector('#modal').open`, 'production requires console approval again');
  await mcpPage.close();

  // =========================================================================================
  // 3. Set-up from the console: every step is a form, in the order the overview names.
  // =========================================================================================
  console.log('\n-- set-up --');
  // A new administrator lands in the setup guide.
  await hash(page, 'overview');
  check('overview: without a certificate it offers the ways to begin', /No certificate is managed yet/.test(await page.text('#main .page-title')) && (await page.eval(`[...document.querySelectorAll('.ways a')].map((a) => a.hash).join()`)).endsWith('#secure,#discovery'), await page.text('#main'));
  await page.shot('overview-empty-dark-1280');
  await hash(page, 'reports/inventory');
  check('reports: empty inventory offers an administrator a certificate form', /No certificate events in the next 90 days/.test(await page.text('#main')) &&
    await page.exists('#main .empty a[href="#certificates/new"]'));
  const auditRangeRefused = await page.eval(`(() => {
    const form = document.querySelector('.report-audit');
    form.elements.from.value = '2026-03-03';
    form.elements.to.value = '2026-03-02';
    return !form.dispatchEvent(new Event('submit', { cancelable: true })) &&
      /start date before/.test(form.querySelector('[role=alert]').textContent);
  })()`);
  check('reports: an invalid audit date range is explained before submission', auditRangeRefused);
  await hash(page, 'overview');
  // The list of authorities, where the administrator chooses the kind of CA.
  await hash(page, 'settings/ca');
  await page.wait(`location.hash === '#settings/ca' && document.querySelector('#main .empty a[href="#settings/ca/new"]')`, 'the empty CA list');
  check('authorities: an empty list offers an ACME CA, Microsoft AD CS and a VERNIMP CA',
    (await page.exists('#main a[href="#settings/ca/adcs/new"]')) && (await page.exists('#main a[href="#settings/ca/vernimp/new"]')));
  await page.click('#main .empty a[href="#settings/ca/new"]');
  await page.wait(`document.querySelector('#ca-form')`, 'the CA form');
  await page.shot('form-ca-dark-1280');
  await page.fill('#ca-form-name', 'Lab CA');
  await page.fill('#ca-form-directoryUrl', server.ca.directoryUrl);
  await page.fill('#ca-form-contactEmail', 'pki@example.test');
  await page.fill('#ca-form-environment', 'lab');
  check('CA form: the loopback box appears for the lab environment only', await page.visible('#ca-form-allowLoopback'));
  await page.fill('#ca-form-tlsRootsPem', server.ca.tlsRootsPem);
  await page.fill('#ca-form-issuerRootsPem', server.ca.issuerRootsPem);
  await page.check('#ca-form-allowLoopback');
  await submitForm(page, 'ca-form', 'settings/ca');
  check('CA: listed as configured before registration, lab', /Lab CA/.test(await page.text('#main')) && (await chips(page)).includes('Configured') && (await chips(page)).includes('Lab'));
  check('CA: the toast says it was added', /CA added/.test(await page.text('#toast')));
  // The message sits in the flow under the header: it never covers a button, and it does not hide the page's main one.
  check('toast: it does not cover any primary button at 1280', await page.eval(`(()=>{const t=document.querySelector('#toast').getBoundingClientRect(); if(!t.width) return false; const hit=[...document.querySelectorAll('button.primary, a.button.primary')].filter(b=>b.getClientRects().length).filter(b=>{const r=b.getBoundingClientRect(); return !(r.right<=t.left||r.left>=t.right||r.bottom<=t.top||r.top>=t.bottom)}); return hit.length===0 && getComputedStyle(document.querySelector('#toast')).position!=='fixed'})()`), await page.eval(`JSON.stringify(document.querySelector('#toast').getBoundingClientRect())`));
  await page.shot('toast-dark-1280');
  await page.click('[data-action=delete-issuer-profile][data-kind=ca]');
  await confirmDialog(page, 'Delete CA profile');
  check('CA deletion: focus starts on the heading and Tab reaches the labelled name field',
    await page.eval("document.activeElement.id === 'modal-title' && document.querySelector('#delete-profile-name').labels.length === 1"));
  await page.key('Tab', 9);
  check('CA deletion: the first field is the typed confirmation', await page.eval("document.activeElement.id === 'delete-profile-name'"));
  await page.click('#action-cancel');
  await dialogGone(page);

  await hash(page, 'settings/dns/new');
  await page.fill('#dns-form-name', 'Lab DNS');
  // The kinds of provider and their fields come from the server, not from the console.
  const catalogue = (await get('/api/v1/dns-providers')).providers;
  const offered = await page.eval(`[...document.querySelectorAll('#dns-form-provider option')].map(o=>({v:o.value,t:o.textContent.trim()})).filter(o=>o.v)`);
  check('DNS form: offers exactly the providers the server lists, lab-only ones marked', offered.length === catalogue.length && catalogue.every((c) => offered.some((o) => o.v === c.id && o.t.includes(c.displayName) && o.t.includes('lab only') === c.labOnly)), JSON.stringify({ offered, catalogue: catalogue.map((c) => [c.id, c.labOnly]) }));
  await page.fill('#dns-form-provider', server.dnsProviderId);
  await page.wait(`document.querySelector('#dns-form-credential_management_url')`, 'the fields of the chosen provider');
  const labFields = catalogue.find((c) => c.id === server.dnsProviderId).fields;
  const drawn = await page.eval(`[...document.querySelectorAll('#dns-form [name^=credential_]')].map(e=>e.name.replace('credential_',''))`);
  check('DNS form: the credential fields are the ones the server names for that provider', JSON.stringify(drawn) === JSON.stringify(labFields.map((f) => f.name)), JSON.stringify(drawn));
  check('DNS form: a lab-only provider says so beside the field', /only against a server in the lab/.test(await page.text('#dns-form-provider-hint')), await page.text('#dns-form-provider-hint'));
  await page.fill('#dns-form-zones', server.zone);
  await page.fill('#dns-form-credential_management_url', server.dns.managementUrl);
  await page.fill('#dns-form-credential_dns_address', server.dns.dnsAddress);
  await page.shot('form-dns-dark-1280');
  await page.check('#dns-form-allowLoopback');
  await submitForm(page, 'dns-form', 'settings/dns');
  check('DNS: listed, with its zone, and the credential is nowhere on the page', /Lab DNS/.test(await page.text('#main')) && new RegExp(server.zone).test(await page.text('#main')) && !(await page.text('#main')).includes(server.dns.managementUrl));

  await hash(page, 'consumers/connections/new');
  await selectLabel(page, '#connection-form-adapter', 'FortiGate');
  await page.fill('#connection-form-name', 'Lab firewall');
  await page.fill('#connection-form-host', server.device.host);
  await page.fill('#connection-form-port', String(server.device.port));
  await page.check('#connection-form [name=environment][value=lab]');
  await page.click('#connection-form-submit');
  check('connection form: what is missing is said in words', /attention/.test(await page.text('#connection-form-error')) || /token/i.test(await page.text('#connection-form-token-error')), await page.text('#connection-form-error'));
  await page.fill('#connection-form-token', server.device.token);
  await page.check('#connection-form-allowLoopback');
  await page.wait("document.querySelector('[data-approve-key]')", 'the device certificate without asking for it', 7000);
  check('first contact asks before trusting a key', !(await page.eval("document.querySelector('[data-approve-key]').checked")));
  const inspection = page.requests.findLast((r) => r.url.includes('/connection-profiles/inspect-certificate'));
  check('first contact sends only the device address and policy', !!inspection?.body &&
    Object.keys(JSON.parse(inspection.body)).sort().join(',') === 'adapter,allowLoopback,environment,host,port');
  await page.check('[data-approve-key]');
  await page.fill('#connection-form-port', '65531');
  check('changing the port invalidates the confirmed key', !(await page.exists('[data-approve-key]')));
  await page.fill('#connection-form-port', String(server.device.port));
  await page.wait("document.querySelector('[data-approve-key]')", 'the refreshed device certificate', 7000);
  await page.check('[data-approve-key]');
  await submitForm(page, 'connection-form');
  await page.wait(`/^#secure\\/system\\//.test(location.hash) && document.querySelector('[data-place]')`, 'what the new system uses today', 30000);
  const connection = (await get('/api/v1/connection-profiles')).connectionProfiles[0];
  check('connection: saving leads to the certificate of the system, whose places were read from it', /Add a certificate to Lab firewall/.test(await page.text('#main h1')) && await page.eval(`document.querySelectorAll('[data-place]').length`) > 1, await page.text('#main'));
  check('connection: the first sign-in after saving records the device', !!connection.deviceIdentity);
  await hash(page, `consumers/connections/${connection.id}`);
  const reached = await page.text('#main');
  check('connection: its page shows the address and "1 pinned key", token not shown', reached.includes(`${server.device.host}:${server.device.port}`) && /recognized by 1 pinned key/.test(reached) && !reached.includes(server.device.token), reached);

  await hash(page, 'certificates/new');
  await page.shot('form-certificate-dark-1280');
  await page.fill('#certificate-form-name', 'Lab wildcard');
  await pasteNames(page, `*.lab.${server.zone}\nlab.${server.zone}\nnot a name`);
  check('certificate form: multiline paste creates three DNS rows', await page.eval(`document.querySelectorAll('#certificate-form [data-dns-name]').length`) === 3);
  await selectLabel(page, '#certificate-form-caProfileId', 'Lab CA');
  await page.check('#certificate-form-dnsProfileIds-0');
  check('certificate form: the plan says who would answer each name before anything is saved', /Lab DNS/.test(await page.text('#plan-preview')) && new RegExp(server.zone).test(await page.text('#plan-preview')), await page.text('#plan-preview'));
  await page.fill('#certificate-form-environment', 'lab');
  await page.click('#certificate-form-submit');
  check('certificate form: a bad name is named in words and nothing is sent', /not a DNS name/.test(await page.text('#certificate-form-names-error')) && !page.requests.some((r) => r.method === 'POST' && r.url.endsWith('/api/v1/certificates')), await page.text('#certificate-form-names-error'));
  await page.click('#certificate-form [data-dns-name-row]:nth-child(4) [data-remove-dns-name]');
  await submitForm(page, 'certificate-form');
  await page.wait(`/^#certificates\\/crt_/.test(location.hash) || /^#certificates\\/\\w+/.test(location.hash)`, 'the certificate page');
  const certs = (await get('/api/v1/certificates')).certificates;
  const certificateId = certs[0].id;
  check('certificate: created and its page opens, saying the next step is to issue', /Lab wildcard/.test(await page.text('#main h1')) && /Issue/.test(await page.text('#main .answer')) && /No certificate has been issued yet/i.test(await page.text('#main')), await page.text('#main'));

  await hash(page, 'overview');
  check('overview: the certificate without a version is listed as not issued', /Lab wildcard is not issued yet/.test(await page.text('.work-rows')), await page.text('#main'));

  // =========================================================================================
  // 4. Issue, deliver, verified: the goal.
  // =========================================================================================
  console.log('\n-- issue and deliver --');
  await hash(page, `certificates/${certificateId}`);
  await page.clickText('Issue', '#main');
  await confirmDialog(page, 'Issue this certificate');
  await page.shot('dialog-issue-dark-1280');
  await submitDialog(page);
  await page.wait(`document.querySelector('#modal')?.open===false`, 'the dialog to close');
  await page.wait(`/Version 1|Current version/.test(document.querySelector('#main')?.textContent||'') && Vernimp.current.data?.versions?.length===1`, 'the first version to be issued', 90000);
  const versionsAfterIssue = (await get(`/api/v1/certificates/${certificateId}`)).versions;
  check('issue: one version exists on the server and the page shows its fingerprint', versionsAfterIssue.length === 1 && (await page.text('#main')).includes(versionsAfterIssue[0].fingerprint.slice(0, 8)));
  await page.shot('certificate-issued-dark-1280');

  // The issued certificate goes to the firewall: from its page, over the place, to one review.
  await freshAdminSession(page, `certificates/${certificateId}`);
  await page.click('#main a[href^="#secure?certificate="]');
  await page.wait(`document.querySelector('#secure-systems a')`, 'the systems for this certificate');
  await page.shot('secure-systems-dark-1280');
  await page.click('#secure-systems a');
  await page.wait(`document.querySelector('[data-place]')`, 'the places on the firewall', 30000);
  const adminPlace = `[...document.querySelectorAll('.secure-place')].find((p) => /administrative HTTPS/i.test(p.textContent))`;
  await page.eval(`(() => { for (const box of document.querySelectorAll('[data-place]:checked')) box.click(); ${adminPlace}.querySelector('[data-place]').click(); })()`);
  await page.wait(`document.querySelector('input[name=secure-certificate]:checked')?.value === ${JSON.stringify(certificateId)}`, 'the certificate the person came with to be chosen');
  await page.shot('secure-places-dark-1280');
  await page.clickText('Review', '#main');
  await page.wait(`document.querySelector('#secure-confirm')`, 'the review');
  const pairing = await page.text('#main');
  check('review: names the certificate, the system, its address and place, and that nothing is ordered yet', /Nothing is ordered or delivered yet/.test(pairing) && pairing.includes(`*.lab.${server.zone}`) && /Lab firewall/.test(pairing) && pairing.includes(`${server.device.host}:${server.device.port}`), pairing);
  check('review: says what happens during the change, how it is checked afterwards, and whether production is affected', /During the change/.test(pairing) && /checks that the new certificate is served/.test(pairing) && /Nothing here is marked as production/.test(pairing), pairing);
  check('review: what is approved names the private key and the place', /With this you approve/.test(pairing) && /Put Lab wildcard and its private key on Lab firewall/.test(pairing), pairing);
  check('review: the password is asked for again, masked, never filled in', await page.eval(`(() => { const p = document.querySelector('#secure-password'); return p.type === 'password' && p.value === '' && p.autocomplete === 'current-password'; })()`));
  await screenVariants(page, 'secure-review');
  await page.size(390, 844);
  check('review at 390 px: nothing scrolls sideways', (await page.eval(OVERFLOW)).scroll <= 0);
  await page.size(1280, 900);
  const start = '#secure-confirm button[type=submit]';
  await page.click(start);
  check('review: without the password it says so and sends nothing', /Enter your password/.test(await page.text('#secure-confirm-error')) && !page.requests.some((r) => r.method === 'POST' && r.url.endsWith('/api/v1/approvals')));
  await page.fill('#secure-password', 'not-the-password-123');
  await page.click(start);
  await page.wait(`/password is wrong/.test(document.querySelector('#secure-confirm-error')?.textContent || '')`, 'the wrong-password message');
  check('review: a wrong password is refused once, at the cleared and focused field, and nothing was approved', /Nothing was approved/.test(await page.text('#secure-confirm-error')) && await page.eval(`document.querySelector('#secure-password').value === '' && document.activeElement.id === 'secure-password'`) && !(await approvalsNow()).some((a) => a.action === 'pair'), await page.text('#main'));
  await page.shot('secure-wrong-password-dark-1280');
  await page.fill('#secure-password', ADMIN.password);
  await page.click(start);
  await page.wait(`/serves the new certificate|The certificate is on/.test(document.querySelector('#main h1')?.textContent)`, 'the firewall to be secured', 90000);
  check('secured: the page says what was seen on the wire, by which certificate', /serves the new certificate/.test(await page.text('#main')) && await page.exists(`#main a[href="#certificates/${certificateId}"]`), await page.text('#main'));
  await page.shot('secure-done-dark-1280');
  const paired = (await approvalsNow()).find((x) => x.action === 'pair');
  check('pairing: one single-use approval was given and used up by this pairing', !!paired && paired.state === 'used' && paired.kind === 'single_use' && paired.usedBy.startsWith('binding:'), JSON.stringify(paired));
  const consumerId = (await get('/api/v1/consumers')).consumers[0].id;
  const bindings = (await get(`/api/v1/consumers/${consumerId}`)).bindings;
  check('pairing: exactly one place exists', bindings.length === 1);
  const bindingId = bindings[0].id;

  const delivery1 = (await get('/api/v1/deployments')).deployments[0];
  const serverDetail = await get(`/api/v1/deployments/${delivery1.id}`);
  const wanted = versionsAfterIssue[0].fingerprint;
  await hash(page, `deployments/${delivery1.id}`);
  const steps = await page.eval(`[...document.querySelectorAll('#main .proof > li')].map(li=>({cls:li.className, name:li.querySelector('strong').textContent, ev:(li.querySelector('.evidence')?.textContent||'').replace(/\\s+/g,' ').trim()}))`);
  check('verified: five stages, all complete', steps.length === 5 && steps.every((s) => s.cls.includes('is-complete')), JSON.stringify(steps.map((s) => s.name + ':' + s.cls)));
  check('verified: the issued stage shows the version and its fingerprint', steps[0].ev.includes(wanted.slice(0, 16)), steps[0].ev);
  check('verified: the bound stage names the place and what it replaced', /system\.global\/admin-server-cert/.test(steps[3].ev) && /Replaced/.test(steps[3].ev), steps[3].ev);
  const served = await page.eval(`[...document.querySelectorAll('#main .endpoint .fingerprint')].map(e=>e.title)`);
  check('verified: intended, configured and served fingerprints on the page are the version\'s own', served.length === 3 && served.every((f) => f === wanted), JSON.stringify(served));
  check('verified: the configured value is what the server read back from the system, with when', !/Not reported/.test(await page.text('#main .endpoint-facts')) && /Read back/.test(await page.text('#main .endpoint-facts')), await page.text('#main .endpoint-facts'));
  check('verified: served fingerprint on the page equals the server\'s own live observation', serverDetail.endpoints[0].servedFingerprint === wanted && serverDetail.endpoints[0].fingerprintMatch === true);
  const results = await page.text('#main .endpoint-results');
  check('verified: fingerprint, chain and name are separate facts on the page', /Serves version 1/.test(results) && /Chain/.test(results) && /Covers the name/.test(results), results);
  check('verified: the live-check time is shown with its UTC time', /UTC/.test(await page.text('#main .endpoint')));
  await page.shot('deployment-verified-dark-1280');
  await hash(page, `consumers/${consumerId}`);
  await servedRight(page, 'the page of the system to show the right certificate');
  const place = `[...document.querySelectorAll('[aria-labelledby=system-places] .place-checks li')].map((li) => li.textContent.replace(/\\s+/g, ' ').trim())`;
  check('system: its page answers with the right certificate, and gives the checks of the place one by one', /right certificate/i.test(await page.text('#main .answer')) && (await page.eval(place)).length === 3, JSON.stringify([await page.text('#main .answer'), await page.eval(place)]));
  await page.shot('consumer-verified-dark-1280');
  await hash(page, 'overview');
  // A first certificate on an instance that has never recorded a backup is one thing that needs
  // attention, and the overview says so. The development server cannot take a backup, so the
  // warning is then switched off in the policy, as an operator may.
  check('overview: the certificate needs nothing, the missing backup does', /backup/i.test(await page.text('.work-rows')) && !/Lab wildcard/.test(await page.text('.work-rows')), await page.text('.work-rows'));
  const policyNow = await get('/api/v1/policy');
  const noBackupWarning = await api.call('PUT', '/api/v1/policy', { ...policyNow, backupMaxAgeDays: 0 });
  check('policy: the backup warning can be switched off', noBackupWarning.status === 204, JSON.stringify(noBackupWarning.body));
  await hash(page, 'alerts');
  await hash(page, 'overview');
  await wait(async () => !(await get('/api/v1/alerts')).alerts.some((a) => a.state === 'open' && a.condition === 'backup_stale'), 'the backup warning to close on the server');
  await page.eval('Vernimp.app.reload()');
  await page.wait(`!/backup is|Backup needed/i.test(document.querySelector('.work-rows')?.textContent||'')`, 'the overview to reflect the closed alert');
  check('overview: the certificate renews by itself and no failure is listed', /renews by itself/.test(await page.text('#renews-itself')) && !(await page.exists('.work-row.is-red')), await page.text('#main'));
  await hash(page, 'deployments');
  check('deliveries list: the delivery was seen live', /Seen live/.test(await page.text('#main table')));

  // Preview and import-only are dialogs that explain before anything is written.
  await hash(page, `consumers/${consumerId}`);
  await placeAction(page, 'preview');
  await page.wait(`/Certificate object/.test(document.querySelector('#preview-result')?.textContent||'')`, 'the preview');
  check('preview: shows the object, says nothing is written', /already exists|would be created/.test(await page.text('#preview-result')) && /Nothing is written/.test(await page.text('#modal')), await page.text('#preview-result'));
  await page.shot('dialog-preview-dark-1280');
  await page.click('#action-cancel');
  await placeAction(page, 'import');
  await confirmDialog(page);
  check('import only: says plainly that nothing served changes', /Nothing that is served changes/.test(await page.text('#modal')));
  await page.click('#action-cancel');

  // =========================================================================================
  // 5. A delivery that cannot be verified rolls back by itself, and says why.
  // =========================================================================================
  console.log('\n-- failed verification, automatic rollback --');
  await control('stale-listeners');
  await hash(page, `certificates/${certificateId}`);
  await openReissue(page);
  await confirmDialog(page, 'Renew Lab wildcard now');
  check('reissue: says it counts against the CA’s limits and names the delivery intent', /rate limits/.test(await page.text('#modal')) && /Renew and deliver/.test(await page.text('#action-submit')));
  await page.shot('dialog-force-renewal-dark-1280');
  await submitDialog(page);
  await page.wait(`document.querySelector('#modal')?.open===false`, 'the force-renewal dialog to close');
  await wait(async () => (await get('/api/v1/deployments')).deployments[0].state === 'rolled_back', 'the failed delivery to roll back by itself', 120000);
  const rolled = (await get('/api/v1/deployments')).deployments[0];
  check('rollback: the server holds it as rolled back with a cause', rolled.state === 'rolled_back' && !!rolled.cause, JSON.stringify({ s: rolled.state, c: rolled.cause }));
  check('rollback: two versions exist, the renewal made one and the failure made no more', (await get(`/api/v1/certificates/${certificateId}`)).versions.length === 2);
  await hash(page, `consumers/${consumerId}`);
  check('rollback: the system says that the older version is served, and offers the next step', await page.exists('#main .answer-next .primary') && !/^\s*Right certificate/.test(await page.text('#main .answer')), await page.text('#main .answer'));
  await page.shot('system-rolled-back-dark-1280');
  await hash(page, `deployments/${rolled.id}`);
  const text = await page.text('#main');
  check('rollback: the page says why, in the server\'s own words', text.includes(rolled.cause.slice(0, 40)), rolled.cause);
  check('rollback: the chain ends in a rollback stage naming what was restored', await page.exists('.proof .is-rollback') && /Restores/.test(await page.text('.proof .is-rollback')));
  check('rollback: the after-rollback check shows the previous version served', /After the rollback/.test(text) && (await page.eval(`[...document.querySelectorAll('#main h3.subheading ~ .endpoint .fingerprint')].map(e=>e.title)`)).includes(versionsAfterIssue[0].fingerprint));
  check('rollback: the overview lists the rollback as an open item', await (async () => { await hash(page, 'overview'); return /was not delivered/.test(await page.text('.work-rows')); })(), await page.text('#main'));
  // The server's own sentence about what was restored.
  check('rollback checked: the overview says what was restored in the words of the server', /previous selection was restored/.test(await page.text('.work-rows')), await page.text('.work-rows'));
  check('rollback checked: the cause names its evidence as labelled facts, with fingerprints in the usual style', await page.eval(`!!document.querySelector('.work-row .cause-facts dt') && !!document.querySelector('.work-row .cause-facts .fingerprint')`));
  await page.shot('overview-attention-dark-1280');
  await hash(page, 'alerts');
  check('alerts: an open alert for the failed delivery, with its cause', /Delivery failed|Endpoint does not serve|not_serving|Delivery/.test(await page.text('#main')) && (await page.eval(`document.querySelectorAll('.alert-rows .work-row').length`)) >= 1, await page.text('#main'));

  // =========================================================================================
  // 6. Retry: a stopped delivery is retried with the same certificate, never reissued.
  // =========================================================================================
  console.log('\n-- retry --');
  await control('credential-rejected');
  await hash(page, `consumers/${consumerId}`);
  await placeAction(page, 'deliver');
  await confirmDialog(page, 'Deliver version 2');
  check('deliver: the dialog names the stored version, certificate, consumer and binding', /stored version 2 of Lab wildcard/.test(await page.text('#modal')) && /Lab firewall/.test(await page.text('#modal')) && /admin-server-cert/.test(await page.text('#modal')));
  await page.shot('dialog-deliver-dark-1280');
  await submitDialog(page);
  await page.wait(`document.querySelector('#modal')?.open===false`, 'the dialog to close');
  await wait(async () => ['failed', 'needs_attention'].includes((await get('/api/v1/deployments')).deployments[0].state), 'the delivery to stop', 120000);
  await page.eval('Vernimp.app.reload()');
  await page.wait(`/credential/i.test(document.querySelector('#main .answer')?.textContent || '')`, 'the page to say why the delivery stopped', 30000);
  const stopped = (await get('/api/v1/deployments')).deployments[0];
  check('retry: the delivery stopped with its cause', ['failed', 'needs_attention'].includes(stopped.state) && !!stopped.failure , JSON.stringify({ error: stopped.error, failure: stopped.failure }));
  check('retry: the page leads with the credential as the cause and one repair, not with a bare retry', /credential/i.test(await page.text('#main .answer')) && await page.eval(`document.querySelectorAll('#main .answer-next button.primary').length`) === 1, await page.text('#main .answer'));
  await page.shot('consumer-stopped-dark-1280');
  await hash(page, `deployments/${stopped.id}`);
  check('retry: the page of the delivery shows the same cause', (await page.text('#main')).includes(stopped.failure.summary.slice(0, 40)) && (await page.exists(`#main .cause[data-cause=${stopped.failure.code}]`)), await page.text('#main'));
  await hash(page, `consumers/connections/${connection.id}`);
  check('connection: its state says that the credential was rejected', /Credential rejected/i.test(await page.text('#system-access')), await page.text('#system-access'));
  await page.shot('settings-connection-rejected-dark-1280');
  await control('healthy');
  await accessAction(page, '[data-action=replace-connection]:not([data-port])');
  await page.wait(`document.querySelector('#secret-form')`, 'the replace-credential form');
  await page.click('#secret-form-submit');
  check('replace credential: an empty secret is refused in words', /required/.test(await page.text('#secret-form-secret-error')), await page.text('#secret-form-secret-error'));
  check('replace credential (lab): no approval step', (await page.text('#secret-form-submit')) === 'Replace and check');
  check('replace credential: the dialog says before anybody confirms that the stopped delivery continues', /Lab wildcard/.test(await page.text('#modal')) && /continue/i.test(await page.text('#modal')), await page.text('#modal'));
  await page.fill('#secret-form-secret', server.device.token);
  await page.click('#secret-form-submit');
  await dialogGone(page);
  await page.wait(`/Working/.test(document.querySelector('#system-access').textContent)`, 'the target to be working again');
  check('replace credential: the target works again and the secret is not on the page', !(await page.text('body')).includes(server.device.token));
  await hash(page, `consumers/${consumerId}`);
  await wait(async () => (await get('/api/v1/deployments')).deployments[0].state === 'succeeded', 'the stopped delivery to continue and be verified', 120000);
  check('replace credential: the same delivery continued by itself', (await get('/api/v1/deployments')).deployments[0].id === stopped.id);
  await page.eval('Vernimp.app.reload()');
  await servedRight(page, 'the page to show the retried delivery');
  check('replace credential: still two versions, so nothing was reissued', (await get(`/api/v1/certificates/${certificateId}`)).versions.length === 2);

  // =========================================================================================
  // 7. Manual rollback by an administrator.
  // =========================================================================================
  console.log('\n-- manual rollback --');
  await placeAction(page, 'rollback');
  await confirmDialog(page, 'Roll back');
  const rbText = await page.text('#modal');
  const rollbackTarget = (await get('/api/v1/deployments')).deployments[0];
  const restores = rollbackTarget.bindings[0].replaces;
  check('rollback dialog: names the saved previous selection and the one it will replace', await page.exists('#approval-places') &&
    !!restores && rbText.includes(restores) && rbText.includes(rollbackTarget.objectName) && rbText.includes('restores and checks'), rbText);
  await page.shot('dialog-rollback-dark-1280');
  await submitDialog(page);
  await page.wait(`document.querySelector('#modal')?.open===false`, 'the dialog to close');
  await wait(async () => (await get('/api/v1/deployments')).deployments[0].state === 'rolled_back', 'the manual rollback to finish', 90000);
  const manual = (await get('/api/v1/deployments')).deployments[0];
  check('manual rollback: rolled back on the server too, previous version served again', manual.state === 'rolled_back' && manual.rollbackEndpoints.some((e) => e.servedFingerprint === versionsAfterIssue[0].fingerprint));
  await hash(page, `deployments/${manual.id}`);
  check('manual rollback: the page shows the checks made after it', /After the rollback/.test(await page.text('#main')));
  await hash(page, 'jobs');
  check('jobs: the list shows the rollback job, the delivery and the order, newest first', /Roll back a delivery/.test(await page.text('#main')) && /Order a certificate/.test(await page.text('#main')) && /Deliver a certificate/.test(await page.text('#main')));
  await page.click('#main table a');
  await page.wait(`/^#jobs\\//.test(location.hash) && document.querySelector('#main h1')`, 'the job page');
  check('job page: shows its steps with their state', (await page.eval(`document.querySelectorAll('#main table tbody tr').length`)) >= 1 && /Done|Failed|Started/.test(await page.text('#main table')));
  await hash(page, 'history');
  check('history: lists who did what, including the rollback', /rollback|deployment/i.test(await page.text('#main table')) && /admin/.test(await page.text('#main table')));
  await page.click('[data-action=verify-audit]');
  await page.wait(`document.querySelector('#verify-result :is(.verify-ok, .verify-bad)')`, 'the chain verification');
  check('history: the hash chain verifies as intact', /The history is intact/.test(await page.text('#verify-result')), await page.text('#verify-result'));
  await page.fill('#audit-filter', 'certificate.created');
  await page.wait("/ matching/.test(document.querySelector('#audit-filter-count').textContent)", 'the searched history');
  check('history: the filter narrows the list', (await page.eval(`document.querySelectorAll('#audit-rows tbody tr').length`)) >= 1 && (await page.eval(`document.querySelectorAll('#audit-rows tbody tr').length`)) < 40);

  // =========================================================================================
  // 8. The server goes away; the session ends in the middle of typing.
  // =========================================================================================
  console.log('\n-- unreachable and expired --');
  await hash(page, `consumers/${consumerId}`);
  await page.rules([{ match: (u) => u.includes('/api/'), fail: true }]);
  await page.eval('Vernimp.app.reload()');
  await page.wait(`document.querySelector('#stale-banner')`, 'the stale banner');
  check('unreachable: the page says so and keeps what it showed', /No answer from the server/.test(await page.text('#stale-banner')) && /Lab firewall/.test(await page.text('#main h1')));
  await page.shot('consumer-unreachable-dark-1280');
  await page.rules([]);
  await page.click('#stale-banner [data-action=reload-view]');
  await page.wait(`!document.querySelector('#stale-banner')`, 'the stale banner to go');
  check('unreachable: Try again brings the live data back', true);

  const lost = await browser.newPage();
  await lost.rules([{ match: (u) => u.includes('/api/'), fail: true }]);
  await lost.goto(server.url + '/');
  await lost.wait(`/did not answer/.test(document.querySelector('#gate-body')?.textContent||'')`, 'the no-answer page');
  check('unreachable at start: says so, offers to try again, shows no sample data', /Nothing was changed/.test(await lost.text('#gate-body')) && (await lost.visible('[data-action=reload-view]')) && (await lost.eval(`document.querySelector('#mode-chip').hidden`)));
  await lost.shot('gate-unreachable-dark-1280');
  await lost.rules([]);
  await lost.click('[data-action=reload-view]');
  await lost.wait(`!document.querySelector('#shell').hidden`, 'the shell once the server is back');
  check('unreachable at start: Try again opens the console when the server is back', true);
  await lost.close();

  await hash(page, 'certificates/new');
  await page.fill('#certificate-form-name', 'typed before expiry');
  await page.deleteCookies();
  await page.eval('Vernimp.app.reload()');
  await page.wait(`!document.querySelector('#gate').hidden && !document.querySelector('#modal').open`, 'the session-ended page');
  check('session expiry: says the session ended and that nothing typed is lost', /Your session ended/.test(await page.text('#gate-body')) && /still there/.test(await page.text('#gate-body')) && !(await page.visible('#shell')));
  await page.shot('gate-session-ended-dark-1280');
  check('session expiry: the user name is filled in', (await page.eval(`document.querySelector('#signin-username').value`)) === ADMIN.username);
  await page.fill('#signin-password', ADMIN.password);
  await page.click('#sign-in-submit');
  await page.wait(`!document.querySelector('#shell').hidden`, 'the shell after re-sign-in');
  check('session expiry: after signing in again the form still holds what was typed', (await page.eval(`document.querySelector('#certificate-form-name').value`)) === 'typed before expiry');
  await hash(page, 'overview');

  // =========================================================================================
  // 9. A viewer sees everything and can change nothing, and is told why.
  // =========================================================================================
  console.log('\n-- viewer --');
  await hash(page, 'settings/users/new');
  await page.fill('#user-form-username', VIEWER.username);
  await page.fill('#user-form-role', 'viewer');
  await page.fill('#user-form-password', VIEWER.password);
  await page.fill('#user-form-repeat', VIEWER.password);
  await page.fill('#user-form-ownPassword', ADMIN.password);
  await submitForm(page, 'user-form', 'settings/users');
  check('users: the new viewer is listed', /viewer/.test(await page.text('#main table')));
  await page.click('#sign-out');
  await page.wait(`!document.querySelector('#gate').hidden && document.querySelector('#sign-in-form')`, 'the sign-in page after sign-out');
  await page.wait(`!document.querySelector('#sign-in-submit').disabled`, 'the sign-in button');
  await signIn(page, VIEWER);
  check('viewer: signed in as viewer', (await page.text('#operator')) === VIEWER.username && /Viewer.*Local account/.test(await page.text('#operator-access')));
  await hash(page, `consumers/${consumerId}`);
  const buttons = await page.eval(`[...document.querySelectorAll('#main button:not([disabled])')].map((b) => b.dataset.action || b.textContent.trim())`);
  check('viewer: the system shows what is served, and offers no action that changes it', await page.exists('#system-places') && !buttons.some((a) => /^(deliver|redeploy|rollback|import|retry-delivery|switch-binding|remove-binding|remove-system|pause-consumer|replace-connection|edit-endpoints)$/.test(a)), buttons.join(' '));
  await page.shot('consumer-viewer-dark-1280');
  await hash(page, `certificates/${certificateId}`);
  // Edit automatic renewal, and Renew now in it, are for people who manage the certificate. A viewer sees the schedule, and the server refuses the order.
  const schedule = await page.eval(`[...document.querySelectorAll('#main dt')].find((dt) => dt.textContent === 'Renewal')?.nextElementSibling.textContent || ''`);
  check('viewer: the certificate shows its renewal start without the renewal options', /\d{1,2} \w{3} 20\d\d/.test(schedule) && !(await page.exists('#main [data-action=show-renewal], #main [data-action=force-renew]')), schedule);
  await hash(page, 'settings/users');
  check('viewer: the users page says why it is not shown', /administrator/.test(await page.text('#main')) && !(await page.exists('#main table')));
  await hash(page, 'reports/inventory');
  const reportDownloads = await page.eval(`Promise.all([...document.querySelectorAll('.report-downloads a[download]')].map(async (link) => {
    const response = await fetch(link.href);
    await response.arrayBuffer(); // an answer that nobody reads stays open
    return response.ok && response.headers.get('Content-Disposition')?.startsWith('attachment;');
  }))`);
  check('reports: a viewer can download inventory, compliance and calendar files', reportDownloads.length === 4 && reportDownloads.every(Boolean));
  check('reports: a viewer can open the printable compliance report', await page.eval(`(async () => {
    const link = document.querySelector('.report-downloads a[href*="view=compliance"][target="_blank"]');
    if (!link || link.hasAttribute('download')) return false;
    const response = await fetch(link.href);
    return response.ok && response.headers.get('Content-Type')?.startsWith('text/html') &&
      (await response.text()).includes('<h1>Certificate compliance</h1>');
  })()`));
  const refused = await (async () => {
    const v = dev.client();
    await v.call('POST', '/api/v1/session', VIEWER);
    return {
      rollback: (await v.call('POST', `/api/v1/consumers/${consumerId}/rollback`, { bindingId: 'x' })).status,
      reissue: (await v.call('POST', `/api/v1/certificates/${certificateId}/force-renew`, {})).status,
    };
  })();
  check('viewer: and the server refuses the same action itself', refused.rollback === 403, refused.rollback);
  check('viewer: the server refuses a reissue as well', refused.reissue === 403, refused.reissue);
  await page.click('#sign-out');
  await page.wait(`document.querySelector('#sign-in-form')`, 'the sign-in page');
  await signIn(page, ADMIN);

  // =========================================================================================
  // 10. Text from the server is text.
  // =========================================================================================
  console.log('\n-- escaping --');
  const HOSTILE = '<img src=x onerror="window.__pwned=1"><b>boom</b>';
  const hostile = await browser.newPage();
  await hostile.goto(server.url + '/');
  await hostile.wait(`!document.querySelector('#shell').hidden`, 'the shell (shared session)');
  await hostile.rules([{ match: (u) => /\/api\/v1\/(systems|systems)\//.test(u), rewrite: (j) => JSON.parse(JSON.stringify(j, (key, value) => (typeof value === 'string' && ['name', 'certificateName', 'consumerName', 'address'].includes(key) ? HOSTILE : value))) }]);
  await hostile.eval(`location.hash='#consumers/${consumerId}'`);
  await hostile.wait(`document.querySelector('#main h1')?.textContent.startsWith('<img')`, 'the page of the system with the hostile name');
  await sleep(500); // a picture that should not be there gets the time to fail
  check('escaping: a hostile name is shown as text, never as markup', await hostile.eval(`!window.__pwned && !document.querySelector('#main img, #main b') && document.querySelector('#system-places').closest('section').textContent.includes('<b>boom')`), await hostile.text('#main'));
  await hostile.close();

  // =========================================================================================
  // 13. Keyboard.
  // =========================================================================================
  console.log('\n-- keyboard --');
  const kb = await browser.newPage();
  await kb.goto(server.url + `/#consumers/${consumerId}`);
  await kb.wait(`!document.querySelector('#shell').hidden && document.querySelector('#main h1')`, 'the system page');
  await kb.key('Tab', 9);
  check('keyboard: the first stop is the skip link', (await kb.eval(`document.activeElement.className`)) === 'skip');
  await kb.key('Enter', 13, '\r');
  check('keyboard: the skip link moves focus to the content and keeps the page', await kb.eval(`document.activeElement.id==='main' && location.hash==='#consumers/${consumerId}'`));
  await kb.key('Tab', 9);
  check('keyboard: the focus ring is visible on the next control', (await kb.eval(`getComputedStyle(document.activeElement).outlineStyle`)) === 'solid');
  await kb.eval(`document.querySelector('#main [popovertarget^="place-more-"]').focus()`);
  await kb.key('Enter', 13, '\r');
  check('keyboard: Enter opens the menu of the place', await kb.eval(`document.querySelector('.connection-more:popover-open [data-action=preview]') !== null`));
  await kb.eval(`document.querySelector('.connection-more:popover-open [data-action=preview]').focus()`);
  await kb.key('Enter', 13, '\r');
  check('keyboard: Enter opens the preview dialog', await kb.eval(`document.querySelector('#modal').open`));
  await kb.key('Escape', 27);
  check('keyboard: Escape closes it and focus returns to the menu it came from', await kb.eval(`!document.querySelector('#modal').open && document.activeElement.matches('[popovertarget^="place-more-"]')`));
  await kb.close();

  // =========================================================================================
  // 14. Whole-run facts.
  // =========================================================================================
  console.log('\n-- whole run --');
  check('no script error, CSP violation or console error on the main page', problemsOf(page, ['Failed to load resource']).length === 0, problemsOf(page, ['Failed to load resource']).join(' | '));
  check('no request left this machine', page.external().length === 0, page.external().join(', '));
  const writes = page.requests.filter((r) => r.method !== 'GET' && r.url.includes('/api/v1/') && !/session|bootstrap/.test(r.url));
  check('every write carried the CSRF header', writes.length > 0 && writes.every((r) => r.headers['X-CSRF-Token']), `${writes.length} writes`);
  const keyed = writes.filter((r) => /\/(deploy|redeploy|import|force-renew)$/.test(r.url));
  check('deliveries and force renewals carried an idempotency key', keyed.length > 0 && keyed.every((r) => r.headers['Idempotency-Key']), `${keyed.length} keyed writes`);
  check('no secret appears in any URL the page requested', !page.requests.some((r) => [ADMIN.password, server.device.token, server.bootstrapToken].some((s) => r.url.includes(s))));
  const creates = writes.filter((r) => r.method === 'POST' && /\/api\/v1\/(ca-profiles|dns-profiles|connection-profiles|certificates|system-setups|approvals)$/.test(r.url));
  const kinds = new Set(creates.map((r) => r.url.split('/').at(-1)));
  check('creates: the console made creates of every kind that a first system needs, each with an idempotency key', kinds.size === 6 && creates.every((r) => /^[0-9a-f]{16,}$/.test(r.headers['Idempotency-Key'] || '')), [...kinds].join(', ') + ' without: ' + creates.filter((r) => !r.headers['Idempotency-Key']).map((r) => r.url).join(', '));

}
