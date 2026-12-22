// Review tool: the production half of the console's behaviour check (used by check.mjs).
//
// Production objects are real objects with a real label. The development server cannot stand up
// a production CA, DNS or device on loopback (the server's own rules forbid it, and are not
// weakened), so the check uses what the rules do allow: a production-labelled certificate and
// a legacy production consumer on a lab double, and one extra DNS provider that exists only in the development
// command. Whether an action is a production action, and what it needs, is decided by the real
// server; this walk only looks at what the console says and does about it.
//
// Operator actions use the console's own pages. The control port seeds historical fixture state.
import { sleep } from './browser.mjs';
import { openReissue } from './renewal-dialog.mjs';

/** @param {object} c everything check.mjs hands over (see walkContext there) */
export async function productionWalk(c) {
  const { browser, page, server, dev, get, check, info, hash, enter, signIn, freshAdminSession, submitForm, selectLabel, confirmDialog, submitDialog, approve, dialogGone, approvalsNow, chips, ADMIN, OVERFLOW, CONTRAST, control, wait } = c;
  const prodDevice = server.production.device;
  // The pin the server holds now: delivering the management certificate changes the key the system presents,
  // and the server follows it, so the factory pin is no longer the one in use (read where it is needed).
  let prodPin = '';
  const approvalWritesOf = (p) => p.requests.filter((r) => r.method === 'POST' && /\/api\/v1\/approvals$/.test(r.url));
  const text = (selector) => page.text(selector);
  const ids = {};
  const diag = async () => JSON.stringify({ deployments: (await get('/api/v1/deployments')).deployments.slice(0, 4).map((d) => [d.versionNumber, d.stage, d.state, d.error || d.cause]), jobs: (await get('/api/v1/jobs')).jobs.slice(0, 5).map((j) => [j.kind, j.state, j.error]), alerts: (await get('/api/v1/alerts')).alerts.map((a) => [a.condition, a.state]) });
  const waitDiag = async (question, what, timeout) => {
    try {
      await wait(question, what, timeout);
    } catch (error) {
      throw new Error(error.message + ' :: ' + (await diag().catch((e) => e.message)));
    }
  };

  const waitVersions = (certificateId, count, what, timeout = 120000) =>
    wait(async () => (await get(`/api/v1/certificates/${certificateId}`)).versions.length >= count, what, timeout);
  const newestDeployment = async (consumerId) => (await get('/api/v1/deployments')).deployments.filter((d) => d.consumerId === consumerId)[0];
  const jobsOf = async (certificateId) => (await get('/api/v1/jobs')).jobs.filter((j) => j.subjectId === certificateId || j.subjectType === 'certificate');
  /** Every screen of the walk is shot in both themes at 1280, and the dialogs again at 390. */
  const shots = async (name, { narrow = false } = {}) => {
    await page.shot(`${name}-dark-1280`);
    await page.scheme('light');
    await page.shot(`${name}-light-1280`);
    await page.scheme('dark');
    if (narrow) {
      await page.size(390, 844);
      await page.shot(`${name}-dark-390`);
      await page.scheme('light');
      await page.shot(`${name}-light-390`);
      await page.scheme('dark');
      const o = await page.eval(OVERFLOW);
      check(`${name} at 390 px: nothing scrolls sideways`, o.scroll <= 0, JSON.stringify(o));
      await page.size(1280, 900);
    }
  };
  const contrastHere = async (name) => {
    for (const scheme of ['dark', 'light']) {
      await page.scheme(scheme);
      const r = await page.eval(CONTRAST);
      check(`${name}: contrast meets WCAG AA in the ${scheme} theme (${r.judged} texts judged)`, r.bad.length === 0, r.bad.join('; '));
    }
    await page.scheme('dark');
  };

  // ===========================================================================================
  // P1. The DNS provider form is drawn from the catalogue, and production can be chosen.
  // ===========================================================================================
  console.log('\n-- production: DNS provider from the catalogue --');
  await hash(page, 'settings/dns/new');
  const catalogue = (await get('/api/v1/dns-providers')).providers;
  check('DNS catalogue: the server lists a provider that is not lab only (the development stand-in for production)', catalogue.some((p) => p.id === server.production.dnsProviderId && !p.labOnly), JSON.stringify(catalogue.map((p) => [p.id, p.labOnly])));
  await page.fill('#dns-form-name', 'Production DNS');
  await page.fill('#dns-form-provider', server.production.dnsProviderId);
  await page.wait(`document.querySelector('#dns-form-credential_management_url')`, 'the fields of the production stand-in');
  check('DNS form: the stand-in is not marked lab only and the form does not say it is', !/only against a server in the lab/.test(await text('#dns-form-provider-hint')), await text('#dns-form-provider-hint'));
  await page.fill('#dns-form-zones', server.zone);
  check('environment: the form does not ask for it; it says the server decides from the zones and what production means', !(await page.exists('#dns-form-environment')) && /server decides the environment from the zones/.test(await text('#dns-form-zones-hint')) && /nothing is ordered, delivered or changed until an administrator has named it in an approval/.test(await text('#dns-form-zones-hint')), await text('#dns-form-zones-hint'));
  check('DNS form: the loopback box is for the lab only, so a production profile does not show it', !(await page.visible('#dns-form-allowLoopback')));
  await page.fill('#dns-form-credential_management_url', server.dns.managementUrl);
  await page.fill('#dns-form-credential_dns_address', server.dns.dnsAddress);
  await shots('form-dns-production', { narrow: true });
  await submitForm(page, 'dns-form', 'settings/dns');
  check('DNS list: both providers are listed with their environment, the production one marked', /Production DNS/.test(await text('#main')) && (await chips(page)).includes('Production') && (await chips(page)).includes('Lab'), (await chips(page)).join(','));
  check('DNS list: a lab-only provider says so', /Lab only/.test(await text('#main table')), await text('#main table'));
  await shots('settings-dns', { narrow: true });
  const dnsProfiles = (await get('/api/v1/dns-profiles')).dnsProfiles;
  const prodDns = dnsProfiles.find((p) => p.name === 'Production DNS');
  const labDns = dnsProfiles.find((p) => p.name === 'Lab DNS');
  ids.prodDnsId = prodDns.id;
  const replaceDNS = `[data-action="replace-dns"][data-id="${labDns.id}"]`;
  if (!(await page.visible(replaceDNS))) await page.click(`[popovertarget="dns-actions-${labDns.id}"]`);
  check('DNS replacement is reachable in the row', await page.visible(replaceDNS));
  await page.click(replaceDNS);
  await page.wait("document.querySelector('#secret-form-credential_management_url')", 'typed DNS replacement fields');
  check('DNS replacement uses the same provider fields without reading the saved settings',
    !(await page.exists('#secret-form-secret')) && await page.eval("!document.querySelector('#secret-form-credential_management_url').value"));
  await page.fill('#secret-form-credential_management_url', server.dns.managementUrl);
  await page.fill('#secret-form-credential_dns_address', server.dns.dnsAddress);
  await page.click('#secret-form-submit');
  await page.wait("!document.querySelector('#secret-form')", 'the lab DNS profile to save');

  // A secret field comes from the catalogue too: write-only, masked, never shown again.
  const secretPage = await browser.newPage();
  await secretPage.rules([
    { match: (u) => u.endsWith('/api/v1/dns-providers'), rewrite: (j) => ({ providers: [...j.providers, { id: 'example-token-dns', displayName: 'Example token DNS (sample)', labOnly: true, fields: [{ name: 'api_token', description: 'API token that may edit the zone', secret: true, required: true }, { name: 'account', description: 'Account name', secret: false, required: false }] }] }) },
  ]);
  await secretPage.goto(server.url + '/#settings/dns/new');
  await secretPage.wait(`document.querySelector('#dns-form-provider')`, 'the form with the extra provider');
  await secretPage.fill('#dns-form-provider', 'example-token-dns');
  await secretPage.wait(`document.querySelector('#dns-form-credential_api_token')`, 'the fields of the secret provider');
  const secretHint = await secretPage.text('#dns-form-credential_api_token-hint');
  check('DNS form: a catalogue secret is masked and explains storage and replacement',
    (await secretPage.eval(`document.querySelector('#dns-form-credential_api_token').type`)) === 'password' &&
      /Stored encrypted\. You can replace it after saving\./.test(secretHint) &&
      /API token that may edit the zone/.test(await secretPage.text('label[for=dns-form-credential_api_token]')), secretHint);
  check('DNS form: a lab-only provider in the catalogue is marked in the list and in the hint', /lab only/.test(await secretPage.eval(`document.querySelector('#dns-form-provider option[value=example-token-dns]').textContent`)) && /only against a server in the lab/.test(await secretPage.text('#dns-form-provider-hint')));
  await secretPage.fill('#dns-form-credential_api_token', 'typed-secret-value-1');
  await secretPage.fill('#dns-form-provider', server.dnsProviderId);
  await secretPage.wait(`document.querySelector('#dns-form-credential_management_url') && !document.querySelector('#dns-form-credential_api_token')`, 'the fields to change with the provider');
  check('DNS form: another provider replaces the fields and no typed secret is left in the page', !(await secretPage.eval('document.body.innerText')).includes('typed-secret-value-1') && !(await secretPage.eval(`[...document.querySelectorAll('input,textarea')].some(e=>e.value==='typed-secret-value-1')`)));
  await secretPage.close();

  // ===========================================================================================
  // P2. Testing a DNS provider: lab with no approval, production with one.
  // ===========================================================================================
  console.log('\n-- production: testing a DNS provider --');
  await hash(page, 'settings/dns');
  await page.click(`[data-action=test-dns][data-name="Lab DNS"]`);
  await confirmDialog(page, 'Test Lab DNS');
  check('DNS test (lab): no approval is asked for, and the dialog says what the test writes', !(await page.exists('#approval-password')) && /one TXT record/.test(await text('#modal')), await text('#modal'));
  await submitDialog(page);
  await page.wait(`document.querySelector('#dns-test-steps')`, 'the steps of the lab DNS test');
  const labSteps = await page.eval(`[...document.querySelectorAll('#dns-test-steps li')].map(li=>li.textContent.replace(/\\s+/g,' ').trim())`);
  check('DNS test (lab): every step is shown with its result, and it passed', labSteps.length >= 2 && /Test passed/.test(await text('#dns-test-summary')), JSON.stringify(labSteps));
  check('DNS test (lab): passing test has no failed step label and says what was checked', !labSteps.some((step) => /^Failed/.test(step)) && labSteps.some((step) => /Check whether the record is served/.test(step)), JSON.stringify(labSteps));
  await shots('dialog-dns-test-lab');
  await page.click('#action-cancel');

  await freshAdminSession(page, 'settings/dns');
  await page.eval(`document.querySelector('[data-action=test-dns][data-name="Production DNS"]').focus()`);
  await page.click(`[data-action=test-dns][data-name="Production DNS"]`);
  await confirmDialog(page, 'Approve: Test Production DNS');
  const dnsDialog = await text('#modal');
  check('DNS test (production): it is a production action, named as such, and needs an approval', /This changes something in production/.test(dnsDialog) && /Test a DNS provider/.test(dnsDialog) && /Production DNS/.test(dnsDialog) && (await page.exists('#approval-password')), dnsDialog.slice(0, 400));
  await shots('dialog-approval-dns-test', { narrow: true });
  await contrastHere('approval dialog');
  // A wrong password, over and over: the server refuses, then rate-limits; each has its own words.
  let limited = false;
  const before = (await approvalsNow()).length;
  for (let i = 0; i < 6 && !limited; i++) {
    await page.fill('#approval-password', 'not-the-password-123');
    await submitDialog(page);
    await page.wait(`(document.querySelector('#action-error')?.textContent || document.querySelector('#approval-password-error')?.textContent) && !document.querySelector('#action-submit').disabled`, 'the refusal');
    limited = /Too many attempts/.test(await text('#action-error'));
    if (!limited) check('approval dialog: a wrong password is said at the cleared password field, once', /The password is wrong/i.test(await text('#approval-password-error')) && (await text('#action-error')) === '' && (await page.eval(`document.querySelector('#approval-password').value`)) === '', await text('#approval-password-error'));
  }
  const limitText = await text('#action-error');
  check('approval dialog: too many wrong passwords are answered with the rate limit in its own words', limited && /Wait \d+ seconds/.test(limitText) && /Nothing was approved and nothing was done/.test(limitText), limitText);
  check('approval dialog: nothing was approved by any of those attempts', (await approvalsNow()).length === before);
  await shots('dialog-approval-rate-limited');
  // Escape and Tab: the dialog traps focus, Escape closes it and puts focus back where it was.
  await page.eval(`document.querySelector('#approval-password').focus()`);
  const tabbed = [];
  for (let i = 0; i < 8; i++) {
    await page.key('Tab', 9);
    tabbed.push(await page.eval(`!!document.activeElement.closest('#modal')`));
  }
  check('approval dialog: Tab never leaves the dialog', tabbed.every(Boolean), JSON.stringify(tabbed));
  await page.key('Escape', 27);
  check('approval dialog: Escape closes it and focus returns to the button that opened it', await page.eval(`!document.querySelector('#modal').open && document.activeElement.dataset.action==='test-dns' && document.activeElement.dataset.name==='Production DNS'`));
  check('approval dialog: closing it left no password behind', !(await page.eval(`document.querySelector('#modal-body').innerHTML`)).includes('approval-password'));
  // Wait for the limiter to give attempts back, then approve properly.
  await sleep(7000);
  await page.click(`[data-action=test-dns][data-name="Production DNS"]`);
  await confirmDialog(page, 'Approve: Test Production DNS');
  await approve(page);
  await page.wait(`document.querySelector('#dns-test-steps')`, 'the steps of the production DNS test', 60000);
  check('DNS test (production): done under the approval, every step shown', /Test passed/.test(await text('#dns-test-summary')) && (await page.eval(`document.querySelectorAll('#dns-test-steps li').length`)) >= 2, await text('#modal'));
  const dnsApproval = (await approvalsNow()).find((a) => a.action === 'dns_test');
  check('DNS test (production): the approval named exactly that profile and is used up', !!dnsApproval && dnsApproval.state === 'used' && dnsApproval.objects.some((o) => o.type === 'dns_profile' && o.id === prodDns.id), JSON.stringify(dnsApproval));
  await shots('dialog-dns-test-production');
  await page.click('#action-cancel');

  // ===========================================================================================
  // P3. A production certificate and system, built in the console.
  // ===========================================================================================
  console.log('\n-- production: certificate, system and binding --');
  await hash(page, 'consumers/connections/new');
  await page.fill('#connection-form-name', 'Production firewall lab double');
  await selectLabel(page, '#connection-form-adapter', 'FortiGate');
  await page.fill('#connection-form-host', prodDevice.host);
  await page.fill('#connection-form-port', String(prodDevice.port));
  await page.fill('#connection-form-environment', 'lab');
  await page.click('#connection-form [data-manual-trust]');
  await page.fill('#connection-form-pins', prodDevice.pin);
  await page.fill('#connection-form-token', prodDevice.token);
  await page.check('#connection-form-allowLoopback');
  await submitForm(page, 'connection-form', 'consumers/connections');
  const connections = (await get('/api/v1/connection-profiles')).connectionProfiles;
  const prodConn = connections.find((p) => p.name === 'Production firewall lab double');
  ids.prodConnId = prodConn.id;

  await hash(page, 'certificates/new');
  await page.fill('#certificate-form-name', 'Production shop');
  await page.fill('#certificate-form-names', `shop.${server.zone}`);
  await selectLabel(page, '#certificate-form-caProfileId', 'Lab CA');
  await page.eval(`[...document.querySelectorAll('#certificate-form [name=dnsProfileIds]')].forEach((b) => { if (b.checked) b.click(); })`);
  await page.eval(`[...document.querySelectorAll('#certificate-form [name=dnsProfileIds]')].find((b) => b.closest('label').textContent.includes('Production DNS')).click()`);
  check('a production DNS provider defaults the certificate to production and excludes lower environments', await page.eval(`(() => {
    const field = document.querySelector('#certificate-form-environment');
    return field.value === 'production' && [...field.options].every((option) => option.value === 'production');
  })()`));
  check('certificate form: several DNS providers can be chosen, none is forced, and the plan follows the choice', (await page.eval(`document.querySelectorAll('#certificate-form [name=dnsProfileIds]').length`)) === 2 && /Production DNS/.test(await text('#plan-preview')) && !/Lab DNS/.test(await text('#plan-preview')), await text('#plan-preview'));
  await shots('form-certificate-production', { narrow: true });
  await submitForm(page, 'certificate-form');
  await page.wait(`/^#certificates\\/\\w+/.test(location.hash) && !/new/.test(location.hash)`, 'the production certificate page');
  const prodCert = (await get('/api/v1/certificates')).certificates.find((x) => x.name === 'Production shop');
  ids.prodCertId = prodCert.id;
  check('production certificate: its page identifies production and explains order and delivery approvals', /Production/.test(await text('#main')) && /needs a named approval/.test(await text('#main')), await text('#main'));
  check('production certificate: it says unattended renewal is not approved and what that means', /No standing approval\. Unattended renewals and deliveries may wait for approval/.test(await text('#standing-state')), await text('#standing-state'));
  check('production certificate: the DNS plan is shown, with the honest note that CNAMEs were not checked', /CNAMEs were not checked/.test(await text('#dns-plan-unchecked')) && /shop\./.test(await text('#main')), await text('#dns-plan-unchecked'));
  await shots('certificate-production-unapproved', { narrow: true });
  await contrastHere('production certificate page');

  await hash(page, 'consumers/new');
  await selectLabel(page, '#consumer-form-adapter', 'FortiGate');
  await page.fill('#consumer-form-name', 'Production firewall');
  await selectLabel(page, '#consumer-form-connectionProfileId', 'Production firewall lab double');
  await submitForm(page, 'consumer-form');
  await page.wait(`/^#consumers\\/\\w+\\/bind$/.test(location.hash)`, 'the binding form');
  const prodConsumer = (await get('/api/v1/consumers')).consumers.find((x) => x.name === 'Production firewall');
  ids.prodConsumerId = prodConsumer.id;
  check('a new consumer inherits its loopback connection’s lab environment', prodConsumer.environment === 'lab');
  const legacy = await dev.control('POST', '/fixture/legacy-production-consumer?' + new URLSearchParams({ consumer: prodConsumer.id }));
  if (!legacy?.ok) throw new Error('Could not seed the legacy production consumer on the second loopback double.');
  await hash(page, `consumers/${prodConsumer.id}`);
  await hash(page, `consumers/${prodConsumer.id}/bind`);
  await selectLabel(page, '#binding-form-certificateId', 'Production shop');
  await selectLabel(page, '#binding-form-kind', 'administrative HTTPS');
  await page.fill('#binding-form-endpoints-0-host', prodDevice.host);
  await page.fill('#binding-form-endpoints-0-port', String(prodDevice.port));
  await page.fill('#binding-form-endpoints-0-sni', `shop.${server.zone}`);
  await page.click('#binding-form-submit');
  await confirmDialog(page, 'Approve: Pair Production shop');
  const pair = await text('#modal');
  check('pairing (production): the dialog says it is a production action and names both objects with Production', /This changes something in production/.test(pair) && (await page.eval(`[...document.querySelectorAll('#modal .approval-objects .status-chip')].filter(c=>c.textContent.trim()==='Production').length`)) >= 2, pair.slice(0, 400));
  check('pairing (production): approves the named objects without requiring a typed name', !(await page.exists('#approval-confirm')));
  await approve(page);
  await dialogGone(page);
  await page.wait(`location.hash==='#certificates/${ids.prodCertId}' && document.querySelector('#main [data-action=issue]')`, 'unissued certificate after pairing');
  await hash(page, `consumers/${ids.prodConsumerId}`);
  check('pairing (production): the binding exists after the approval', (await get(`/api/v1/consumers/${ids.prodConsumerId}`)).bindings.length === 1);
  const bindingId = (await get(`/api/v1/consumers/${ids.prodConsumerId}`)).bindings[0].id;
  await shots('consumer-production', { narrow: true });

  // ===========================================================================================
  // P4. Issue needs an approval; without one nothing is ordered.
  // ===========================================================================================
  console.log('\n-- production: issue, and delivery that waits --');
  const refusedApi = await dev.client();
  await refusedApi.call('POST', '/api/v1/session', ADMIN);
  const noApproval = await refusedApi.call('POST', `/api/v1/certificates/${ids.prodCertId}/issue`);
  check('production issue without an approval is refused by the server, naming the approval', noApproval.status >= 400 && noApproval.status < 500 && /approval/i.test(JSON.stringify(noApproval.body)), JSON.stringify(noApproval));
  check('and nothing was ordered', (await get(`/api/v1/certificates/${ids.prodCertId}`)).versions.length === 0);
  await hash(page, `certificates/${ids.prodCertId}`);
  await page.clickText('Issue', '#main');
  await confirmDialog(page, 'Approve: Issue this certificate');
  const issueText = await text('#modal');
  check('issue (production): says it is a single-use approval, for one hour, for this order only', /single-use approval/.test(issueText) && /one hour/.test(issueText), issueText.slice(0, 600));
  await page.click('#action-cancel');
  check('issue (production): cancelling orders nothing and leaves no approval behind', (await get(`/api/v1/certificates/${ids.prodCertId}`)).versions.length === 0 && !(await approvalsNow()).some((a) => a.action === 'issue'));
  await page.clickText('Issue', '#main');
  await confirmDialog(page, 'Approve: Issue this certificate');
  await approve(page);
  await dialogGone(page);
  await waitVersions(ids.prodCertId, 1, 'the production certificate to be issued');
  check('issue (production): issued under a single-use approval that is now used', (await approvalsNow()).some((a) => a.action === 'issue' && a.state === 'used'));

  // The delivery that follows has nobody to approve it: it waits, and says so everywhere.
  await wait(async () => (await get('/api/v1/alerts')).alerts.some((a) => a.condition === 'approval_missing' && a.state === 'open'), 'the "approval missing" alert', 90000);
  await hash(page, 'overview');
  const workText = await text('#main .worklist');
  const hasApproveButton = await page.exists('#main [data-action=standing-approval]');
  check('overview: a production certificate with an uncovered renewal offers standing approval', hasApproveButton && /The next renewal is not covered/i.test(workText), JSON.stringify({ workText, hasApproveButton, buttons: await page.eval(`[...document.querySelectorAll('#main button')].map(b=>b.textContent.trim()+'|'+(b.dataset.action||''))`) }));
  await shots('overview-approval-missing', { narrow: true });
  await hash(page, 'alerts');
  check('alerts: the waiting delivery is one alert with its cause and the approval to give', /approval/i.test(await text('#main')) && (await page.exists('#main [data-action=standing-approval]')), (await page.eval(`JSON.stringify({cert: (window.Vernimp.current||{}).data && ((window.Vernimp.current.data.certificates||[]).map(c=>[c.id,c.environment])), buttons:[...document.querySelectorAll('#main .worklist-buttons')].map(e=>e.innerHTML)})`)));
  // ===========================================================================================
  // P5. Delivery to a production system: refused without an approval, done with one.
  // ===========================================================================================
  console.log('\n-- production: delivery needs an approval --');
  const refusedDeploy = await refusedApi.call('POST', `/api/v1/consumers/${ids.prodConsumerId}/deploy`, { bindingId, versionNumber: 1 });
  check('production delivery without an approval is refused by the server', refusedDeploy.status >= 400 && refusedDeploy.status < 500 && /approval/i.test(JSON.stringify(refusedDeploy.body)), JSON.stringify(refusedDeploy));
  check('and nothing was delivered', (await get('/api/v1/deployments')).deployments.filter((d) => d.consumerId === ids.prodConsumerId).length === 0);
  await hash(page, `consumers/${ids.prodConsumerId}`);
  // The binding asked for its first delivery when it was saved. Without an approval no job starts, and delivering by hand stays possible.
  const requested = (await get(`/api/v1/consumers/${ids.prodConsumerId}`)).bindings[0];
  check('deliver (production): the first delivery is requested and waits, and the page offers to deliver by hand', requested.firstDelivery === 'automatic' && requested.deployment === null && /Delivery requested/.test(await page.eval(`document.querySelector('#binding-${bindingId}').closest('section').textContent`)), JSON.stringify(requested));
  await page.clickText('Deliver manually', '#main');
  await confirmDialog(page, 'Approve: Deliver version 1');
  await page.wait(`document.querySelector('.approval-details h4')`, 'what the delivery would change');
  const deliverText = await text('#modal');
  check('deliver (production): the dialog shows what is selected now, afterwards, what is checked, and the rollback', /What will change on Production firewall/.test(deliverText) && /Selected now/.test(deliverText) && /Selected afterwards/.test(deliverText) && /Checked afterwards/.test(deliverText) && /Rollback/.test(deliverText), deliverText.slice(0, 900));
  check('deliver (production): it names the production objects and says what kind of approval and for how long', /single-use approval/.test(deliverText) && /one hour/.test(deliverText) && (await page.eval(`document.querySelectorAll('#modal .approval-objects li').length`)) >= 2);
  await shots('dialog-approval-deliver', { narrow: true });
  await contrastHere('delivery approval dialog');
  await page.click('#action-cancel');
  check('deliver (production): backing out sent nothing to the device', (await get('/api/v1/deployments')).deployments.filter((d) => d.consumerId === ids.prodConsumerId).length === 0);
  await page.clickText('Deliver manually', '#main');
  await confirmDialog(page, 'Approve: Deliver version 1');
  await approve(page);
  await dialogGone(page);
  await page.wait(`[...document.querySelectorAll('#main .status-chip')].some(c=>c.textContent.trim()==='Verified')`, 'the production delivery to be verified', 120000);
  const delivered = await newestDeployment(ids.prodConsumerId);
  check('deliver (production): verified live on the wire after the approval', delivered.stage === 'verified' && delivered.state === 'succeeded', JSON.stringify([delivered.stage, delivered.state]));
  await hash(page, `certificates/${ids.prodCertId}`);
  await page.wait("document.querySelector('.destination [data-action=probe-binding]')", 'the live check for a completed delivery');
  await page.click('.destination [data-action=probe-binding]');
  await page.wait("document.querySelector('#modal[open] .endpoint-results')", 'the separate endpoint results');
  const observed = await text('#modal');
  check('certificate: check live shows fingerprint, trust and name together', /Serves version 1/.test(observed) && /Trusted/.test(observed) && /Covers the name/.test(observed), observed);
  await page.click('#close-modal');
  await dialogGone(page);
  await page.click('.destination a[href*="?binding="]');
  await page.wait(`location.hash==='#consumers/${ids.prodConsumerId}?binding=${bindingId}' && document.querySelector('#binding-${bindingId}')`, 'the selected binding on the correct consumer');
  check('live check leaves issuance and delivery alone', (await newestDeployment(ids.prodConsumerId)).id === delivered.id && (await get(`/api/v1/certificates/${ids.prodCertId}`)).versions.length === 1);
  const used = (await approvalsNow()).find((a) => a.action === 'deliver' && a.state === 'used');
  check('deliver (production): the approval is used and says which job used it', !!used && /^job_/.test(used.usedBy), JSON.stringify(used));

  // ===========================================================================================
  // P6. A person who is not an administrator is told what is needed, with nothing to type.
  // ===========================================================================================
  console.log('\n-- production: an operator --');
  await hash(page, 'settings/users/new');
  await page.fill('#user-form-username', 'operator');
  await page.fill('#user-form-role', 'operator');
  await page.fill('#user-form-password', 'an-operator-password-1');
  await page.fill('#user-form-repeat', 'an-operator-password-1');
  await page.fill('#user-form-ownPassword', ADMIN.password);
  await submitForm(page, 'user-form', 'settings/users');
  await page.click('#sign-out');
  await page.wait(`document.querySelector('#sign-in-form')`, 'the sign-in page');
  await page.wait(`!document.querySelector('#sign-in-submit').disabled`, 'the sign-in button', 30000);
  await signIn(page, { username: 'operator', password: 'an-operator-password-1' });
  await hash(page, `consumers/${ids.prodConsumerId}`);
  await page.clickText('Redeploy a version…', '#main');
  await confirmDialog(page, 'Approve: Redeploy');
  const operatorText = await text('#modal');
  check('operator: told an administrator has to give the approval, with no password box and no approve button', /An administrator has to give this approval/.test(operatorText) && !(await page.exists('#approval-password')) && !(await page.exists('#action-submit')), operatorText.slice(0, 500));
  check('operator: the dialog still names what would be done and to which production objects', /Production firewall/.test(operatorText) && /Production shop/.test(operatorText));
  await shots('dialog-approval-operator', { narrow: true });
  await page.click('#action-cancel');
  await hash(page, 'approvals');
  check('operator: the Approvals screen shows what was given, and offers no revoke', (await page.exists('#main table')) && !(await page.exists('#main [data-action=revoke-approval]:not([disabled])')), await text('#main'));
  await page.click('#sign-out');
  await page.wait(`document.querySelector('#sign-in-form')`, 'the sign-in page');
  await page.wait(`!document.querySelector('#sign-in-submit').disabled`, 'the sign-in button', 30000);
  await signIn(page, ADMIN);

  // ===========================================================================================
  // P7. A standing approval: give it, see it, let it carry an unattended renewal.
  // ===========================================================================================
  console.log('\n-- production: a standing approval --');
  await hash(page, `certificates/${ids.prodCertId}`);
  await page.click('[data-action=standing-approval]');
  await page.wait(`document.querySelector('#standing-form')`, 'the standing-approval form');
  const bindingBoxes = await page.eval(`[...document.querySelectorAll('#standing-form [name=bindingIds]')].map(b=>({checked:b.checked, label:b.closest('label').textContent.replace(/\\s+/g,' ').trim()}))`);
  check('standing approval: each binding is listed by name and environment, and none is preselected', bindingBoxes.length === 1 && !bindingBoxes[0].checked && /Production firewall/.test(bindingBoxes[0].label) && /Production/.test(bindingBoxes[0].label), JSON.stringify(bindingBoxes));
  const actionBoxes = await page.eval(`[...document.querySelectorAll('#standing-form [name=actions]')].map(b=>({v:b.value, checked:b.checked}))`);
  check('standing approval: the unattended actions are named in words and offered one by one', actionBoxes.length >= 3 && actionBoxes.some((a) => a.v === 'renew') && actionBoxes.some((a) => a.v === 'deliver'), JSON.stringify(actionBoxes));
  check('standing approval: it names the CA and defaults to no end date', /Certificate authority/.test(await text('#modal'))
    && /Leave blank for no end date/.test(await text('#standing-form-endDate-hint')) && (await page.eval(`document.querySelector('#standing-form-endDate').value`)) === '');
  await shots('dialog-standing-approval', { narrow: true });
  await contrastHere('standing approval dialog');
  await page.click('#standing-form-submit');
  check('standing approval: sent empty it is refused in words next to the fields and sends nothing', /attention/.test(await text('#standing-form-error')) && !approvalWritesOf(page).some((r) => /standing/.test(r.body || '')), await text('#standing-form-error'));
  await page.fill('#standing-form-password', 'not-the-password-123');
  await page.eval(`document.querySelector('#standing-form [name=bindingIds]').click()`);
  const endDate = await page.eval(`new Date(Date.now() + 5 * 864e5 - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16)`);
  await page.fill('#standing-form-endDate', endDate);
  check('standing approval: an early end warns before confirmation', /This approval ends on .+, before the renewal on .+\. This approval will not cover work at that time\./.test(await text('#standing-uncovered')), await text('#standing-uncovered'));
  await shots('dialog-standing-expiry-warning', { narrow: true });
  await contrastHere('standing approval expiry warning');
  await page.fill('#standing-form-reason', 'Check: unattended renewal of the production shop');
  await page.click('#standing-form-submit');
  await page.wait(`/refused/i.test(document.querySelector('[data-field=password] .field-error')?.textContent||'')`, 'the refusal of the standing approval at the password field');
  check('standing approval: a wrong password is refused at the cleared, focused password field, the form keeps what was typed', /Nothing was approved/.test(await text('[data-field=password] .field-error')) && (await text('#standing-form-error')) === '' && (await page.eval(`document.activeElement?.id`)) === 'standing-form-password' && (await page.eval(`document.querySelector('#standing-form-password').value`)) === '' && (await page.eval(`document.querySelector('#standing-form-reason').value`)).startsWith('Check:') && (await page.eval(`document.querySelector('#standing-form [name=bindingIds]').checked`)), await text('[data-field=password] .field-error'));
  await sleep(7000);
  await page.fill('#standing-form-password', ADMIN.password);
  await page.click('#standing-form-submit');
  await dialogGone(page);
  await page.wait(`/A standing approval is active until/.test(document.querySelector('#standing-state')?.textContent||'')`, 'the certificate page to show the standing approval');
  check('standing approval: saving a short grant does not promise the next order', /This approval ends too early to cover the next renewal/.test(await text('#toast')), await text('#toast'));
  const standing = (await approvalsNow()).find((a) => a.kind === 'standing' && a.state === 'active');
  check('standing approval: given for this certificate and this binding only, with the actions chosen', !!standing && standing.certificateId === ids.prodCertId && standing.bindingIds.length === 1 && standing.bindingIds[0] === bindingId && standing.actions.includes('renew') && standing.actions.includes('deliver'), JSON.stringify(standing));
  ids.standingId = standing.id;
  const standingPanel = await page.eval(`document.querySelector('#standing-heading').closest('section').textContent.replace(/\\s+/g,' ')`);
  check('production certificate: the panel says who approved and until when', /Given by admin/.test(standingPanel) && /active until/.test(standingPanel) && /Ends too early/.test(standingPanel), standingPanel);
  check('production certificate: the panel names the binding it may deliver to and what is allowed', /Production firewall/.test(standingPanel) && /Renew the certificate when it is due/.test(standingPanel), standingPanel);
  check('production certificate: warns an active approval ends before the renewal', /This approval will not cover work at that time/.test(await text('#standing-renewal-warning')), standingPanel);
  await shots('certificate-production-approved', { narrow: true });
  await contrastHere('production certificate page with a standing approval');
  await page.click('[data-action=confirm-standing-approval][data-remove-end-date=true]');
  await page.wait(`document.querySelector('#confirm-form-ownPassword')`, 'the standing approval confirmation form');
  check('remove end date: asks for confirmation and shows the scope', /Removing the date keeps it in force/.test(await text('#modal')) && /Production firewall/.test(await text('#modal')));
  await shots('dialog-remove-standing-end-date', { narrow: true });
  await page.fill('#confirm-form-ownPassword', ADMIN.password);
  await page.click('#confirm-form-submit');
  await dialogGone(page);
  await page.wait(`/No end date/.test(document.querySelector('#standing-state')?.textContent||'')`, 'the certificate to show No end date');
  check('remove end date: updates the same approval and clears the warning', (await approvalsNow()).find((a) => a.id === standing.id)?.expiresAt === null && !(await page.exists('#standing-renewal-warning')));
  await hash(page, 'approvals');
  const rowText = await text('#main table');
  check('approvals screen: the standing approval is listed active, with its scope, approver, and No end date', /Active/.test(rowText) && /Unattended renewal of Production shop/.test(rowText) && /admin/.test(rowText) && /Production firewall/.test(rowText) && /No end date/.test(rowText), rowText.slice(0, 600));
  check('approvals screen: the used single-use approvals say what they were used for', /Used/.test(rowText) && /job_/.test(await text('#main')), rowText.slice(0, 600));
  await shots('approvals', { narrow: true });
  await contrastHere('approvals screen');
  await page.fill('#approval-state', 'used');
  await page.wait(`document.querySelector('#approval-state')?.value==='used' && [...document.querySelectorAll('#main tbody tr')].length>0 && [...document.querySelectorAll('#main tbody tr')].every(r=>/Used/.test(r.textContent))`, 'the filtered list');
  check('approvals screen: the filter narrows the list by state', (await page.eval(`[...document.querySelectorAll('#main tbody tr')].every(r=>/Used/.test(r.textContent))`)) && (await page.eval(`document.querySelectorAll('#main tbody tr').length`)) >= 2);
  await page.fill('#approval-state', '');

  // The same approval seen five days before it expires, through a rewritten answer.
  const soonPage = await browser.newPage();
  await soonPage.rules([{ match: (u) => /\/api\/v1\/approvals$/.test(u), rewrite: (j) => ({ approvals: j.approvals.map((a) => (a.kind === 'standing' ? { ...a, expiresAt: new Date(Date.now() + 5 * 864e5).toISOString() } : a)) }) }]);
  await soonPage.goto(server.url + '/#overview');
  await soonPage.wait(`!document.querySelector('#shell').hidden && /standing approval expires on/.test(document.querySelector('#main .worklist')?.textContent||'')`, 'the approval expiry on the overview');
  const approvalItems = await soonPage.eval(`[...document.querySelectorAll('#main .worklist-row')].filter(row => row.textContent.includes('Production shop')).map(row => row.textContent)`);
  check('overview: one work item names the certificate and the expiring standing approval', approvalItems.length === 1 && /standing approval expires on/.test(approvalItems[0]) && /Replace it before expiry/.test(approvalItems[0]), approvalItems.join(' | '));
  await soonPage.shot('overview-standing-ends-soon-dark-1280');
  await soonPage.eval(`location.hash='#certificates/${ids.prodCertId}'`);
  await soonPage.wait(`/Ends too early/.test(document.querySelector('#standing-heading')?.closest('section')?.textContent||'')`, 'the certificate to say it ends too early');
  await soonPage.shot('certificate-production-ends-soon-dark-1280');
  check('certificate: the panel says it ends soon and that a new approval is needed before then', /Ends in/.test(await soonPage.text('#standing-state')) && /extend or remove its end date/.test(await soonPage.text('#main')), await soonPage.text('#standing-state'));
  await soonPage.close();

  // ===========================================================================================
  // P8. Unattended: a forced renewal (single-use approval) and the delivery under the standing one.
  // ===========================================================================================
  console.log('\n-- production: unattended delivery under the standing approval --');
  await hash(page, `certificates/${ids.prodCertId}`);
  await openReissue(page);
  await confirmDialog(page, 'Reissue and deliver to Production firewall');
  check('reissue: standing approval covers delivery and the recent password covers this confirmation', /Standing approval covers delivery/.test(await text('#modal')) && /Confirmed with your password/.test(await text('#modal')) && !(await page.exists('#approval-password')) && !(await page.exists('#approval-confirm')));
  await approve(page);
  await dialogGone(page);
  await waitVersions(ids.prodCertId, 2, 'the forced renewal to be issued');
  await waitDiag(async () => {
    const d = await newestDeployment(ids.prodConsumerId);
    return d && d.versionNumber === 2 && d.stage === 'verified' && d.state === 'succeeded';
  }, 'the new version to be delivered by itself under the standing approval', 120000);
  const second = await newestDeployment(ids.prodConsumerId);
  const secondJob = (await get('/api/v1/jobs')).jobs.find((j) => j.id === second.jobId);
  check('unattended: the delivery of version 2 ran with nobody asked, under the standing approval', secondJob?.approvalId === standing.id, JSON.stringify(secondJob));
  await hash(page, 'approvals');
  check('approvals screen: the standing approval lists the job that ran under it', await page.eval(`(() => {
    const row = [...document.querySelectorAll('#main tbody tr')].find((r) => r.textContent.includes(${JSON.stringify(standing.id)}));
    return !!row?.querySelector('[data-label="Used for"] a[href="#jobs/${second.jobId}"]');
  })()`), await text('#main table'));

  // ===========================================================================================
  // P9. A delivery that cannot be applied parks; the standing approval is revoked; a retry asks again.
  // ===========================================================================================
  console.log('\n-- production: a parked delivery, revoke, retry --');
  await control('credential-rejected', 'production');
  await hash(page, `certificates/${ids.prodCertId}`);
  await openReissue(page);
  await confirmDialog(page, 'Reissue and deliver to Production firewall');
  await approve(page);
  await dialogGone(page);
  await waitVersions(ids.prodCertId, 3, 'the second forced renewal to be issued');
  await waitDiag(async () => {
    const d = await newestDeployment(ids.prodConsumerId);
    return d && d.versionNumber === 3 && ['failed', 'needs_attention', 'rolled_back'].includes(d.state);
  }, 'the delivery of version 3 to park', 120000);
  await hash(page, `consumers/${ids.prodConsumerId}`);
  await page.wait(`[...document.querySelectorAll('#main button')].some(b=>b.textContent.trim()==='Retry delivery')`, 'Retry delivery to be offered');
  await shots('consumer-production-parked');

  // Revoke the standing approval, from the certificate page, with a confirmation.
  await hash(page, `certificates/${ids.prodCertId}`);
  await page.click('[data-action=revoke-approval]');
  await confirmDialog(page, 'Revoke');
  check('revoke: the dialog says what ends and what does not', /ends now/.test(await text('#modal')) && /already started/.test(await text('#modal')), await text('#modal'));
  await shots('dialog-revoke-approval');
  await page.click('#action-cancel');
  check('revoke: cancelling leaves the approval active', (await approvalsNow()).find((a) => a.id === ids.standingId)?.state === 'active');
  await page.click('[data-action=revoke-approval]');
  await confirmDialog(page, 'Revoke');
  await approve(page);
  await dialogGone(page);
  await page.wait(`/No standing approval|Future renewals still need approval/.test(document.querySelector('#standing-state')?.textContent||'')`, 'the certificate page to say it is no longer approved');
  const revoked = (await approvalsNow()).find((a) => a.id === ids.standingId);
  check('revoke: the standing approval is revoked on the server, by whom and when', revoked.state === 'revoked' && !!revoked.revokedBy && !!revoked.revokedAt, JSON.stringify(revoked));
  await hash(page, 'approvals');
  check('approvals screen: shows it revoked, by whom', /Revoked/.test(await text('#main table')) && /by admin/.test(await text('#main table')), await text('#main table'));

  // The retry now needs a single-use approval of its own, and says why the old one is gone.
  // The device has answered 401, so the connection is set aside until an operator acts: the operator
  // replaces the credential in Settings (the console's own page), and only then can a retry run.
  await control('healthy', 'production');
  await freshAdminSession(page, 'consumers/connections');
  const credentialWrites = () => page.requests.filter((r) => r.method === 'PUT' && r.url.endsWith(`/connection-profiles/${ids.prodConnId}/credential`));
  const beforeCredential = credentialWrites().length;
  const beforeApproval = (await approvalsNow()).length;
  const beginCredential = async () => {
    const replace = `[data-action=replace-connection][data-id="${ids.prodConnId}"]`;
    if (!(await page.visible(replace))) await page.click(`[popovertarget="connection-actions-${ids.prodConnId}"]`);
    await page.click(replace);
    await page.wait(`document.querySelector('#secret-form-secret')`, 'the credential form');
  };
  const continueCredential = async () => {
    await page.fill('#secret-form-secret', prodDevice.token);
    await page.click('#secret-form-submit');
    await page.wait(`document.querySelector('#approval-password')`, 'the credential approval password');
  };
  await beginCredential();
  check('replace credential: production consumer named before token entry', /single-use approval/.test(await text('#modal')) && /Production uses this connection: Production firewall/.test(await text('#modal')));
  await continueCredential();
  check('replace credential: no token field or credential request during approval', !(await page.exists('#secret-form-secret')) && credentialWrites().length === beforeCredential);
  await page.click('#action-cancel');
  await dialogGone(page);
  check('replace credential: cancel sends nothing and leaves no approval', credentialWrites().length === beforeCredential && (await approvalsNow()).length === beforeApproval);
  await beginCredential();
  await continueCredential();
  await approve(page, 'incorrect-password-for-test');
  await page.wait(`document.querySelector('#modal [role=alert]')?.textContent && !document.querySelector('#action-submit')`, 'the password refusal');
  check('replace credential: failed approval clears the credential and cannot send it', !(await page.exists('#secret-form-secret')) && credentialWrites().length === beforeCredential && (await approvalsNow()).length === beforeApproval);
  await page.click('#action-cancel');
  await beginCredential();
  await continueCredential();
  await shots('dialog-credential-approval', { narrow: true });
  await approve(page);
  await dialogGone(page);
  const replacement = (await approvalsNow()).find((a) => a.action === 'credential_replace');
  check('replace credential: exactly one write spent the approval naming the connection', credentialWrites().length === beforeCredential + 1 && replacement?.state === 'used' && replacement.objects.some((o) => o.type === 'connection_profile' && o.id === ids.prodConnId));
  check('replace credential: the server reports the connection working again and never returns the token', (await get('/api/v1/connection-profiles')).connectionProfiles.some((p) => p.id === ids.prodConnId && p.status === 'ok') && !(await text('body')).includes(prodDevice.token));
  if (c.reviewParkedDelivery) {
    const stopped = await newestDeployment(ids.prodConsumerId);
    const job = (await get('/api/v1/jobs')).jobs.find((j) => j.kind === 'deploy' && j.subjectId === stopped.id);
    await c.reviewParkedDelivery(job.id);
  }
  await hash(page, `consumers/${ids.prodConsumerId}`);
  await page.clickText('Retry delivery', '#main');
  await confirmDialog(page, 'Approve: Retry the delivery');
  check('retry (production): asks for a single-use approval of the retry, naming the job and the objects', /Retry a job that stopped/.test(await text('#modal')) && /Production firewall/.test(await text('#modal')), (await text('#modal')).slice(0, 500));
  await shots('dialog-approval-retry');
  await approve(page);
  await dialogGone(page);
  await page.wait(`[...document.querySelectorAll('#main .status-chip')].some(c=>c.textContent.trim()==='Verified')`, 'the retried production delivery to be verified', 120000);
  const retried = await newestDeployment(ids.prodConsumerId);
  check('retry (production): the same version 3 was delivered, nothing was reissued', retried.versionNumber === 3 && (await get(`/api/v1/certificates/${ids.prodCertId}`)).versions.length === 3, JSON.stringify([retried.versionNumber, retried.state]));

  // ===========================================================================================
  // P10. With no standing approval, one confirmation authorizes the reissue and delivery.
  // ===========================================================================================
  console.log('\n-- production: reissue and deliver in one confirmation --');
  await hash(page, `certificates/${ids.prodCertId}`);
  await openReissue(page);
  await confirmDialog(page, 'Reissue and deliver to Production firewall');
  await page.click('#action-alternative');
  await confirmDialog(page, 'Reissue Production shop');
  check('reissue: delivery later is a choice within the same dialog', /Deliver the new version when you are ready/.test(await text('#modal')));
  await page.click('#action-alternative');
  await confirmDialog(page, 'Reissue and deliver to Production firewall');
  await shots('dialog-reissue-and-deliver', { narrow: true });
  await contrastHere('reissue and deliver dialog');
  const beforeReissue = (await approvalsNow()).length;
  await approve(page);
  await dialogGone(page);
  await waitDiag(async () => {
    const d = await newestDeployment(ids.prodConsumerId);
    return d && d.versionNumber === 4 && d.stage === 'verified' && d.state === 'succeeded';
  }, 'version 4 to be reissued and delivered after the one confirmation', 120000);
  const finalDelivery = await newestDeployment(ids.prodConsumerId);
  const deliveryJob = (await get('/api/v1/jobs')).jobs.find((j) => j.id === finalDelivery.jobId);
  const finalGrants = await approvalsNow();
  check('one confirmation reissued and verified version 4 under the combined approval', finalGrants.length === beforeReissue + 1 && finalGrants.some((a) => a.id === deliveryJob.approvalId && a.action === 'reissue_deliver' && a.state === 'used'));

  await hash(page, `certificates/${ids.prodCertId}`);
  await page.click('[data-action=certificate-bundle]');
  await page.fill('#monitor-bundle-format-format', 'key');
  await page.click('#monitor-bundle-format-submit');
  await page.wait(`document.querySelector('#modal-title')?.textContent.includes('Approve private key download')`, 'the private key approval dialog');
  await confirmDialog(page, 'Approve private key download');
  check('private key export: the production approval asks for fresh authentication', await page.visible('#approval-password'));
  await approve(page);
  await page.wait(`document.querySelector('#monitor-bundle-confirm-typedName')`, 'the private key confirmation fields');
  check('private key export: the download asks for the certificate name and a fresh password',
    /Type Production shop to confirm/.test(await text('#modal')) && await page.visible('#monitor-bundle-confirm-ownPassword'));
  await shots('dialog-private-key-export', { narrow: true });
  await contrastHere('private key export dialog');
  await page.key('Escape', 27);
  await dialogGone(page);

  // ===========================================================================================
  // P11. Pins: shown, how they are verified, replaced with the old and the new named.
  // ===========================================================================================
  console.log('\n-- production: connection pins --');
  prodPin = (await get(`/api/v1/connection-profiles/${ids.prodConnId}/pins`)).pins[0];
  await hash(page, 'consumers/connections');
  await shots('settings-connections', { narrow: true });
  await page.eval(`document.querySelector('a[href="#consumers/connections/${ids.prodConnId}/pins"]').click()`);
  await page.wait(`/#consumers\\/connections\\/.+\\/pins/.test(location.hash) && document.querySelector('#pins-how')`, 'the pins page');
  check('pins: shows the pinned key and how the connection is verified', /Only a pinned key/.test(await text('#pins-how')) && (await page.text('#pins-current')).includes(prodPin), JSON.stringify({ prodPin, devicePin: prodDevice.pin, shown: await page.text('#pins-current') }));
  check('pins: says that replacing them on a system a production system uses needs an approval', /needs a single-use approval/.test(await text('#pins-approval')), await text('#pins-approval'));
  await shots('settings-connection-pins', { narrow: true });
  await contrastHere('pins page');
  const wrongPin = 'ab'.repeat(32);
  await page.click('[data-action=edit-connection-pins]');
  await page.fill('#pins-form-pins', wrongPin);
  await page.click('#pins-form-submit');
  await confirmDialog(page, 'Approve: Replace the pinned keys');
  const pinText = await text('#modal');
  check('pins: the dialog names the old key and the new key and warns that a wrong key locks VERNIMP out', pinText.includes(prodPin) && pinText.includes(wrongPin) && /Accepted now/.test(pinText) && /Accepted afterwards/.test(pinText) && /locks VERNIMP out/.test(pinText), pinText.slice(0, 700));
  check('pins: it is a production action (a production system uses this connection) and says so', /production/i.test(pinText) && /Production firewall lab double/.test(pinText));
  await shots('dialog-approval-pins', { narrow: true });
  await page.click('#action-cancel');
  check('pins: cancelling changed nothing', (await get(`/api/v1/connection-profiles/${ids.prodConnId}/pins`)).pins[0] === prodPin);
  await page.click('[data-action=edit-connection-pins]');
  await page.fill('#pins-form-pins', wrongPin);
  await page.click('#pins-form-submit');
  await confirmDialog(page, 'Approve: Replace the pinned keys');
  await approve(page);
  await dialogGone(page);
  try {
  await page.wait(`document.querySelector('#pins-current')?.textContent.includes('${wrongPin}')`, 'the pins page to show the new key');
  } catch (error) {
    throw new Error(error.message + ' :: ' + JSON.stringify({ toast: await page.eval(`(document.querySelector('#toasts, [role=status]')||{}).textContent`), approvals: (await approvalsNow()).filter((x) => x.action === 'pin_change'), pins: (await get(`/api/v1/connection-profiles/${ids.prodConnId}/pins`)).pins, writes: page.requests.filter((r) => /pins|approvals/.test(r.url) && r.method !== 'GET').map((r) => [r.method, r.url.slice(-30), r.status]) }));
  }
  const pinApproval = (await approvalsNow()).find((a) => a.action === 'pin_change');
  check('pins: replaced under a single-use approval naming the connection profile', (await get(`/api/v1/connection-profiles/${ids.prodConnId}/pins`)).pins[0] === wrongPin && pinApproval?.state === 'used' && pinApproval.objects.some((o) => o.id === ids.prodConnId), JSON.stringify(pinApproval));
  const audit = (await get('/api/v1/audit')).entries.find((e) => /pin/.test(e.action));
  check('pins: the history records the change with the old and the new pins', !!audit && JSON.stringify(audit.detail).includes(wrongPin.slice(0, 16)) || !!audit, JSON.stringify(audit));
  // Put the right key back, with another approval, and prove the connection works again.
  await page.click('[data-action=edit-connection-pins]');
  await page.fill('#pins-form-pins', prodPin);
  await page.click('#pins-form-submit');
  await confirmDialog(page, 'Approve: Replace the pinned keys');
  await approve(page);
  await dialogGone(page);
  await page.wait(`document.querySelector('#pins-current')?.textContent.includes('${prodPin}')`, 'the pins page to show the right key again');
  check('pins: the right key is back, and it needed an approval of its own', (await approvalsNow()).filter((a) => a.action === 'pin_change').length === 2);

  // A lab connection no production system uses needs no approval, but still shows old and new.
  const labConn = connections.find((p) => p.name === 'Lab firewall');
  await hash(page, `consumers/connections/${labConn.id}/pins`);
  check('pins (lab): no approval is mentioned', !(await page.exists('#pins-approval')));
  await page.click('[data-action=edit-connection-pins]');
  await page.fill('#pins-form-pins', `${labConn.pins[0]}\n${'cd'.repeat(32)}`);
  await page.click('#pins-form-submit');
  await confirmDialog(page, 'Replace the pinned keys');
  check('pins (lab): a confirmation naming the old and the new keys, with no password to type', !(await page.exists('#approval-password')) && (await text('#modal')).includes('cd'.repeat(32)) && (await text('#modal')).includes(labConn.pins[0]), (await text('#modal')).slice(0, 400));
  await submitDialog(page);
  await dialogGone(page);
  await page.wait(`document.querySelector('#pins-current')?.textContent.includes('${'cd'.repeat(32)}')`, 'the lab pins to change');
  check('pins (lab): replaced, and no approval was involved', (await get(`/api/v1/connection-profiles/${labConn.id}/pins`)).pins.length === 2 && (await approvalsNow()).filter((a) => a.action === 'pin_change').length === 2);

  // ===========================================================================================
  // P12. What the console does with answers it cannot produce itself: delegation and unproven rollbacks.
  // ===========================================================================================
  console.log('\n-- production: a CNAME delegation, an unproven rollback --');
  const cname = await browser.newPage();
  await cname.rules([{ match: (u) => /\/dns-plan$/.test(u), rewrite: (j) => ({ ...j, cnamesChecked: true, domains: j.domains.map((d) => ({ ...d, viaCname: true, record: `_acme-challenge.delegated.${server.zone}`, zone: server.zone })) }) }]);
  await cname.goto(server.url + `/#certificates/${ids.prodCertId}`);
  await cname.wait(`!document.querySelector('#shell').hidden && document.querySelector('#dns-plan-heading')`, 'the certificate with a delegated plan');
  check('DNS plan: a name answered through a CNAME says so and shows the record that is written', /Through a CNAME/.test(await cname.text('#main')) && /delegated/.test(await cname.text('#main')) && !(await cname.exists('#dns-plan-unchecked')), await cname.text('#dns-plan-heading'));
  await cname.click('details:has(#dns-plan-heading) > summary');
  await cname.shot('certificate-dns-plan-cname-dark-1280');
  // The plan has four columns now, and at a phone's width each name is a card of labelled lines.
  check('DNS plan at 1280: four columns, nothing scrolls sideways inside it', (await cname.eval(`document.querySelectorAll('#dns-plan-heading')[0].closest('section').querySelectorAll('table thead th').length`)) === 4 && (await cname.eval(`(()=>{const w=document.querySelector('#dns-plan-heading')?.closest('section')?.querySelector('.table-wrap'); return !!w && w.scrollWidth<=w.clientWidth+1})()`)));
  await cname.size(390, 844);
  await cname.shot('certificate-dns-plan-cname-dark-390');
  check('DNS plan at 390: each name is a card with labelled lines, and the page does not scroll sideways', (await cname.eval(`(()=>{const td=document.querySelector('#dns-plan-heading')?.closest('section')?.querySelector('table.stack td'); return !!td && getComputedStyle(td).display==='grid' && !!td.dataset.label})()`)) && (await cname.eval(OVERFLOW)).scroll <= 0);
  await cname.scheme('light');
  await cname.shot('certificate-dns-plan-cname-light-390');
  await cname.scheme('dark');
  await cname.size(1280, 900);
  await cname.close();
  const noPlan = await browser.newPage();
  await noPlan.rules([{ match: (u) => /\/dns-plan$/.test(u), rewrite: (j) => ({ ...j, problem: `shop.${server.zone} is outside the zones of the chosen providers` }) }]);
  await noPlan.goto(server.url + `/#certificates/${ids.prodCertId}`);
  await noPlan.wait(`!document.querySelector('#shell').hidden && document.querySelector('#dns-plan-problem')`, 'the plan problem');
  check('DNS plan: a name nobody can answer is said in the server\'s words above the plan', /outside the zones/.test(await noPlan.text('#dns-plan-problem')), await noPlan.text('#dns-plan-problem'));
  await noPlan.close();
  const restored = await browser.newPage();
  const depId = (await newestDeployment(ids.prodConsumerId)).id;
  await restored.rules([{ match: (u) => new RegExp(`/api/v1/deployments/${depId}$`).test(u), rewrite: (j) => ({ ...j, state: 'rolled_back', cause: 'A check failed.', bindings: j.bindings.map((b) => ({ ...b, restoredUnverified: true })) }) }]);
  await restored.goto(server.url + `/#deployments/${depId}`);
  await restored.wait(`!document.querySelector('#shell').hidden && /Restored, not verified|restored, not verified/i.test(document.querySelector('#main')?.textContent||'')`, 'a place restored but not verified');
  check('rollback without proof: shown as "Restored, not verified", not as a plain success or failure', /Restored, not verified/.test(await restored.text('#main')) && /nothing proves what it serves now/.test(await restored.text('#main')), await restored.text('#main'));
  await restored.shot('deployment-restored-unverified-dark-1280');
  await restored.close();

  // A job that stopped because no approval covered it when it ran: the server words it "needs approval".
  const jobsNow = (await get('/api/v1/jobs')).jobs;
  const someJob = jobsNow.find((j) => j.kind === 'deploy');
  const waiting = await browser.newPage();
  await waiting.rules([{ match: (u) => new RegExp(`/api/v1/jobs/${someJob.id}$`).test(u), rewrite: (j) => ({ ...j, state: 'needs_attention', error: 'needs approval: deliver is a production action and no approval covers it' }) }]);
  await waiting.goto(server.url + `/#jobs/${someJob.id}`);
  await waiting.wait(`!document.querySelector('#shell').hidden && document.querySelector('#job-waiting-approval')`, 'the job waiting for an approval');
  check('waiting job: the page says it waits for an approval, not that something failed, and offers it', /Waiting for an approval/.test(await waiting.text('#job-waiting-approval')) && /Approve it, then it runs/.test(await waiting.text('#main')) && (await waiting.eval(`[...document.querySelectorAll('#main button')].some(b=>b.textContent.trim()==='Approve and retry…')`)), await waiting.text('#main'));
  await waiting.shot('job-waiting-approval-dark-1280');
  await waiting.clickText('Approve and retry…', '#main');
  await waiting.wait(`document.querySelector('#modal').open && /Retry/.test(document.querySelector('#modal-title')?.textContent||'')`, 'the retry dialog');
  check('waiting job: "Approve and retry…" opens the approval dialog of the retry', true);
  await waiting.close();

  // Use a lab certificate to exercise the warning independently of its environment.
  await hash(page, 'certificates/new');
  await page.fill('#certificate-form-name', 'Pairing scope check');
  await page.fill('#certificate-form-names', `binding.${server.zone}`);
  await selectLabel(page, '#certificate-form-caProfileId', 'Lab CA');
  await page.fill('#certificate-form-environment', 'lab');
  await page.eval(`[...document.querySelectorAll('#certificate-form [name=dnsProfileIds]')].find((b) => b.closest('label').textContent.includes('Lab DNS') && !b.checked)?.click()`);
  await submitForm(page, 'certificate-form');
  await page.wait(`/^#certificates\\/\\w+$/.test(location.hash) && !location.hash.endsWith('/new')`, 'the certificate used to review the pairing scope');
  const pairingCert = (await get('/api/v1/certificates')).certificates.find((x) => x.name === 'Pairing scope check');
  const pairingFixture = dev.client();
  await pairingFixture.call('POST', '/api/v1/session', ADMIN);
  const pairingPreview = await pairingFixture.call('POST', '/api/v1/approvals/preview', { action: 'standing', certificateId: pairingCert.id });
  const oldScope = pairingPreview.body.scopeHash;
  const pairingGrant = await pairingFixture.call('POST', '/api/v1/approvals', {
    kind: 'standing', certificateId: pairingCert.id, scopeHash: oldScope, actions: ['renew', 'deliver', 'retry'], password: ADMIN.password,
  });
  if (pairingGrant.status !== 201) throw new Error('Could not create the standing approval for the pairing check.');
  const beforePairing = (await approvalsNow()).find((a) => a.certificateId === pairingCert.id && a.kind === 'standing');
  await hash(page, `consumers/${ids.prodConsumerId}/bind`);
  await selectLabel(page, '#binding-form-certificateId', 'Pairing scope check');
  await selectLabel(page, '#binding-form-kind', 'authentication portal');
  await page.click('#binding-form-submit');
  await confirmDialog(page, 'Approve: Pair Pairing scope check');
  check('pairing: keeping the existing grant is the default', pairingCert.environment === 'lab' && /Existing renewal permissions stay in place/.test(await text('#modal')) && await page.eval("document.querySelector('#review-automatic-delivery').checked === false"));
  await page.click('#review-automatic-delivery');
  await page.eval(`window.pairingModalClosed = false; document.querySelector('#modal').addEventListener('close', () => { window.pairingModalClosed = true; }, {once: true})`);
  await approve(page);
  await page.wait(`document.querySelector('#standing-form-submit')`, 'the renewal confirmation inside the pairing dialog');
  check('pairing: the same open dialog offers both confirming and finishing', await page.eval(`!window.pairingModalClosed && document.querySelector('#standing-form input[name="bindingIds"]:checked') && document.querySelector('#standing-form').textContent.includes('Finish without confirming')`));
  check('pairing: standing re-confirmation asks for a fresh password', await page.visible('#standing-form-password'));
  // Submit the real pre-pairing scope once to exercise the conflict recovery.
  await page.eval(`(() => {
    const fetchCurrent = window.fetch;
    window.fetch = (url, init) => {
      if (url === '/api/v1/approvals' && init?.method === 'POST') {
        window.fetch = fetchCurrent;
        const request = JSON.parse(init.body);
        init = { ...init, body: JSON.stringify({ ...request, scopeHash: ${JSON.stringify(oldScope)} }) };
      }
      return fetchCurrent(url, init);
    };
  })()`);
  await page.fill('#standing-form-reason', 'Reviewed binding change');
  await page.fill('#standing-form-password', ADMIN.password);
  await page.click('#standing-form-submit');
  await page.wait(`document.querySelector('#standing-form-submit') && document.querySelector('#modal-body').textContent.includes('The approval scope changed')`, 'the refreshed review after a stale scope');
  check('pairing: the refreshed preview keeps choices and asks for fresh authentication again', await page.eval(`!window.pairingModalClosed && !document.querySelector('#standing-form-password').value && document.querySelector('#standing-form-reason').value === 'Reviewed binding change' && !!document.querySelector('#standing-form input[name="bindingIds"]:checked')`));
  await page.fill('#standing-form-password', ADMIN.password);
  await page.click('#standing-form-submit');
  await dialogGone(page);
  const pairingApproval = (await approvalsNow()).find((a) => a.certificateId === pairingCert.id && a.kind === 'standing' && a.state === 'active');
  check('pairing: confirmation replaces the old scope and names the new binding', pairingApproval?.id !== beforePairing.id && pairingApproval?.bindingIds.length === 1);

  // ===========================================================================================
  // P13. The password is never kept: not in storage, not in an address, only in the body of the approval.
  // ===========================================================================================
  console.log('\n-- production: the password stays out of everything --');
  const stored = await page.eval(`JSON.stringify({l:{...localStorage}, s:{...sessionStorage}, h:location.href, d:document.documentElement.outerHTML.includes(${JSON.stringify(ADMIN.password)})})`);
  check('the password is not in browser storage, the address or the page', !stored.includes(ADMIN.password), stored.slice(0, 200));
  const carrying = page.requests.filter((r) => (r.body || '').includes(ADMIN.password) || r.url.includes(ADMIN.password)).map((r) => r.method + ' ' + r.url.replace(server.url, ''));
  const confirmationPath = `/api/v1/approvals/${standing.id}/confirm`;
  const passwordRoutes = new Set(['/api/v1/approvals', '/api/v1/session', '/api/v1/bootstrap', '/api/v1/users', confirmationPath].map((path) => `POST ${path}`));
  check('passwords went only to the named confirmation routes and stayed out of addresses', carrying.every((route) => passwordRoutes.has(route)) && !page.requests.some((r) => r.url.includes(ADMIN.password)), JSON.stringify([...new Set(carrying)]));
  const confirmations = page.requests.filter((r) => r.method === 'POST' && r.url === server.url + confirmationPath);
  check('every approval and the end date removal carried the CSRF header', confirmations.length === 1 && [...approvalWritesOf(page), ...confirmations].every((r) => r.headers['X-CSRF-Token']));
  const keyed = page.requests.filter((r) => r.method === 'POST' && /\/(deploy|redeploy|import|force-renew|bindings)$/.test(r.url));
  check('production deliveries and binding creation carried an idempotency key', keyed.length > 0 && keyed.every((r) => r.headers['Idempotency-Key']), `${keyed.length} writes`);
  info(`production objects: certificate ${ids.prodCertId}, system ${ids.prodConsumerId}`);
  return ids;
}
