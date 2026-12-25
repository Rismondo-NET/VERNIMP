// Review tool: the part "production" of check.mjs. The production half of the console (approvals-walk.mjs), the
// approval links that the MCP server hands out, and a renewal that is due without an approval that covers it.
import { productionWalk } from './approvals-walk.mjs';
import * as fixes from './fixes-walk.mjs';

/** @param {object} c everything check.mjs hands over (see walkContext there). Returns the production objects. */
export async function productionPart(c) {
  const { browser, page, server, dev, api, get, check, hash, enter, confirmDialog, approve, dialogGone, ADMIN, wait, screenVariants, fixture } = c;
  const mcpRefusalLink = async (name, args, action) => {
    const settings = '/api/v1/settings/mcp';
    const tokens = '/api/v1/mcp/tokens';
    const setEnabled = async (enabled) => {
      const r = await api.call('PUT', settings, { enabled, ownPassword: ADMIN.password });
      if (r.status !== 200) throw new Error(`MCP setting answered ${r.status}`);
    };
    await setEnabled(true);
    let tokenId;
    try {
      const minted = await api.call('POST', tokens, { name: 'Approval review client', scopes: ['certificates:renew', 'delivery:deliver', 'work:retry'], ownPassword: ADMIN.password });
      if (minted.status !== 201) throw new Error(`MCP token creation answered ${minted.status}`);
      tokenId = minted.body.id;
      const reply = await dev.client().call('POST', '/mcp', {
        jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args },
      }, { Authorization: 'Bearer ' + minted.body.token });
      const result = reply.body?.result;
      const refusal = result?.structuredContent;
      if (reply.status !== 200 || !result?.isError || refusal?.code !== 'approval_required' || !refusal.approvalUrl) {
        throw new Error(`MCP ${name} expected approval_required, got status ${reply.status}, code ${refusal?.code}`);
      }
      const link = new URL(refusal.approvalUrl);
      const query = new URLSearchParams(link.hash.split('?')[1]);
      if (link.origin !== server.url || !link.hash.startsWith('#settings/mcp?') || query.get('approval') !== action) {
        throw new Error(`MCP ${name} returned the wrong approval destination`);
      }
      return link.hash.slice(1);
    } finally {
      try {
        if (tokenId && (await api.call('DELETE', `${tokens}/${tokenId}`)).status !== 204) {
          throw new Error('MCP test credential revocation failed');
        }
      } finally {
        await setEnabled(false);
      }
    }
  };

  // =========================================================================================
  // 7b. Production: approvals, standing approvals, DNS providers from the catalogue, pins.
  // =========================================================================================
  const reviewMCPLink = async (p, link, description, object) => {
    await hash(p, link);
    await p.click('[data-action=review-mcp-approval]');
    await confirmDialog(p, 'MCP request');
    check(`MCP approval: ${description} link shows the server’s object and one-hour expiry`,
      (await p.text('#modal-body')).includes(object) &&
      /one hour|1 hour/i.test(await p.text('#modal-body')) && ((await p.exists('#approval-password')) || /Confirmed with/.test(await p.text('#modal-body'))));
    await p.click('#action-cancel');
  };
  const production = await productionWalk({
    ...c,
    async reviewParkedDelivery(jobId) {
      const retryLink = await mcpRefusalLink('retry_job', { id: jobId }, 'retry');
      const p = await browser.newPage();
      await enter(p);
      await reviewMCPLink(p, retryLink, 'retry_job', 'Production firewall');
      await p.close();
    },
  });

  console.log('\n-- MCP approval --');
  const approvalPage = await browser.newPage();
  await approvalPage.goto(server.url + '/');
  await approvalPage.wait(`!document.querySelector('#shell').hidden`, 'the shell for MCP approval');
  await reviewMCPLink(approvalPage, await mcpRefusalLink('deliver', {
    certificateId: production.prodCertId, consumerId: production.prodConsumerId,
  }, 'deliver'), 'deliver', 'Production firewall');
  const grantQuestion = { action: 'force_renew', certificateId: production.prodCertId };
  const preview = (await api.call('POST', '/api/v1/approvals/preview', { ...grantQuestion, mcpPreview: true })).body;
  const grantLink = new URLSearchParams({ approval: grantQuestion.action, certificateId: grantQuestion.certificateId });
  for (const ref of preview.named) grantLink.append('object', `${ref.type}:${ref.id}`);
  const wrongScope = new URLSearchParams(grantLink);
  wrongScope.set('object', 'certificate:different');
  await hash(approvalPage, 'settings/mcp?' + wrongScope);
  await approvalPage.click('[data-action=review-mcp-approval]');
  await approvalPage.wait(`document.querySelector('#modal-body').textContent.includes('scope changed')`, 'changed MCP approval scope');
  check('MCP approval: a link with different object IDs cannot grant approval', await approvalPage.eval(`document.querySelector('#action-submit').disabled`));
  await approvalPage.click('#action-cancel');
  await hash(approvalPage, 'settings/mcp?' + grantLink);
  await approvalPage.click('[data-action=review-mcp-approval]');
  await confirmDialog(approvalPage, 'MCP request');
  check('MCP approval: the dialog shows the server’s object name and an hour of validity',
    !(await approvalPage.exists('#approval-confirm')) &&
    /one hour|1 hour/i.test(await approvalPage.text('#modal-body')));
  const beforeGrants = new Set((await get('/api/v1/approvals')).approvals.map((a) => a.id));
  const jobsForGrant = async () => (await get('/api/v1/jobs')).jobs.filter((j) => j.subjectId === production.prodCertId).length;
  const beforeGrantJobs = await jobsForGrant();
  await approve(approvalPage);
  await dialogGone(approvalPage, 'the MCP approval to be granted');
  const grant = (await get('/api/v1/approvals')).approvals.find((a) => !beforeGrants.has(a.id) && a.action === grantQuestion.action);
  check('MCP approval: granting leaves one unused single-use approval and starts no job',
    grant?.kind === 'single_use' && grant.state === 'active' && !grant.usedAt && grant.objects.length === 1 &&
    grant.objects[0].id === production.prodCertId && Date.parse(grant.expiresAt) - Date.parse(grant.createdAt) === 3600000 &&
    await jobsForGrant() === beforeGrantJobs);
  if (grant) {
    await hash(approvalPage, 'approvals');
    check('MCP approval: the Approvals page lists the unused grant and offers revocation',
      await approvalPage.eval(`document.querySelector('[data-action="revoke-approval"][data-id="${grant.id}"]')?.closest('tr')?.textContent.includes('Not used yet')`));
    await api.call('POST', `/api/v1/approvals/${grant.id}/revoke`, { typedName: grant.revokeName });
  }
  await approvalPage.close();

  // =========================================================================================
  // A renewal that is due, with and without an approval that covers it.
  // =========================================================================================
  console.log('\n-- production: renewal due --');
  await hash(page, 'certificates/new');
  check('renewal: automatic CA timing is the default and no override appears', !(await page.visible('#certificate-form-renewBeforeDays')) && (await page.eval(`document.querySelector('#certificate-form-renewalMode').value`)) === 'auto');
  check('renewal: the first certificate was created without renewBeforeDays', page.requests.some((r) => r.method === 'POST' && r.url.endsWith('/api/v1/certificates') && JSON.parse(r.body || '{}').name === 'Production shop' && !('renewBeforeDays' in JSON.parse(r.body))));
  await fixture('renewal-window', { certificate: production.prodCertId });
  const productionCert = `/api/v1/certificates/${production.prodCertId}`;
  await wait(async () => (await get(productionCert)).renewalSource === 'ari' && (await get('/api/v1/alerts')).alerts.some((a) => a.certificateId === production.prodCertId && a.condition === 'approval_due' && a.state === 'open'), 'the production ARI window and approval notice');
  const renewal = await get(productionCert);
  await hash(page, `certificates/${production.prodCertId}`);
  check('renewal: certificate shows the time selected by the server and the CA window', !!renewal.renewalWindow && await page.eval(`!![...document.querySelectorAll('time')].find(e=>e.dateTime===${JSON.stringify(renewal.renewalStartsAt)})`) && /CA recommended this window/.test(await page.text('#main')));
  await hash(page, 'overview');
  const dueRow = `[data-action=standing-approval][data-id="${production.prodCertId}"]`;
  check('renewal: overview names the uncovered renewal and offers one approval action',
    /Production shop waits for an approval/.test(await page.text('.work-rows')) &&
    await page.eval(`document.querySelectorAll('${dueRow}').length === 1`));
  await fixes.overviewApprovalChecks(c, { prodCertId: production.prodCertId, renewal, row: dueRow });
  await screenVariants(page, 'overview-renewal-approval-due');
  await fixes.coveredAndSupersededChecks(c, { prodCertId: production.prodCertId, row: dueRow });
  // The walk ordered this certificate four times in a few minutes, which holds up an unattended order (checked
  // below). A renewal that is due months later would not see those orders.
  await fixture('orders-aged', { certificate: production.prodCertId });
  await fixture('renewal-due', { certificate: production.prodCertId });
  await wait(async () => (await get('/api/v1/jobs')).jobs.some((j) => j.approvalQuestion?.action === 'standing' && j.approvalQuestion.certificateId === production.prodCertId), 'the unapproved renewal to park');
  const parkedRenewal = (await get('/api/v1/jobs')).jobs.find((j) => j.approvalQuestion?.action === 'standing' && j.approvalQuestion.certificateId === production.prodCertId);
  await reviewMCPLink(page, await mcpRefusalLink('retry_job', { id: parkedRenewal.id }, 'renew'), 'parked renewal', 'Production shop');
  await hash(page, `jobs/${parkedRenewal.id}`);
  await page.click('[data-action=retry-job]');
  await page.wait(`document.querySelector('#standing-form')`, 'the standing approval preview');
  check('renewal: parked job opens the standing approval and private-key scope from the preview', /Production shop/.test(await page.text('#modal-title')) && /Receives the private key/.test(await page.text('#modal')));
  await fixes.standingCoverageChecks(c);
  await screenVariants(page, 'dialog-renewal-approval');
  await page.key('Escape', 27);
  await dialogGone(page);
  await fixture('orders-recent', { certificate: production.prodCertId });
  const heldAlerts = async () => (await get('/api/v1/alerts')).alerts.filter((a) => a.condition === 'clock_offset' && a.state === 'open');
  await wait(async () => (await get(productionCert)).renewalProblem === 'clock_offset' && (await heldAlerts()).length === 1, 'the renewal to be held for the orders for these names');
  await hash(page, `certificates/${production.prodCertId}`);
  check('renewal: when the server holds it, the certificate page says that unattended renewal is paused', /Unattended renewal of this certificate is paused/.test(await page.text('#renewal-plan-note')), await page.text('#main'));
  await hash(page, 'alerts');
  const heldAlert = await page.text('[data-alert=clock_offset]');
  check('renewal: the alert says why it is held and what can be done, without codes', /ordered four times in the last seven days/.test(heldAlert) && /Renewal paused after recent orders/.test(heldAlert) && /or a renewal is forced/.test(heldAlert) && /choose Renew now/.test(heldAlert) && !/clock/i.test(heldAlert) && !/undefined|null|order_limit/.test(heldAlert), heldAlert);
  await screenVariants(page, 'alerts-renewal-held');
  await fixture('orders-aged', { certificate: production.prodCertId });
  await wait(async () => (await heldAlerts()).length === 0, 'the hold to be over');
  return production;
}
