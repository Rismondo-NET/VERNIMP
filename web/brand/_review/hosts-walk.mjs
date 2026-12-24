// Review tool: the part "hosts" of check.mjs. Computers with the agent: enrolment, the comparison of the key,
// confirmation, removal, and the page of a production computer.
import * as fixes from './fixes-walk.mjs';
import { agentAction } from './system-page.mjs';

async function hostEnrolment({ page, check, hash, dialogGone, screenVariants }) {
  await hash(page, 'agents');
  await page.click('[data-action=agent-downloads]');
  // This build has no agent. The path with one is in agent-setup.test.mjs.
  check('agent setup: a build without an agent says so and offers no download', /no agent for Windows|names no address/.test(await page.text('#modal')) && !(await page.exists('#modal a[download]')));
  await screenVariants(page, 'dialog-agent-downloads');
  await page.click('#setup-more details:last-child > summary');
  await page.click('#modal [data-action=add-host]');
  await screenVariants(page, 'dialog-add-host');
  await page.fill('#host-enrollment-hostname', 'manual.example.test');
  await page.fill('#host-enrollment-address', '127.0.0.7');
  await page.fill('#host-enrollment-environment', 'lab');
  await page.click('#host-enrollment-submit');
  await page.wait(`document.querySelector('#enrollment-code')?.textContent.length===43`, 'the one-time enrollment code');
  const code = await page.text('#enrollment-code');
  check('host enrollment: code is displayed once with copy and expiry, and the dialog waits for the computer', /cannot be shown again/.test(await page.text('#modal')) && /Expires in .* minutes/.test(await page.text('#enrollment-expiry')) && await page.exists('#copy-enrollment') && /Waiting for the computer/.test(await page.text('#setup-status')));
  await page.key('Escape', 27);
  await dialogGone(page);
  check('host enrollment: closing removes the code and it never enters a URL or browser storage', !(await page.exists('#enrollment-code')) && !page.requests.some((r) => r.url.includes(code)) && await page.eval(`!JSON.stringify({...localStorage,...sessionStorage}).includes(${JSON.stringify(code)})`));
}

/** @param {object} c everything check.mjs hands over (see walkContext there) */
export async function hostsWalk(c) {
  const { page, get, check, hash, confirmDialog, submitDialog, dialogGone, screenVariants, fixture } = c;
  await hostEnrolment(c);
  await fixture('host-pending');
  await fixture('host-active');
  await fixture('host-silent');
  await hash(page, 'agents');
  const pending = (await get('/api/v1/hosts')).hosts.find((h) => h.state === 'pending');
  check('hosts: server-backed pending, active and silent states are shown', !!pending && /New computer/.test(await page.text('#main')) && /Silent/.test(await page.text('#main')), await page.text('#main'));
  await hash(page, 'hosts');
  // "Next" in the row opens the page of the computer. The comparison is started there.
  await page.click(`.systems a.next[href="#systems/${pending.id}"]`);
  await page.wait("document.querySelector('.answer-next .primary')", 'the page of the computer');
  await page.click('.answer-next .primary');
  await page.wait("document.querySelector('#review-fingerprint')", 'the comparison to open');
  check('host review: not prefilled, and cannot confirm without matching the observed key', await page.eval(`document.querySelector('#review-fingerprint').value==='' && document.querySelector('#host-confirm').disabled`));
  await page.fill('#review-fingerprint', '0'.repeat(64));
  check('host review: mismatch is explained and no confirmation request was sent', /Do not confirm/.test(await page.text('#host-match')) && await page.eval(`document.querySelector('#host-confirm').disabled`) && !page.requests.some((r) => r.url.endsWith(`/hosts/${pending.id}/confirm`)));
  await screenVariants(page, 'dialog-review-host');
  await page.fill('#review-fingerprint', pending.fingerprint);
  await page.click('#host-confirm');
  await dialogGone(page);
  const confirmed = (await get('/api/v1/hosts')).hosts.find((h) => h.id === pending.id);
  check('host review: a matching fingerprint activates the host and creates its connection', confirmed.state === 'active' && !!confirmed.connection_profile_id);
  await agentAction(page, 'revoke-host');
  await confirmDialog(page, 'Remove');
  await submitDialog(page);
  check('host revoke: a missing name does not revoke', (await page.text('#approval-confirm-error')).includes(pending.hostname) && (await get('/api/v1/hosts')).hosts.find((h) => h.id === pending.id).state === 'active');
  await page.fill('#approval-confirm', pending.hostname);
  await submitDialog(page);
  await page.wait("document.querySelector('.approval-result [role=status]')?.textContent.includes('Computer removed')", 'host removal result');
  await page.click('#action-cancel');
  await dialogGone(page);
  check('host revoke: typing the host name revokes its identity', (await get('/api/v1/hosts')).hosts.find((h) => h.id === pending.id).state === 'revoked');
  await fixes.hostWalk(c);
}
