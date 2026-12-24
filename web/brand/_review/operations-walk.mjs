// Review tool: the part "operations" of check.mjs. What an operator meets after the set-up: the age of the backup,
// alerts and jobs in words, notifications, DNS registrations, a connection that signs in with a certificate
// (Microsoft Entra), an update of VERNIMP and a server that was restored from a backup.
import * as fixes from './fixes-walk.mjs';

/** @param {object} c everything check.mjs hands over (see walkContext there), with one delivered certificate (lab-seed.mjs) */
export async function operationsWalk(c) {
  const { browser, page, server, dev, api, get, must, check, hash, enter, signIn, selectLabel, confirmDialog, submitDialog, dialogGone, ADMIN, wait, screenVariants, fixture, certificateId, consumerId } = c;
  const backupPolicy = await get('/api/v1/policy');
  const restoredLimit = await api.call('PUT', '/api/v1/policy', { ...backupPolicy, backupMaxAgeDays: 7 });
  check('backup: restore the default age limit for the stale fixture', restoredLimit.status === 204);
  await hash(page, 'settings/backup');
  await fixture('backup-stale');
  await page.eval('Vernimp.app.reload()');
  const oldBackup = await get('/api/v1/backup-status');
  await page.wait(`document.querySelector('#main')?.textContent.includes(${JSON.stringify(oldBackup.lastBackup.name)})`, 'the recorded backup to appear');
  check('backup: recorded date, archive name and audit head match API', (await page.text('#main')).includes(oldBackup.lastBackup.chainHead.hash) && oldBackup.ageSeconds >= 7 * 86400);
  await wait(async () => (await get('/api/v1/alerts')).alerts.some((a) => a.condition === 'backup_stale' && a.state === 'open'), 'the stale backup alert');
  await hash(page, 'alerts');
  check('backup: stale warning links to Backup', await page.exists('[data-alert=backup_stale] a[href="#settings/backup"]'));
  await fixture('backup');
  await wait(async () => !(await get('/api/v1/alerts')).alerts.some((a) => a.condition === 'backup_stale' && a.state === 'open'), 'the backup alert to close');
  check('backup: a fresh verified backup clears the warning', (await get('/api/v1/backup-status')).ageSeconds < 10);

  // The hosts of the restored server are the ones that this server had.
  for (const state of ['pending', 'active', 'silent', 'production']) await fixture('host-' + state);
  await fixes.wordingChecks(c);
  await fixes.alertJobChecks(c);
  await fixes.dnsPlanThrottleChecks(c, { certificateId });
  await hash(page, 'settings/notifications');
  check('notifications: empty state explains relative links and how to set public_url', /No channels yet/.test(await page.text('#main')) && /messages contain relative links/.test(await page.text('#main')) && await page.exists('#main .notice a[href="#settings/server/console?setting=public_url"]') && (await get('/api/v1/notification-channels')).channels.length === 0);
  await page.click('[data-action=edit-notification]');
  await selectLabel(page, '#notification-channel-form-kind', 'Teams');
  check('notifications: Teams shows a write-only Workflows URL and the migration hint', await page.eval(`document.querySelector('#notification-channel-form-teams_url').type === 'password'`) && /retired Office 365 connector/.test(await page.text('#modal')));
  await selectLabel(page, '#notification-channel-form-kind', 'Syslog');
  check('notifications: syslog defaults to TLS', await page.eval(`document.querySelector('#notification-channel-form-syslog_transport').value === 'tls'`) && !(await page.visible('#notification-channel-form-syslog_plaintext_ack')));
  await selectLabel(page, '#notification-channel-form-syslog_transport', 'TCP');
  check('notifications: plain syslog exposes its acknowledgement', await page.visible('#notification-channel-form-syslog_plaintext_ack'));
  await selectLabel(page, '#notification-channel-form-kind', 'webhook');
  await page.fill('#notification-channel-form-name', 'Console test webhook');
  check('notifications: catalogue marks the webhook address write-only', await page.eval(`document.querySelector('#notification-channel-form-webhook_url').type==='password'`));
  // URL is a loopback target. The base production notification transport must refuse it.
  await page.fill('#notification-channel-form-webhook_url', server.url + '/unused-notification');
  await page.click('#notification-channel-form-submit');
  await dialogGone(page);
  const channel = (await get('/api/v1/notification-channels')).channels.find((c) => c.name === 'Console test webhook');
  const rulesNow = (await get('/api/v1/notification-rules')).rules;
  check('notifications: channel is stored without its URL and the server seeded two default rules', !!channel?.secret_set?.url && !JSON.stringify(channel).includes('/unused-notification') && rulesNow.filter((r) => r.channel_ids.includes(channel.id)).length === 2);
  await page.click('[data-action=edit-notification-rule][data-id=""]');
  await page.fill('#notification-rule-form-name', 'Expiry planning');
  await selectLabel(page, '#notification-rule-form-delivery', 'Expiry digest');
  await page.fill('#notification-rule-form-expiry_days', '45');
  await page.click('#notification-rule-form-submit');
  await dialogGone(page);
  const digestRule = (await get('/api/v1/notification-rules')).rules.find((r) => r.name === 'Expiry planning');
  check('notifications: an expiry digest saves its daily schedule and horizon', digestRule?.schedule.frequency === 'daily' && digestRule?.expiry_days === 45);
  await fixes.notificationWording(c);
  await page.wait(`document.querySelector('[data-action="test-notification"][data-id="${channel.id}"]')`, 'the test message button');
  await page.click(`[data-action=test-notification][data-id="${channel.id}"]`);
  await submitDialog(page);
  await page.wait(`document.querySelector('.approval-result')`, 'the test message result');
  check('notifications: delivery failure is explained and the outbox records its cause', /test was not accepted/i.test(await page.text('#modal')) && (await get('/api/v1/notification-outbox')).messages.some((m) => m.channel_id === channel.id && m.event === 'test' && !!m.result?.cause));
  await fixes.notificationStepWords(c);
  await screenVariants(page, 'dialog-notification-test');
  await page.click('#action-cancel');
  await fixture('dns-providers');
  await hash(page, 'settings/dns/new');
  await page.fill('#dns-form-provider', 'acme-dns');
  check('DNS registrations: password is masked and adding a row adds a complete separate group', await page.eval(`document.querySelector('[data-account-part=password]').type==='password'`));
  await page.click('[data-add-account]');
  check('DNS registrations: two accounts can be entered', await page.eval(`document.querySelectorAll('[data-account-row]').length===2`));
  await screenVariants(page, 'form-dns-acme-dns');
  await fixes.acmeDnsPasswordChecks(c);

  // The Entra stand-in lets the deployer's own guard reach loopback from here on, so it runs after every
  // check that a production object is refused there.
  await fixes.entraWalk(c);
  await fixes.updateWalk(c);

  // Cookies are shared by ports on the same hostname. Run the restore walk after
  // the main console's other checks and sign back in to the main origin after it.
  // An inspection that no agent picks up waits in the backup, so the review has a job to name.
  const waiting = (await get('/api/v1/hosts')).hosts.find((h) => h.state === 'active');
  await must('POST', `/api/v1/hosts/${waiting.id}/inspect`);
  const { url: restoredUrl } = await fixture('restore-quarantine');
  const restoredApi = dev.client(restoredUrl);
  const restored = await browser.newPage();
  await restored.goto(restoredUrl + '/');
  await restored.wait(`document.querySelector('#sign-in-form')`, 'the restored instance to require fresh sign-in');
  await signIn(restored, ADMIN);
  const restoreLogin = await restoredApi.call('POST', '/api/v1/session', ADMIN);
  check('restore: fresh sign-in accepted by the restored instance', restoreLogin.status === 200);
  await restored.wait(`document.querySelector('#restore-banner')`, 'the global restore banner');
  await hash(restored, 'settings/backup');
  check('restore: review says MCP was turned off and restored tokens revoked', /turned MCP off and revoked every token/.test(await restored.text('#restore-review')));
  check('restore: inventory has certificate versions, pairings, paused deliveries and uncontacted connections', /Certificates and versions/.test(await restored.text('#restore-review')) && /Lab wildcard/.test(await restored.text('#restore-review')) && /Paused deliveries/.test(await restored.text('#restore-review')) && /Lab firewall/.test(await restored.text('#restore-review')));
  const restoredHosts = await fixes.restoreWalk(c, restored, restoredApi);
  const cannotStart = await restoredApi.call('POST', `/api/v1/certificates/${certificateId}/force-renew`, {});
  check('restore: the server refuses work in quarantine', cannotStart.status === 409 && /restored/.test(cannotStart.body?.error || ''));
  await screenVariants(restored, 'settings-backup-restore');
  await restored.click('[data-action=acknowledge-restore]');
  await confirmDialog(restored, 'Acknowledge the restore');
  check('restore: acknowledgement starts unchecked and cannot be submitted', await restored.eval(`!document.querySelector('#acknowledge').checked && document.querySelector('#action-submit').disabled`));
  await screenVariants(restored, 'dialog-restore-acknowledgement');
  await restored.click('#acknowledge');
  await submitDialog(restored);
  await dialogGone(restored);
  await restored.wait(`!document.querySelector('#restore-banner')`, 'the quarantine banner to clear');
  const pausedAfter = await restoredApi.call('GET', `/api/v1/consumers/${consumerId}`);
  check('restore: acknowledgement cleared quarantine without resuming systems', pausedAfter.body?.paused === true && /Quarantine was acknowledged/.test(await restored.text('#restore-review')));
  await fixes.reinstateWalk(c, restored, restoredApi, restoredHosts.suspended);
  await restored.close();
  await enter(page);
  await signIn(page, ADMIN);
}
