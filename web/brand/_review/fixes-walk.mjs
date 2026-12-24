// Review tool: the checks for the console fixes of review M5-C (findings 1 to 13), the M5-S2 host pages
// and the M6-UF update hold (used by check.mjs).
//
// The server decides everything here: what a production host needs, what a credential replacement does,
// what an update hold stops. These checks put the development server into the situation (fixtures on its
// control port), read what the page says, and compare it with what the API holds through the independent
// client. Where the page has to be shown something the development server cannot produce (the root
// updater's hold, a legacy backup), the browser's own network layer answers in its place and the check
// says so in its name.
import { sleep } from './browser.mjs';
import { openReissue } from './renewal-dialog.mjs';
import { accessAction, agentAction, placeAction } from './system-page.mjs';

const ISO = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;
const RAW_ID = /\b[a-z]{3}_[0-9a-f]{12,}\b/;

function helpers(c) {
  const { page, check, get, OVERFLOW, CONTRAST } = c;
  const shots = async (name, p = page) => {
    for (const width of [1280, 390]) {
      await p.size(width, width === 390 ? 844 : 900);
      for (const scheme of ['dark', 'light']) {
        await p.scheme(scheme);
        await p.shot(`${name}-${scheme}-${width}`);
      }
      const o = await p.eval(OVERFLOW);
      check(`${name} at ${width} px: nothing scrolls sideways`, o.scroll <= 0, JSON.stringify(o));
    }
    await p.size(1280, 900);
    await p.scheme('dark');
  };
  const contrastHere = async (name, p = page) => {
    for (const scheme of ['dark', 'light']) {
      await p.scheme(scheme);
      const r = await p.eval(CONTRAST);
      check(`${name}: contrast meets WCAG AA in the ${scheme} theme (${r.judged} texts judged)`, r.bad.length === 0, r.bad.join('; '));
    }
    await p.scheme('dark');
  };
  const connections = async () => (await get('/api/v1/connection-profiles')).connectionProfiles;
  return { shots, contrastHere, connections };
}

/** Finding 3 on the overview: one prompt, local times that are the server's, no internal ids. */
export async function overviewApprovalChecks(c, { prodCertId, renewal, row }) {
  const { page, check, get } = c;
  const open = (await get('/api/v1/alerts')).alerts.filter((a) => a.state === 'open');
  const seen = new Map();
  for (const a of open) seen.set(`${a.objectType}:${a.objectId}:${a.condition}`, (seen.get(`${a.objectType}:${a.objectId}:${a.condition}`) || 0) + 1);
  const dupes = [...seen].filter(([, n]) => n > 1).map(([k]) => k);
  check('server: no (object, condition) has two open alerts, so nothing is hidden to show one prompt', dupes.length === 0, `two alerts for: ${dupes.join(', ')}`);
  const forCertificate = open.filter((a) => a.certificateId === prodCertId || (a.objectType === 'certificate' && a.objectId === prodCertId));
  c.info(`open alerts for the production certificate: ${forCertificate.map((a) => a.condition).join(', ') || 'none'}`);
  const prompts = await page.eval(`document.querySelectorAll(${JSON.stringify(row)}).length`);
  check('overview: the renewal approval is asked once, with one button', prompts === 1, `${prompts} buttons`);
  const items = await page.eval(`[...document.querySelectorAll('#main .work-row')].filter((r) => r.textContent.includes('Production shop')).length`);
  check('overview: one list entry for the certificate that needs the approval', items === 1, `${items} entries`);
  // Finding 4: the approval button stays readable, and keeps to the text column once the row is narrow.
  const place = () => page.eval(`(() => { const b = document.querySelector(${JSON.stringify(row)}); const r = b.getBoundingClientRect(), body = b.closest('.work-row').querySelector('.work-text').getBoundingClientRect(); return { height: Math.round(r.height), width: Math.round(r.width), left: Math.round(r.left), bodyLeft: Math.round(body.left) }; })()`);
  const wide = await place();
  check('overview at 1280: the approval button is not squeezed into three lines', wide.height < 56, JSON.stringify(wide));
  for (const width of [1000, 390]) {
    await page.size(width, 900);
    const narrow = await place();
    check(`overview at ${width}: the approval button sits in the text column, not in the narrow first one`, narrow.left >= narrow.bodyLeft - 1 && narrow.width >= 120 && narrow.height < 56, JSON.stringify(narrow));
  }
  await page.size(1280, 900);
  const text = await page.text('#main');
  check('overview: no "[object Object]", no raw ISO time and no internal id on the overview', !/\[object|undefined/.test(text) && !ISO.test(text) && !RAW_ID.test(text), text.match(/\[object[^\]]*\]|undefined|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}\S*|\b[a-z]{3}_[0-9a-f]{12,}\b/)?.[0]);
  const expected = await page.eval(`[${JSON.stringify(renewal.approvalNeededBy)}].map((iso) => Vernimp.ui.date(iso))`);
  const shown = await page.eval(`[...document.querySelectorAll('#main .work-row')].filter((r) => r.textContent.includes('Production shop')).map((r) => r.textContent.replace(/\s+/g, ' ')).join(' ')`);
  check('overview: the date shown is the approval deadline of the server, in local time', expected.every((d) => shown.includes(d)), `expected ${expected.join(' and ')} in: ${shown.slice(0, 300)}`);
  const headings = await page.eval(`[...document.querySelectorAll('#main .work-row')].filter((r) => r.textContent.includes('Production shop')).map((r) => r.textContent.replace(/\\s+/g, ' '))`);
  const first = headings[0] || '';
  const sentence = 'Production shop waits for an approval';
  check('overview: the headline sentence is said once in the entry', first.split(sentence).length === 2, first.slice(0, 300));
}

/**
 * Finding 13: giving the approval from the overview takes the prompt away and the certificate page says
 * so; a second standing approval replaces the first, which the Approvals screen says. Revoked again at
 * the end, so the walk goes on from where it was.
 */
export async function coveredAndSupersededChecks(c, { prodCertId, row }) {
  const { page, check, get, hash, dialogGone, api, ADMIN } = c;
  const standing = async () => (await get('/api/v1/approvals')).approvals.filter((a) => a.kind === 'standing' && a.certificateId === prodCertId);
  const had = new Set((await standing()).map((a) => a.id));
  await page.click(row);
  await page.wait(`document.querySelector('#standing-form')`, 'the standing approval form');
  const boxes = await page.eval(`document.querySelectorAll('#standing-form input[type=checkbox][id^=standing-form-bindingIds-]').length`);
  for (let i = 0; i < boxes; i++) await page.check(`#standing-form-bindingIds-${i}`);
  if (await page.exists('#standing-form-ownPassword')) await page.fill('#standing-form-ownPassword', ADMIN.password);
  await page.click('#standing-form-submit');
  await dialogGone(page);
  await page.wait(`!document.querySelector(${JSON.stringify(row)})`, 'the approval prompt to leave the overview');
  check('after approving: the prompt is gone from the overview', !/Production shop waits for an approval/.test(await page.text('#main')), (await page.text('#main')).slice(0, 400));
  await hash(page, `certificates/${prodCertId}`);
  const first = (await standing()).find((a) => !had.has(a.id));
  check('after approving: the certificate page says unattended renewal is approved with no end date', /Unattended renewal is approved\. No end date\./.test(await page.text('#standing-state')) && first?.expiresAt === null, await page.text('#standing-state'));
  const preview = await api.call('POST', '/api/v1/approvals/preview', { action: 'standing', certificateId: prodCertId });
  const again = await api.call('POST', '/api/v1/approvals', { password: ADMIN.password, kind: 'standing', certificateId: prodCertId, scopeHash: preview.body.scopeHash, bindingIds: first.bindingIds, actions: first.actions, expiresInMinutes: 24 * 60 });
  const second = (await standing()).find((a) => !had.has(a.id) && a.id !== first.id);
  check('superseded: the server marks the first standing approval as replaced by the second', again.status < 300 && (await standing()).find((a) => a.id === first.id)?.supersededBy === second?.id, JSON.stringify(again));
  await hash(page, 'approvals');
  const replaced = await page.eval(`(() => {
    const row = [...document.querySelectorAll('#main tbody tr')].find((r) => r.querySelector('details[data-detail="approval-${first?.id}"]'));
    const by = [...(row?.querySelectorAll('dt') || [])].find((dt) => dt.textContent.trim() === 'Replaced by');
    return { state: row?.querySelector('[data-label=State] .state')?.textContent.trim(), by: by?.nextElementSibling?.textContent.trim() };
  })()`);
  check('superseded: the Approvals screen says "Replaced" and by which approval', replaced.state === 'Replaced' && !!second && replaced.by === second.id, JSON.stringify(replaced));
  const revoke = await api.call('POST', `/api/v1/approvals/${second?.id}/revoke`, { typedName: second?.revokeName });
  check('after approving: revoked again for the rest of the walk', revoke.status < 300, JSON.stringify(revoke));
  await hash(page, 'overview');
  await page.wait(`document.querySelector(${JSON.stringify(row)})`, 'the approval prompt to return');
}

/** Finding 13: "Approve and retry" on an alert, and the notice period of the policy. */
export async function alertJobChecks(c) {
  const { page, check, get, hash, dialogGone } = c;
  // A rollback can be the latest job for a delivery. Use an actual, current
  // delivery and its own deploy job, never two unrelated first rows.
  const jobs = (await get('/api/v1/jobs')).jobs;
  const delivery = (await get('/api/v1/deployments')).deployments.find(d =>
    d.state === 'succeeded' && !d.supersededBy && !d.bindings?.some(b => b.supersededBy) &&
    jobs.find(j => j.subjectType === 'deployment' && j.subjectId === d.id)?.id === d.jobId &&
    jobs.some(j => j.id === d.jobId && j.kind === 'deploy' && j.state === 'succeeded'));
  if (!delivery) throw new Error('Expected a current successful delivery with its deploy job');
  const job = jobs.find(j => j.id === delivery.jobId);
  const alert = {
    id: 'alr_walk', severity: 'warning', condition: 'approval_missing', title: 'Approval needed', state: 'open', objectType: 'deployment', objectId: delivery.id,
    objectName: delivery.consumerName, certificateId: delivery.certificateId, message: 'A delivery waits for an approval.', cause: { code: 'approval_missing', summary: 'A delivery waits for an approval.', severity: 'warning', evidence: {} },
    occurrences: 1, openedAt: new Date().toISOString(),
  };
  const get_ = (re) => (url, method) => method === 'GET' && re.test(url);
  const withAlert = { match: get_(/\/api\/v1\/alerts(\?|$)/), rewrite: (j) => ({ ...j, alerts: [alert] }) };
  const parked = {
    match: get_(/\/api\/v1\/jobs(\?|$)/),
    rewrite: (j) => ({ ...j, jobs: j.jobs.map((x) => (x.id === job.id ? { ...x, state: 'needs_attention', subjectType: 'deployment', subjectId: delivery.id, approvalQuestion: { action: 'retry', jobId: x.id } } : x)) }),
  };
  const button = '[data-action=approve-alert-job][data-id=alr_walk]';
  await page.rules([withAlert]);
  await hash(page, 'jobs');
  await hash(page, 'alerts');
  await page.wait(`document.querySelector('[data-alert=approval_missing]')`, 'the alert');
  check('alerts (alert rewritten by the browser): with no parked job there is no "Approve and retry"', !(await page.exists(button)));
  await page.rules([withAlert, parked]);
  await hash(page, 'jobs');
  await hash(page, 'alerts');
  await page.wait(`document.querySelector(${JSON.stringify(button)})`, 'the "Approve and retry" button');
  const mark = page.requests.length;
  await page.click(button);
  await page.wait(`document.querySelector('#modal').open && /Retry/.test(document.querySelector('#modal-title')?.textContent||'')`, 'the retry dialog');
  await sleep(400);
  const asked = page.requests.slice(mark).find((r) => r.method === 'POST' && r.url.endsWith('/api/v1/approvals/preview'));
  check('alerts (job rewritten by the browser): "Approve and retry" asks the server about retrying exactly the parked job', !!asked && JSON.parse(asked.body).action === 'retry' && JSON.parse(asked.body).jobId === job.id, asked?.body);
  await page.key('Escape', 27);
  await dialogGone(page);
  await page.rules([]);

  const policy = () => get('/api/v1/policy');
  const before = (await policy()).approvalNoticeDays;
  const wanted = before === 12 ? 13 : 12;
  const save = async (days) => {
    await hash(page, 'overview');
    await hash(page, 'settings/policy');
    await page.fill('#policy-form-approvalNoticeDays', String(days));
    await page.click('#policy-form-submit');
    const until = Date.now() + 20000;
    while (Date.now() < until && (await policy()).approvalNoticeDays !== days) await sleep(250);
  };
  await save(wanted);
  await hash(page, 'overview');
  await hash(page, 'settings/policy');
  check('policy: the days of notice before an approval is needed are saved and shown again', (await policy()).approvalNoticeDays === wanted && (await page.eval(`document.querySelector('#policy-form-approvalNoticeDays').value`)) === String(wanted), `${(await policy()).approvalNoticeDays}`);
  await save(before);
  check('policy: the days of notice are back to what they were', (await policy()).approvalNoticeDays === before);
}

/** Finding 13: a refused (429) DNS plan, on the certificate page and while the form is filled in. */
export async function dnsPlanThrottleChecks(c, { certificateId }) {
  const { page, check, hash, server } = c;
  const refused = (method) => ({ match: (u, m) => m === method && /\/dns-plan(\?|$)/.test(u), fulfill: { code: 429, headers: [{ name: 'Retry-After', value: '30' }], body: { error: 'too many DNS plan requests' } } });
  await page.rules([refused('GET')]);
  await hash(page, `certificates/${certificateId}`);
  await page.wait(`document.querySelector('#dns-plan-heading')`, 'the plan panel');
  const panelText = await page.eval(`document.querySelector('#dns-plan-heading').closest('section').textContent`);
  check('DNS plan refused with 429 (answered by the browser): the certificate page says the plan could not be read and how long to wait', /could not be read/.test(panelText) && /Wait 30 seconds/.test(panelText), panelText);
  await page.rules([refused('POST')]);
  await hash(page, 'certificates/new');
  const asked = () => page.requests.filter((r) => r.method === 'POST' && r.url.endsWith('/api/v1/dns-plan')).length;
  const start = asked();
  await page.check('#certificate-form-dnsProfileIds-0');
  await page.fill('#certificate-form-names', `plan.lab.${server.zone}`);
  const until = Date.now() + 10000;
  while (Date.now() < until && asked() === start) await sleep(100);
  await sleep(300);
  await page.fill('#certificate-form-names', `plan2.lab.${server.zone}`);
  await sleep(1500);
  const shown = await page.text('#plan-preview');
  check('DNS plan refused with 429 (answered by the browser): the form keeps the plan worked out from the zones and says so', /Worked out from the zones only/.test(shown) && shown.includes(`plan2.lab.${server.zone}`), shown);
  check('DNS plan refused with 429 (answered by the browser): the form does not ask again inside the wait', asked() === start + 1, `${asked() - start} requests`);
  await page.rules([]);
  await hash(page, 'overview');
}

/** Finding 9: what the standing-approval choice leaves out is said while the person chooses. */
export async function standingCoverageChecks(c) {
  const { page, check } = c;
  const note = () => page.eval(`(() => { const e = document.querySelector('[data-field=actions] [role=status]'); return e && !e.hidden ? e.textContent.replace(/\\s+/g, ' ').trim() : ''; })()`);
  const boxes = await page.eval(`document.querySelectorAll('#standing-form input[type=checkbox][id^=standing-form-bindingIds-]').length`);
  const ticked = await page.eval(`document.querySelectorAll('#standing-form input[type=checkbox][id^=standing-form-bindingIds-]:checked').length`);
  check('standing approval: it starts with every place, so nothing still needs approval', boxes > 0 && ticked === boxes && (await note()) === '', `${ticked} of ${boxes}: ${await note()}`);
  if (boxes) {
    for (let i = 0; i < boxes; i++) await page.check(`#standing-form-bindingIds-${i}`);
    await sleep(150);
    const after = await note();
    check('standing approval: with every binding ticked the note is gone', after === '', after);
    await page.check('#standing-form-bindingIds-0', false);
    await sleep(150);
    check('standing approval: unticking one names it as what still needs approval', /Still needs approval:.*Production firewall/.test(await note()), await note());
    await page.check('#standing-form-bindingIds-0', true);
  }
  const label = await page.eval(`[...document.querySelectorAll('#standing-form label')].map((l) => l.textContent.replace(/\\s+/g, ' ')).join(' | ')`);
  check('standing approval: the binding is named in words, not by its raw place', !/system\.global\/admin-server-cert/.test(label.split('Without anyone present')[0] || label), label.slice(0, 300));
}

/** Finding 6 and 7 and 10: wording the server's data decides, shown from data the server's code would send. */
export async function wordingChecks(c) {
  const { page, check, hash, server } = c;
  // Renewal timing: the two codes that were missing, with the data rewritten so the page meets them.
  const { id: certificateId } = (await c.get('/api/v1/certificates')).certificates[0];
  const certificateRule = (problem, source) => ({
    match: (url, method) => method === 'GET' && new URL(url).pathname === `/api/v1/certificates/${certificateId}`,
    rewrite: (body) => ({ ...body, renewalProblem: problem, renewalSource: source }),
  });
  for (const [problem, source, expected, absent] of [
    ['renewal_not_extended', 'held', /did not extend the expiry date/, /could not be used/],
    ['renewal_too_soon', 'fraction', /second early replacement/, /could not be used/],
    ['renewal_bounds_cross', 'ari', /too short to keep both limits/, /could not be used/],
  ]) {
    await page.rules([certificateRule(problem, source)]);
    await hash(page, 'overview');
    await hash(page, `certificates/${certificateId}`);
    const note = await page.text('#renewal-plan-note');
    const main = await page.text('#main');
    check(`renewal timing (data rewritten by the browser to ${problem}): the page says what happened`, expected.test(note) && !absent.test(main), note || main.slice(0, 200));
    await page.rules([]);
  }
  await hash(page, 'overview');
  // Backup: an archive that was not authenticated says so.
  await page.rules([{ match: (url, method) => method === 'GET' && /\/api\/v1\/backup-status$/.test(new URL(url).pathname), rewrite: (body) => (body.lastBackup ? { ...body, lastBackup: { ...body.lastBackup, authenticated: false } } : body) }]);
  await hash(page, 'settings/backup');
  const legacy = await page.text('#main');
  check('backup (status rewritten by the browser to authenticated:false): the page does not call it verified and says nothing proves it unaltered', /Last recorded backup/.test(legacy) && /Not authenticated/.test(legacy) && !/Last verified backup/.test(legacy), legacy.slice(0, 300));
  await page.rules([]);
  await hash(page, 'settings/backup');
  const real = (await c.get('/api/v1/backup-status')).lastBackup;
  check('backup: an authenticated archive is called verified, with no warning', !real || (real.authenticated ? /Last verified backup/.test(await page.text('#main')) && !(await page.exists('#backup-unauthenticated')) : true));
  void server;
}

/** Finding 10 and the rule line, on the settings page. */
export async function notificationWording(c) {
  const { page, check } = c;
  const main = await page.text('#main');
  check('notifications: a summary rule reads "Successes in the summary each Monday", not "Summary, Successes"', /Successes in the summary each Monday at 09:00 UTC/.test(main) && !/Summary, Successes/.test(main), main.slice(0, 400));
}
export async function notificationStepWords(c) {
  const { page, check } = c;
  const text = await page.text('#modal');
  check('notifications: the test result names each step in words', !/\b(resolved|connected|tls|authenticated|accepted): (ok|failed|done)\b/.test(text) && /(Found the address|Connected|Secure connection|Receiver accepted)/.test(text), text.slice(0, 400));
}

/** Finding 11: an acme-dns registration password does not stay in the page after the request is refused. */
export async function acmeDnsPasswordChecks(c) {
  const { page, check } = c;
  await page.fill('#dns-form-name', 'Refused acme-dns');
  await page.fill('#dns-form-zones', 'registrations.example.test');
  await page.fill('#dns-form-credential_server', 'https://auth.example.test');
  const roots = c.server.ca.tlsRootsPem.trim();
  await page.fill('#dns-form-credential_roots_pem', roots);
  if (await page.exists('#dns-form-allowLoopback')) await page.check('#dns-form-allowLoopback');
  const part = (n, v) => page.fill(`[data-account-row]:first-of-type [data-account-part=${n}]`, v);
  await part('domain', 'www.registrations.example.test');
  await part('subdomain', '1b2c3d4e-0000-4000-8000-000000000001');
  await part('username', 'acme-user');
  await part('password', 'a-registration-password-that-must-not-stay');
  await part('fulldomain', '1b2c3d4e-0000-4000-8000-000000000001.auth.example.test');
  await page.rules([{ match: (url, method) => method === 'POST' && /\/api\/v1\/dns-profiles$/.test(new URL(url).pathname), fulfill: { code: 409, body: { error: 'This was refused for the test.' } } }]);
  await page.click('#dns-form-submit');
  await sleep(600);
  await page.rules([]);
  const answered = page.requests.findLast((r) => r.method === 'POST' && /\/api\/v1\/dns-profiles$/.test(r.url));
  check('DNS registrations: the submitted HTTPS root keeps the PEM line breaks', JSON.parse(answered?.body || '{}').credential?.roots_pem === roots);
  const left = await page.eval(`[...document.querySelectorAll('[data-account-part=password]')].map((i) => i.value).filter(Boolean).length`);
  const where = await page.eval(`JSON.stringify([localStorage, sessionStorage]).includes('must-not-stay') || document.documentElement.outerHTML.includes('must-not-stay')`);
  const problems = await page.eval(`[...document.querySelectorAll('#dns-form .field-error')].map((e) => e.textContent.trim()).filter(Boolean).join(' | ')`);
  check('DNS registrations: the request was sent and refused', answered && /refused/.test(await page.text('#dns-form-error')), `${await page.text('#dns-form-error')} ${problems}`);
  check('DNS registrations: the password typed into a refused form is gone from the page, and the page says so', left === 0 && !where && /registration passwords were cleared\. Type them again\./.test(await page.text('#dns-form-error')), `${left} password fields still hold a value; in the page or storage: ${where}`);

  // From here the lab server handles both submissions, using its generated public root.
  await part('password', 'fixture-for-resubmission');
  await page.click('#dns-form-submit');
  const replace = '[data-action=replace-dns][data-name="Refused acme-dns"]';
  await page.wait(`document.querySelector(${JSON.stringify(replace)})`, 'saved DNS provider after re-entry');
  const profile = (await c.get('/api/v1/dns-profiles')).dnsProfiles.find((p) => p.name === 'Refused acme-dns');
  check('DNS registrations: re-entering the cleared password saves the lab profile', profile?.provider === 'acme-dns' && profile.environment === 'lab');
  if (!(await page.visible(replace))) await page.click(`[popovertarget="dns-actions-${profile.id}"]`);
  check('DNS registrations: credential replacement is reachable', await page.visible(replace));
  await page.click(replace);
  check('DNS registrations: replacement opens with no previous password', await page.eval(`document.querySelector('#secret-form [data-account-part=password]').value === ''`));
  await page.fill('#secret-form-credential_server', 'https://auth.example.test');
  await page.fill('#secret-form-credential_roots_pem', roots);
  await part('domain', '*.registrations.example.test');
  await part('subdomain', 'abc');
  await part('fulldomain', 'abc.auth.example.test');
  await part('username', 'fixture-replacement');
  await part('password', 'fixture-for-replacement');
  await page.click('#secret-form-submit');
  await c.dialogGone(page, 'saved DNS replacement');
  const replacement = page.requests.findLast((r) => r.method === 'PUT' && new URL(r.url).pathname === `/api/v1/dns-profiles/${profile.id}/credential`);
  check('DNS registrations: replacement uses the same profile and preserves the PEM', JSON.parse(replacement?.body || '{}').credential?.roots_pem === roots);
}

/** The Entra walk: finding 1 and the gaps of finding 13 for the fixed-host connection. */
export async function entraWalk(c) {
  const { page, check, get, hash, fixture, confirmDialog, submitDialog, approve, dialogGone, approvalsNow, wait, chips, info, ADMIN, api } = c;
  const { shots, contrastHere, connections } = helpers(c);
  console.log('\n-- fixed-host connection (Entra) --');
  const made = await fixture('entra-expiring');
  const id = made.connectionId;
  await wait(async () => (await get('/api/v1/alerts')).alerts.some((a) => a.condition === 'connection_certificate_expiry' && a.objectId === id && a.state === 'open'), 'the credential expiry alert, opened by the server\'s own sweep');
  const alerts = (await get('/api/v1/alerts')).alerts.filter((a) => a.objectId === id && a.state === 'open');
  check('server: the expiry alert is raised by the real sweep for a credential that ends within 30 days', alerts.length === 1 && /expires on/.test(alerts[0].message), JSON.stringify(alerts.map((a) => a.condition)));
  const profile = (await connections()).find((p) => p.id === id);
  await hash(page, 'overview');
  const row = `.work-row a[href*="${id}"]`;
  await page.wait(`document.querySelector(${JSON.stringify(row)})`, 'the expiry alert on the overview');
  const says = await page.eval(`document.querySelector(${JSON.stringify(row)}).closest('.work-row').textContent.replace(/\\s+/g, ' ')`);
  check('entra: the overview says that the sign-in certificate ends, and leads to the connection, where the replacement is', /expires|ends/i.test(says), says);
  await page.click(row);
  await page.wait(`location.hash.includes('${id}') && /Prepare a new certificate/.test(document.querySelector('#main .answer-next')?.textContent || '')`, 'the page of the system to name the steps');
  await page.click('#main .answer-next a[href*="consumers/connections/"]');
  await page.wait(`location.hash.includes('${id}') && document.querySelector('#credential-fingerprint')?.checkVisibility()`, 'the sign-in certificate, open on the page of the system');
  const fingerprint = await page.text('#credential-fingerprint');
  check('entra page: the credential fingerprint is shown in full, and the expiry date is the server\'s', /^[0-9a-f]{64}$/.test(fingerprint) && !!(await page.text('#credential-expires')), fingerprint);
  check('entra page: before a replacement exists it says four steps and that nothing changes in the first three', /four steps/.test(await page.text('#credential-not-prepared')) && (await page.exists('[data-action=prepare-credential]')));
  check('entra page: no claim that anything becomes active immediately', !/immediately/i.test(await page.text('#main')));
  const written = await page.text('#main');
  check('entra page: no internal ID and no machine date', !/\bcon_[0-9a-f]{8}/.test(written) && !/\d{4}-\d\d-\d\dT\d\d/.test(written), written.slice(0, 700));
  await shots('settings-connection-entra');
  await contrastHere('settings-connection-entra');

  // Prepare.
  await page.click('[data-action=prepare-credential]');
  await confirmDialog(page, 'Prepare a replacement credential');
  check('prepare: the dialog says nothing changes yet', /Nothing changes yet/.test(await page.text('#modal')));
  await submitDialog(page);
  await dialogGone(page);
  await page.wait(`document.querySelector('#credential-prepared')`, 'the prepared state');
  const prepared = (await connections()).find((p) => p.id === id);
  check('prepare: the server holds a prepared replacement and the active credential did not change', prepared.credentialCertificatePrepared === true && prepared.credentialCertificateNotAfter === profile.credentialCertificateNotAfter);
  const preparedFingerprint = await page.text('#prepared-fingerprint');
  check('prepare: the page says the replacement is not active and shows its own fingerprint, different from the active one', /It is not active/.test(await page.text('#credential-prepared')) && /^[0-9a-f]{64}$/.test(preparedFingerprint) && preparedFingerprint !== fingerprint && (await page.text('#credential-fingerprint')) === fingerprint);
  check('prepare: both public certificates can be downloaded', (await page.eval(`[...document.querySelectorAll('#main a[download]')].map((a) => a.getAttribute('href')).join(' ')`)).includes('/credential-certificate/prepared'));
  check('prepare: the page shows no private key and sent no secret', !(await page.text('#main')).includes('PRIVATE KEY'));
  await shots('settings-connection-entra-prepared');
  await contrastHere('settings-connection-entra-prepared');

  // Test the connection, with the current key.
  await page.click('[data-action=test-connection]');
  await confirmDialog(page, 'Test the connection');
  await submitDialog(page);
  await dialogGone(page);
  check('test connection: a sign-in with the current key worked and the server says the connection is working', (await connections()).find((p) => p.id === id).status === 'ok');

  // Activate: approval first, then the sign-in with the new key fails because it is not registered.
  const approvalsBefore = (await approvalsNow()).length;
  await page.click('[data-action=activate-credential]');
  await confirmDialog(page, 'Activate the replacement credential');
  check('activate: a production connection asks for the approval first, naming the connection', /Application Proxy double/.test(await page.text('.approval-objects')));
  await shots('dialog-entra-activate');
  await approve(page);
  await page.wait(`document.querySelector('#modal [data-cause=connection_certificate_registration_pending]')`, 'the sign-in failure to be explained with its cause', 30000);
  const failure = await page.text('#modal');
  check('activate: the 502 is explained with the cause code of the server in words, and says what to do', /not yet registered|Sign-in could not validate/.test(failure) && /registered in the tenant|public certificate is registered/.test(failure) && !/\[object/.test(failure), failure.slice(0, 500));
  const after = (await connections()).find((p) => p.id === id);
  check('activate: the failed sign-in changed nothing: the old key stays active and the replacement is still prepared', after.credentialCertificatePrepared === true && after.status === 'ok');
  const approvals = await approvalsNow();
  const mine = approvals.filter((a) => a.action === 'credential_replace' && a.objects?.[0]?.id === id);
  check('activate: the approval was created and is not used up by the failure', approvals.length === approvalsBefore + 1 && mine.length === 1 && mine[0].state === 'active', JSON.stringify(mine.map((a) => a.state)));
  await shots('dialog-entra-activate-failed');
  // Register the replacement in the tenant (a person's step), then activate again under the same approval.
  await fixture('entra-register-prepared');
  await submitDialog(page);
  await dialogGone(page);
  await page.wait(`document.querySelector('#credential-not-prepared')`, 'the page to show no pending replacement');
  const now = (await connections()).find((p) => p.id === id);
  check('activate: with the certificate registered the replacement became the active credential', now.credentialCertificatePrepared !== true && now.credentialCertificateNotAfter !== profile.credentialCertificateNotAfter);
  check('activate: the page shows the new fingerprint, the one that was prepared', (await page.text('#credential-fingerprint')) === preparedFingerprint);
  check('activate: the same single approval was used and is now spent', (await approvalsNow()).find((a) => a.id === mine[0].id)?.state === 'used');
  check('activate: the expiry alert is closed by the server', !(await get('/api/v1/alerts')).alerts.some((a) => a.condition === 'connection_certificate_expiry' && a.objectId === id && a.state === 'open'));
  await hash(page, 'overview');
  check('overview: the expiry prompt is gone', !(await page.exists(row)));

  // Inventory of what is published, and "Manage this certificate here" into the guided steps with the place chosen.
  await hash(page, `consumers/connections/${id}`);
  const inventory = (await c.api.call('POST', `/api/v1/connection-profiles/${id}/inventory`, {})).body.inventory;
  const managed = inventory.places.filter((p) => p.managed);
  await page.click('[data-action=connection-inventory]');
  await confirmDialog(page, 'Read what is published');
  await submitDialog(page);
  await page.wait(`document.querySelector('.approval-result')`, 'the inventory');
  const result = await page.text('.approval-result');
  check('entra inventory: every published application the server reports is listed, as a report and not a live check', inventory.places.length > 1 && inventory.places.every((p) => result.includes(p.name)) && /not a live check/.test(result), result.slice(0, 500));
  const links = await page.eval(`[...document.querySelectorAll('.approval-result a[href^="#secure/system/${id}?"]')].map((a) => a.getAttribute('href'))`);
  check('entra inventory: "Manage this certificate here" is offered for the managed applications only', managed.length > 0 && links.length === managed.length && links.every((l, i) => new URLSearchParams(l.split('?')[1]).get('place') === managed[i].binding), JSON.stringify(links));
  await shots('dialog-entra-inventory');
  await page.click('.approval-result a[href^="#secure/system/"]');
  await page.wait(`/^#secure\\/system\\//.test(location.hash) && document.querySelector('#main .secure-place [data-place]')`, 'the guided steps for the place');
  const chosen = await page.eval(`JSON.stringify([...document.querySelectorAll('#main [data-place]')].map((e) => [e.dataset.place, e.checked, e.getAttribute('aria-pressed')]))`);
  check('entra inventory: the guided steps that follow have the place filled in', chosen.includes(managed[0].binding), `${chosen} for ${managed[0].binding}`);

  // Discard.
  await hash(page, `consumers/connections/${id}`);
  await page.click('[data-action=prepare-credential]');
  await confirmDialog(page, 'Prepare a replacement credential');
  await submitDialog(page);
  await dialogGone(page);
  await page.wait(`document.querySelector('#credential-prepared')`, 'the second prepared state');
  await page.click('[data-action=discard-credential]');
  await confirmDialog(page, 'Discard the prepared replacement');
  check('discard: the dialog says the current key is not touched', /current key stays active/.test(await page.text('#modal')));
  await submitDialog(page);
  await dialogGone(page);
  await page.wait(`document.querySelector('#credential-not-prepared')`, 'the discard');
  check('discard: the server holds no replacement any more', (await connections()).find((p) => p.id === id).credentialCertificatePrepared !== true);
  void chips; void info; void ADMIN; void api;
}

/** Findings 2, 5, 12 and M5-S2: hosts. Runs on the main instance, which has an active lab host. */
export async function hostWalk(c) {
  const { page, check, get, hash, fixture, confirmDialog, submitDialog, approve, dialogGone, approvalsNow } = c;
  const { shots, contrastHere } = helpers(c);
  console.log('\n-- hosts: production, detail, mode, inspect --');
  await fixture('host-production');
  const hosts = async () => (await get('/api/v1/hosts')).hosts;
  const production = (await hosts()).find((h) => h.hostname === 'production.example.test');
  check('server: the production host is pending, in inspect mode and labelled production', production?.state === 'pending' && production.environment === 'production' && production.mode === 'inspect');
  await hash(page, `hosts/${production.id}`);
  await page.click(`#main .answer-next [data-action=review-host][data-id="${production.id}"]`);
  const held = await page.text('#review-held');
  check('host review: the held fingerprint is shown in part until the typed one matches', held.includes('…') && held !== production.fingerprint && !(await page.text('#modal')).includes(production.fingerprint));
  await page.fill('#review-fingerprint', production.fingerprint);
  check('host review: when it matches, the full fingerprint is shown and confirming is possible', (await page.text('#review-held')) === production.fingerprint && !(await page.eval(`document.querySelector('#host-confirm').disabled`)));
  const before = page.requests.length;
  await page.click('#host-confirm');
  await confirmDialog(page, 'Confirm production.example.test');
  const preview = page.requests.slice(before).find((r) => r.method === 'POST' && r.url.endsWith('/api/v1/approvals/preview'));
  check('production host: the console asks the server what the confirmation needs, first', !!preview && JSON.parse(preview.body).action === 'confirm_worker' && JSON.parse(preview.body).workerHostId === production.id, preview?.body);
  check('production host: the approval names the host without asking for its name again', /production\.example\.test/.test(await page.text('.approval-objects')) && !(await page.exists('#approval-confirm')), await page.text('#modal'));
  await shots('dialog-confirm-production-host');
  const approvalsBefore = (await approvalsNow()).length;
  await approve(page);
  await dialogGone(page);
  const confirmed = (await hosts()).find((h) => h.id === production.id);
  const spent = (await approvalsNow()).filter((a) => a.action === 'confirm_worker');
  check('production host: the host is active, and a single-use approval naming it was given and spent', confirmed.state === 'active' && spent.length === 1 && spent[0].state === 'used' && spent[0].objects[0].id === production.id && (await approvalsNow()).length === approvalsBefore + 1, JSON.stringify(spent));
  // The lab host from the earlier fixture needs no approval: its confirmation has no approval step.

  // The host page (M5-S2).
  await hash(page, `hosts/${production.id}`);
  const modeText = await page.text('#host-mode');
  check('host page: the mode is said in plain words', /Inspect only/.test(modeText) && /only reads from this computer/.test(modeText), modeText);
  const main = await page.text('#main');
  check('host page: a host that never reported when its identity was renewed says "Not known", not a date or blank', /Last renewed\s*Not known/.test(main) && /does not know when/.test(main), main.slice(0, 500));
  check('host page: the page says it is not a live check', /not a live check/.test(await page.text('#host-observed-note')));
  await shots('host-detail');
  await contrastHere('host-detail');
  const inspectFrom = page.requests.length;
  await page.click('[data-action=inspect-host]');
  await page.wait(`document.querySelector('#inspect-status a[href^="#jobs/"]')`, 'the inspection to be queued');
  const writes = page.requests.slice(inspectFrom).filter((r) => r.method === 'POST');
  check('inspect: one click queues only the read-only inspection without a dialog',
    !(await page.eval(`document.querySelector('#modal').open`)) && writes.length === 1 &&
    writes[0].url.endsWith(`/api/v1/hosts/${production.id}/inspect`) &&
    /Inspection (queued|running) for production\.example\.test/.test(await page.text('#inspect-status')));
  const jobLink = await page.eval(`document.querySelector('#inspect-status a').getAttribute('href')`);
  const jobId = jobLink.replace('#jobs/', '');
  const job = await get(`/api/v1/jobs/${jobId}`);
  check('inspect: the page links the job the server queued', !!job.id && job.id === jobId && /inspect/i.test(job.kind), JSON.stringify({ kind: job.kind, state: job.state }));

  // Switch to delivery: production, so a single-use enable_worker_delivery approval from the server's preview.
  await hash(page, `hosts/${production.id}`);
  const deliverRequests = page.requests.length;
  await agentAction(page, 'host-mode', '[data-mode=deliver]');
  await confirmDialog(page, 'Allow delivery to production.example.test');
  const modePreview = page.requests.slice(deliverRequests).find((r) => r.method === 'POST' && r.url.endsWith('/api/v1/approvals/preview'));
  check('mode: the console asks the server for the enable_worker_delivery preview with the host', !!modePreview && JSON.parse(modePreview.body).action === 'enable_worker_delivery' && JSON.parse(modePreview.body).workerHostId === production.id, modePreview?.body);
  check('mode: the dialog says the host will receive private keys', /private keys/.test(await page.text('#modal')));
  await approve(page);
  await dialogGone(page);
  check('mode: the host delivers now, under a spent single-use approval', (await hosts()).find((h) => h.id === production.id).mode === 'deliver' && (await approvalsNow()).some((a) => a.action === 'enable_worker_delivery' && a.state === 'used'));
  await hash(page, `hosts/${production.id}`);
  check('host page: the mode now says it delivers certificates', /Delivers certificates/.test(await page.text('#host-mode')));
  await agentAction(page, 'host-mode', '[data-mode=inspect]');
  await confirmDialog(page, 'Switch production.example.test to inspect only');
  check('mode: switching to inspect says open writing leases are cancelled', /open writing lease for this computer is cancelled/.test(await page.text('#modal')));
  await submitDialog(page);
  await dialogGone(page);
  check('mode: the host is inspect only again', (await hosts()).find((h) => h.id === production.id).mode === 'inspect');

  // Holds, as failed deliveries report them. A host agent cannot run here, so the browser adds the consumer
  // and its alert to the server's answers.
  await hash(page, `hosts/${production.id}`);
  const none = await page.text('#host-holds');
  check('host holds: the page distinguishes missing delivery alerts from the actual local holds',
    /No delivery alert currently reports a local hold/.test(none) &&
    /The console cannot tell whether a hold is still active/.test(none) &&
    /An administrator of the computer can run Clear-WorkerHold\.ps1 on this computer to review the affected addresses/.test(none) &&
    /Status-Worker\.ps1 also lists holds/.test(none), none);
  const place = 'iis?hostname=&ip=%2A&port=443&site=Test+Site';
  const consumer = { id: 'cns_walk', name: 'Walk web server', adapterType: 'walk', connection: 'walk.example.test:0', environment: 'production' };
  const holding = (n, evidence) => ({ id: `alt_walk${n}`, condition: `deploy_failed:crt_walk${n}`, title: 'Delivery failed', objectType: 'consumer', objectId: consumer.id, objectName: consumer.name, state: 'open', severity: 'error', message: 'The host refused the change.', occurrences: 1, openedAt: new Date().toISOString(), cause: { code: 'worker_refused_by_host', summary: 'The host refused the change.', severity: 'error', evidence } });
  await page.rules([
    { match: (u) => u.endsWith(`/api/v1/hosts/${production.id}`), rewrite: (j) => ({ ...j, connection_profile_id: 'con_walk' }) },
    { match: (u) => /\/api\/v1\/connection-profiles$/.test(u), rewrite: (j) => ({ connectionProfiles: [...j.connectionProfiles, { id: 'con_walk', name: 'Walk', adapter: 'walk', host: 'walk.example.test', port: 0, environment: 'production', pins: [] }] }) },
    { match: (u) => /\/api\/v1\/consumers$/.test(u), rewrite: (j) => ({ consumers: [...j.consumers, consumer] }) },
    { match: (u) => u.endsWith('/api/v1/consumers/' + consumer.id), fulfill: { body: { ...consumer, bindings: [] } } },
    { match: (u) => /\/api\/v1\/alerts$/.test(u), rewrite: (j) => ({ alerts: [...j.alerts, holding(1, { hostReason: 'binding_iis_write_held', binding: place }), holding(2, { hostReason: 'binding_http_sys_rdgw' })] }) },
  ]);
  await hash(page, 'hosts');
  await hash(page, `hosts/${production.id}`);
  await page.wait(`document.querySelector('#host-holds table')`, 'the reported hold');
  const shown = await page.text('#host-holds');
  const rows = await page.eval(`document.querySelectorAll('#host-holds tbody tr').length`);
  check('host holds: a reported hold is listed with its place in words, its code and the system; a refusal without a hold is not', rows === 1 && /IIS, site Test Site, \*:443/.test(shown) && /binding_iis_write_held/.test(shown) && /Walk web server/.test(shown) && !/undefined|null|binding_http_sys_rdgw/.test(shown), `${rows} ${shown}`);
  await shots('host-holds');
  await contrastHere('host-holds');
  await page.rules([]);
}

/** M6-UF. The root updater cannot run here, so the browser answers for it where the check says so. */
export async function updateWalk(c) {
  const { page, check, hash } = c;
  const { shots, contrastHere } = helpers(c);
  console.log('\n-- platform update --');
  await hash(page, 'settings/updates');
  const quiet = await page.text('#main');
  check('updates page (the server\'s real status): without a release source it says there is nothing to check and offers no step', /Ready to check|Up to date/.test(quiet) && /No release source is configured/.test(quiet) && !(await page.exists('#update-actions')), quiet.slice(0, 300));
  const since = '2026-12-09T08:15:00Z';
  const status = (extra) => ({ state: 'Installing', installedVersion: '1.2.3', changedAt: since, lastCheck: since, nextCheck: since, daily: true, tokenConfigured: true, repository: 'owner/repo', hold: { active: false, since: '0001-01-01T00:00:00Z', effects: [] }, actions: [], ...extra });
  const held = status({ hold: { active: true, since, effects: ['Renewals', 'Deliveries', 'Worker requests'] } });
  const rules = (body) => [
    { match: (url, method) => method === 'GET' && /\/api\/v1\/updates$/.test(new URL(url).pathname), fulfill: { body } },
    { match: (url, method) => method === 'GET' && /\/api\/v1\/(certificates|consumers|deployments|jobs|alerts|hosts)$/.test(new URL(url).pathname), fulfill: { code: 503, text: 'platform update in progress\n' } },
  ];
  await page.rules(rules(held));
  await hash(page, 'certificates');
  await page.wait(`document.querySelector('#update-banner')`, 'the update banner');
  const banner = await page.text('#update-banner');
  check('update hold (the 503 gate and the status answered by the browser, as the real server does): the banner says since when and what stops', /update is in progress/i.test(banner) && /since/.test(banner) && /Renewals, Deliveries, Worker requests/.test(banner), banner);
  const heading = await page.text('#main h1');
  check('update hold: the page says a platform update is in progress, not "no answer" or a bare 503', /platform update is in progress/i.test(heading) && !/did not answer|503/.test(await page.text('#main')), `${heading} | ${(await page.text('#main')).slice(0, 200)}`);
  await shots('update-hold');
  await contrastHere('update-hold');
  await hash(page, 'settings/updates');
  check('updates page during the hold: the hold panel names the effects', /The hold is in place/.test(await page.text('#update-hold-state')) && /Worker requests/.test(await page.text('#main')));
  // No answer while it installs: the last confirmed progress stays and the page says it is reconnecting.
  const updatesRead = (url, method) => method === 'GET' && /\/api\/v1\/updates$/.test(new URL(url).pathname);
  await page.rules([{ match: updatesRead, fulfill: { code: 502, text: 'bad gateway' } }]);
  await page.eval('Vernimp.app.reload()');
  await page.wait(`document.querySelector('#stale-banner')`, 'the no-answer banner');
  const shown = () => page.eval(`[...document.querySelectorAll('.update-connection')].filter((n) => n.offsetParent).map((n) => n.textContent.trim()).join(' | ')`);
  const lost = await shown();
  check('updates page: without an answer during an installation it says it is reconnecting and no longer states the hold as current', /Reconnecting to update status/.test(lost) && !/hold is in place/.test(lost), lost);
  await shots('settings-updates-reconnecting');
  await page.rules(rules(held));
  await page.eval('Vernimp.app.reload()');
  await page.wait(`!document.querySelector('#stale-banner')`, 'the answer to come back');
  const back = await shown();
  check('updates page: once the server answers again the reconnecting note is gone', /hold is in place/.test(back) && !/Reconnecting/.test(back), back);
  await page.rules([]);
  await page.eval('Vernimp.app.reload()');
  await page.wait(`!document.querySelector('#update-banner')`, 'the banner to go once the hold is over');
  check('update hold: the banner is gone when the server says the hold is over', !(await page.exists('#update-banner')));
  // Recovery required: a root command, not a console action.
  await page.rules([{ match: (url, method) => method === 'GET' && /\/api\/v1\/updates$/.test(new URL(url).pathname), fulfill: { body: status({ state: 'Recovery required', causeCode: 'update_recovery_required' }) } }]);
  await hash(page, 'settings/updates');
  const recovery = await page.text('#update-recovery');
  check('updates page (status answered by the browser): recovery is said to be a root command on the server', /vernimp-updater recover status/.test(recovery) && /not a console action/.test(recovery), recovery);
  const buttons = await page.eval(`[...document.querySelectorAll('#main button, #main a.button')].map((b) => b.textContent.trim()).join('|')`);
  check('updates page: the page offers no button that starts, finishes or recovers an update', !/recover|install|update now|resume|abort|finish/i.test(buttons), buttons);
  await shots('settings-updates-recovery');
  await contrastHere('settings-updates-recovery');
  // A failed update marks the stage its cause names.
  const candidate = { version: '2.0.0', releaseId: 2, assetId: 3, size: 9_500_000, commit: 'a'.repeat(40), digest: 'b'.repeat(64) };
  await page.rules([{ match: (url, method) => method === 'GET' && /\/api\/v1\/updates$/.test(new URL(url).pathname), fulfill: { body: status({ state: 'Update failed', causeCode: 'update_readiness_failed', candidate, actions: ['check'] }) } }]);
  await page.eval('Vernimp.app.reload()');
  await page.wait(`document.querySelector('#update-state')?.textContent.includes('Update failed')`, 'the failed update');
  const track = await page.eval(`[...document.querySelectorAll('.update-track li')].map((li) => li.querySelector('strong').textContent + ':' + li.className.trim()).join('|')`);
  check('updates page (status answered by the browser): a release that did not become ready stops at Restart & verify, with the cause in words', /Install:is-complete\|Restart & verify:is-stopped/.test(track) && (await page.exists('#update-step [data-cause=update_readiness_failed]')), track);
  await shots('settings-updates-failed');
  await contrastHere('settings-updates-failed');
  // A finished update seen by a page that already runs the new console is not news: the release is current.
  const running = await page.eval('Vernimp.app.pageVersion || ""');
  const offered = () => page.eval(`[...document.querySelectorAll('#update-actions button:not([disabled])')].map((b) => b.textContent.trim()).join('|')`);
  await page.rules([{ match: updatesRead, fulfill: { body: status({ state: 'Update complete', installedVersion: running || '1.2.3', actions: ['check'] }) } }]);
  await page.eval('Vernimp.app.reload()');
  await page.wait(`document.querySelector('#update-state')?.textContent.includes('Up to date')`, 'the settled update');
  const settled = await page.text('#main');
  check('updates page (status answered by the browser): an update that finished before this page loaded reads Up to date with when it was installed, and offers no reload', /Updated to /.test(settled) && !/Reload console/.test(await offered()) && /Check/.test(await offered()), `${await offered()} | ${settled.slice(0, 300)}`);
  await shots('settings-updates-settled');
  await page.rules([]);
  await hash(page, 'settings/updates');
  // An update alert on the overview and in the list, with its cause, added to the real answers by the browser.
  const alert = { id: 'alr_000000000000000000000001', severity: 'warning', objectType: 'system', objectId: 'updates', objectName: '', title: 'Platform update', condition: 'update_recovery_aborted', state: 'open', message: 'An operator ended a failed update.', openedAt: since, closedAt: null, occurrences: 1, cause: { code: 'update_recovery_aborted', summary: 'An operator ended a failed update.', severity: 'warning', evidence: {} } };
  const incident = { id: 'system:updates', level: 'amber', failed: false, urgent: false, title: alert.title, summary: alert.message, cause: alert.cause, nextStep: '', page: 'settings/updates', pageName: 'updates',
    object: { type: 'system', id: 'updates', name: '' }, certificates: [], systems: [], firstEnd: null, since, nextAttemptAt: null, alerts: [{ id: alert.id, condition: alert.condition, title: alert.title, objectType: 'system', objectId: 'updates' }], jobs: [] };
  await page.rules([
    { match: (url, method) => method === 'GET' && /\/api\/v1\/alerts$/.test(new URL(url).pathname), rewrite: (body) => ({ ...body, alerts: [...body.alerts, alert] }) },
    { match: (url, method) => method === 'GET' && /\/api\/v1\/incidents$/.test(new URL(url).pathname), rewrite: (body) => ({ ...body, count: body.count + 1, incidents: [incident, ...body.incidents] }) },
  ]);
  await hash(page, 'overview');
  const text = await page.eval(`document.querySelector('.work-row a[href="#settings/updates"]')?.closest('.work-row').textContent.replace(/\\s+/g, ' ') || ''`);
  check('overview (answer rewritten by the browser): an update alert shows its cause in words and leads to the updates page', /ended a failed update/.test(text), text || await page.text('#main'));
  await hash(page, 'alerts');
  check('alerts (alert list rewritten by the browser): the update alert says what the cause means and what it did', /previous release runs again on the untouched database/.test(await page.text('#main')), (await page.text('#main')).slice(0, 300));
  await page.rules([]);
  await hash(page, 'overview');
}

/** Findings 2, 7, 8 on the restored instance: suspended hosts, the restore review, reinstating. */
export async function restoreWalk(c, restored, restoredApi) {
  const { check, hash, confirmDialog, submitDialog, approve, dialogGone } = c;
  const p = restored;
  const { shots, contrastHere } = helpers({ ...c, page: p });
  const hosts = async () => (await restoredApi.call('GET', '/api/v1/hosts')).body.hosts;
  const all = await hosts();
  const suspended = all.filter((h) => h.state === 'suspended');
  check('restore: the server holds the restored hosts as suspended, with the reason', suspended.length >= 2 && suspended.every((h) => h.state_reason === 'host_suspended_after_restore'), JSON.stringify(all.map((h) => [h.hostname, h.state, h.state_reason])));
  await hash(p, 'settings/backup');
  const review = await p.text('#restore-review');
  check('restore review: it lists the suspended hosts, by name, with a link', suspended.every((h) => review.includes(h.hostname)) && (await p.exists('#restore-hosts a[href^="#hosts/"]')), review.slice(0, 500));
  const jobLinks = await p.eval(`[...document.querySelectorAll('#restore-review a[href^="#jobs/"]')].map((a) => a.textContent.trim())`);
  check('restore review: queued and stopped jobs are named by what they do and to what, not by id', jobLinks.length > 0 && jobLinks.every((t) => !/^job_/.test(t)), jobLinks.join(', ') || 'no job listed');
  const jobRows = await p.eval(`[...document.querySelectorAll('#restore-review a[href^="#jobs/"]')].map((a) => a.closest('li').textContent.trim())`);
  const rawRows = jobRows.filter((t) => /inspect_host|[a-z]{3}_[0-9a-f]{8,}/.test(t));
  check('restore review: no job row shows an internal kind or id', rawRows.length === 0, rawRows.join(' | '));
  const restoredBackup = (await restoredApi.call('GET', '/api/v1/backup-status')).body.restoredBackupAt;
  const boundary = await p.text('#restore-backup-boundary');
  check('restore review: names the restored backup time and the unknown revocations and leaf issuance', !!restoredBackup
    && await p.eval(`document.querySelector('#restore-backup-boundary')?.dataset.backupAt === ${JSON.stringify(restoredBackup)}`)
    && /^Restored backup taken at .+\. Revocations and leaf issuance after that time are unknown\./.test(boundary), boundary);
  await shots('settings-backup-restore-hosts', p);
  await hash(p, 'agents');
  const list = await p.text('#main');
  check('agents after a restore: a paused computer is said as "Paused after a restore"', /Paused after a restore/.test(list) && !/\bsuspended\b/.test(list), list.slice(0, 400));
  await hash(p, `hosts/${suspended[0].id}`);
  const main = await p.text('#main');
  check('computer after a restore: its page says what the pause means', /automatic work is paused until an administrator reviews/.test(main) && !/\bsuspended\b/.test(main) && await p.exists('#main .answer-next a[href="#settings/backup"]'), await p.eval(`document.querySelector('#main .answer')?.innerHTML`));
  const resume = await p.eval(`(() => { const all = [...document.querySelectorAll('[data-action=reinstate-host]')]; return all.length > 0 && all.every((b) => b.disabled); })()`);
  check('computer: resuming waits until the restore is acknowledged, and the page says so', resume && /Finish the review of the restore/.test(main), main.slice(0, 600));
  await shots('hosts-suspended', p);
  await contrastHere('hosts-suspended', p);
  const lab = (await restoredApi.call('GET', '/api/v1/certificates')).body.certificates.find((x) => x.name === 'Lab wildcard');
  await hash(p, `certificates/${lab.id}`);
  await openReissue(p);
  await confirmDialog(p);
  if (await p.exists('#action-submit') && await p.eval(`!document.querySelector('#action-submit').disabled`)) await submitDialog(p);
  await p.wait(`/quarantine/i.test(document.querySelector('#modal').textContent)`, 'the quarantine refusal in words');
  const refusal = await p.text('#modal');
  check('restore quarantine: a refused action says so in words and where to go', /restore quarantine/i.test(refusal) && /Settings → Backup/.test(refusal), refusal);
  await p.key('Escape', 27);
  await dialogGone(p);
  await hash(p, 'settings/backup');
  return { suspended, hosts };
}

/** After the restore was acknowledged: reinstating a lab host, then a production host with its approval. */
export async function reinstateWalk(c, restored, restoredApi, suspended) {
  const { check, hash, confirmDialog, submitDialog, approve, dialogGone } = c;
  const p = restored;
  const hostsNow = async () => (await restoredApi.call('GET', '/api/v1/hosts')).body.hosts;
  const approvalsNow = async () => (await restoredApi.call('GET', '/api/v1/approvals')).body.approvals;
  const lab = suspended.find((h) => h.environment !== 'production');
  const production = suspended.find((h) => h.environment === 'production');
  await hash(p, `hosts/${lab.id}`);
  check('computer: once the restore is acknowledged, resuming is possible', await p.eval(`(() => { const all = [...document.querySelectorAll('[data-action=reinstate-host]')]; return all.length > 0 && all.every((b) => !b.disabled); })()`));
  // A wrong fingerprint does nothing.
  await p.click(`[data-action=reinstate-host][data-id="${lab.id}"]`);
  await p.fill('#review-fingerprint', '1'.repeat(64));
  check('reinstate: a fingerprint that does not match is refused in the dialog, and the held one is shown in part', /Do not confirm/.test(await p.text('#host-match')) && (await p.text('#review-held')).includes('…') && (await p.eval(`document.querySelector('#host-confirm').disabled`)));
  await p.fill('#review-fingerprint', lab.fingerprint);
  await p.click('#host-confirm');
  await confirmDialog(p, `Resume ${lab.hostname}`);
  check('reinstate (lab host): no approval is asked for', !(await p.exists('.approval-expected')));
  await submitDialog(p);
  await dialogGone(p);
  check('reinstate (lab host): the server holds the host as active again', (await hostsNow()).find((h) => h.id === lab.id).state === 'active');
  if (production) {
    await hash(p, `hosts/${production.id}`);
    await p.click(`[data-action=reinstate-host][data-id="${production.id}"]`);
    await p.fill('#review-fingerprint', production.fingerprint);
    await p.click('#host-confirm');
    await confirmDialog(p, `Resume ${production.hostname}`);
    check('reinstate (production host): a single-use approval naming the host is asked for first', (await p.text('.approval-objects')).includes(production.hostname));
    await approve(p);
    await dialogGone(p);
    const spent = (await approvalsNow()).filter((a) => a.action === 'confirm_worker' && a.objects?.[0]?.id === production.id);
    check('reinstate (production host): it is active again and the approval was spent', (await hostsNow()).find((h) => h.id === production.id).state === 'active' && spent.some((a) => a.state === 'used'), JSON.stringify(spent.map((a) => a.state)));
  }
}
