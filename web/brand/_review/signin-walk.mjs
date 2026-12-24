// Review tool, part of check.mjs: signing in with Microsoft, against the development server's stand-in
// directory (it answers as "localhost" with the console's own certificate; nothing leaves the machine).
// An administrator sets it up, tests it and switches it on; a person of the directory signs in and
// confirms changes in a window of their own; the administrator disables and enables that person.
// Each person has a browser context of their own, so the sessions of the other walks are not touched.
import { sleep } from './browser.mjs';
import { openReissue } from './renewal-dialog.mjs';
import { SPACING } from './geometry-walk.mjs';

export async function signInWalk(c, ids) {
  const { browser, server, dev, get, askAgain, check, hash, signIn, submitForm, confirmDialog, ADMIN, OVERFLOW, CONTRAST, wait } = c;
  console.log('\n-- sign in with Microsoft --');

  const fixture = async (name) => {
    const result = await dev.control('POST', `/fixture/${name}`);
    if (result?.error) throw new Error(`fixture ${name}: ${result.error}`);
    return result;
  };
  const config = () => get('/api/v1/auth/entra/config');
  const users = async () => (await get('/api/v1/users')).users;
  const openAlerts = async () => (await get('/api/v1/alerts')).alerts.filter((a) => a.condition === 'approver_disabled' && a.state === 'open');
  const standingFor = async (userId) => (await get('/api/v1/approvals')).approvals.find((a) => a.kind === 'standing' && a.state === 'active' && a.certificateId === ids.prodCertId && (!userId || a.createdBy === userId));

  /** Both themes at both widths, with the checks every screen gets. */
  const look = async (p, name) => {
    const sideways = [];
    const faint = [];
    const tight = [];
    for (const width of [1280, 390]) {
      await p.size(width, width === 1280 ? 900 : 844);
      const o = await p.eval(OVERFLOW);
      if (o.scroll > 0) sideways.push(`${width} +${o.scroll} ${o.over.join(',')}`);
      tight.push(...(await p.eval(SPACING)).tight.map((t) => `${width} ${t}`));
      for (const theme of ['dark', 'light']) {
        await p.scheme(theme);
        await p.shot(`${name}-${theme}-${width}`);
        if (width === 1280) faint.push(...(await p.eval(CONTRAST)).bad.map((b) => `${theme} ${b}`));
      }
    }
    await p.size(1280, 900);
    await p.scheme('dark');
    check(`${name}: fits both widths, its text meets WCAG AA and no button row touches what is above it`, sideways.length === 0 && faint.length === 0 && tight.length === 0, [...sideways, ...faint, ...tight].join(' | '));
  };

  const adminContext = await browser.newContext();
  const personContext = await browser.newContext();
  /** The window the console opened, at the directory. */
  const directory = (context) => browser.popup((u) => u.startsWith('https://localhost:'), 'the Microsoft window', context);
  const windowGone = (context) => wait(async () => !(await browser.pages(context)).some((u) => u.startsWith('https://localhost:') || u.includes('?flow=')), 'the Microsoft window to close', 30000);
  /** Chooses a person (or Cancel) in the window the console opened. */
  const choose = async (context, who) => {
    const popup = await directory(context);
    await popup.wait(`[...document.querySelectorAll('button')].some(b=>b.textContent.trim()===${JSON.stringify(who)})`, `the account ${who} at the directory`);
    // The click closes this window, which can overtake the answer to the command. So the click comes after the answer.
    await popup.eval(`void setTimeout(() => [...document.querySelectorAll('button')].find(b=>b.textContent.trim()===${JSON.stringify(who)}).click(), 0)`);
    await windowGone(context);
  };

  // ===========================================================================================
  // S1. Settings, Sign-in: from off to on, in the order of the runbook.
  // ===========================================================================================
  const admin = await browser.newPage({ context: adminContext });
  await admin.goto(server.url + '/');
  await admin.wait(`document.querySelector('#sign-in-form')`, 'the sign-in page');
  check('sign-in page without the directory: the name and password form, and no Microsoft button', !(await admin.exists('#sign-in-microsoft')));
  await signIn(admin, ADMIN);
  await hash(admin, 'settings/signin');
  check('sign-in settings: off, with the redirect URI to register', (await admin.text('#signin-state')) === 'Off' && (await admin.text('#signin-redirect')) === `${server.url}/api/v1/auth/entra/callback`, await admin.text('#main'));
  check('sign-in settings: registration comes before certificate and activation actions', !(await admin.exists('[data-action=signin-prepare],[data-action=signin-test],[data-action=signin-activate]')));
  await admin.click('[data-action=signin-show-ldap]');
  check('sign-in settings: direct LDAP access preserves the current page and moves focus', await admin.eval(`document.activeElement?.id === 'ldap-form-title' && document.activeElement.closest('details').open && location.hash === '#settings/signin'`));
  await admin.click('#ldap-form-title');
  await look(admin, 'signin-settings-empty');

  check('sign-in settings: the protocol comes first and its fields appear only once it is chosen', !(await admin.exists('#signin-form')) && !(await admin.eval(`document.querySelector('#signin-protocol input:checked')`)));
  await admin.click('#signin-protocol-saml');
  await admin.wait(`document.querySelector('#signin-form-samlSigningCertificate')`, 'the SAML settings');
  check('sign-in settings: SAML asks for the identifier and certificate, not a client ID, and suggests the console origin',
    !(await admin.exists('#signin-form-clientId')) && (await admin.eval(`document.querySelector('#signin-form-samlEntityId').value`)) === server.url && /AuthnInstant/.test(await admin.text('#signin-protocol-notes')));
  check('sign-in settings: the unsaved SAML form offers no OpenID Connect certificate preparation',
    !(await admin.exists('[data-action=signin-prepare]')) && (await admin.visible('#signin-form-samlSigningCertificate')));
  await look(admin, 'signin-settings-saml-form');
  await admin.fill('#signin-form-tenantId', server.signIn.tenantId);
  await admin.click('#signin-protocol-oidc');
  await admin.wait(`document.querySelector('#signin-form-clientId')`, 'the OpenID Connect settings');
  check('sign-in settings: switching protocol keeps the tenant ID typed before', (await admin.eval(`document.querySelector('#signin-form-tenantId').value`)) === server.signIn.tenantId);
  await admin.fill('#signin-form-tenantId', server.signIn.tenantId);
  await admin.fill('#signin-form-clientId', server.signIn.clientId);
  await admin.fill('#signin-form-ownPassword', 'not-the-password-123');
  await admin.click('#signin-form-submit');
  await admin.wait(`/password is wrong/i.test(document.querySelector('#signin-form-ownPassword-error')?.textContent || '')`, 'the refusal at the password field');
  check('sign-in settings: a wrong password saves nothing and returns focus to the cleared, marked field',
    !(await config()).tenantId && await admin.eval(`(() => {
      const field = document.querySelector('#signin-form-ownPassword');
      return field.value === '' && field === document.activeElement && field.getAttribute('aria-invalid') === 'true'
        && !document.querySelector('#signin-form-error').textContent.trim();
    })()`), await admin.text('#signin-form-ownPassword-error'));
  await sleep(6500); // the wrong password counted against the sign-in limit
  await admin.fill('#signin-form-ownPassword', ADMIN.password);
  await admin.click('#signin-form-submit');
  await admin.wait(`document.querySelector('[data-action=signin-prepare]') && !document.querySelector('[data-action=signin-prepare]').disabled`, 'the saved settings');
  await admin.wait(`document.activeElement?.dataset.action === 'signin-prepare'`, 'focus on the next step after saving the registration');
  check('sign-in settings: completed registration collapses without hiding the next step', await admin.eval(`document.querySelector('#signin-form-tenantId')?.closest('details')?.open === false`) && await admin.visible('[data-action=signin-prepare]'));
  const saved = await config();
  check('sign-in settings: saved, still off, local sign-in for local administrators only', saved.tenantId === server.signIn.tenantId && saved.clientId === server.signIn.clientId && saved.localSignIn === 'break_glass_only' && !saved.active, JSON.stringify(saved));

  /** A dialog of one change, confirmed with the local password. */
  const confirmWithPassword = async (p, action, name) => {
    await p.click(`[data-action=${action}]`);
    await p.wait(`document.querySelector('#modal').open && document.querySelector('#confirm-form-ownPassword')`, `the dialog of ${action}`);
    if (name) await look(p, name);
    await p.fill('#confirm-form-ownPassword', ADMIN.password);
    await p.click('#confirm-form-submit');
    await p.wait(`document.querySelector('#modal').open===false`, `the dialog of ${action} to close`);
  };
  await confirmWithPassword(admin, 'signin-prepare', 'signin-dialog-prepare');
  await admin.wait(`document.querySelector('#signin-prepared')`, 'the prepared certificate');
  const prepared = (await config()).prepared;
  check('sign-in settings: the prepared certificate is shown with its thumbprint and can be downloaded', !!prepared && (await admin.text('#signin-prepared')).includes(prepared.thumbprint) && (await admin.exists('#main a[download="vernimp-sign-in-next.cer"]')), await admin.text('#signin-prepared'));
  await fixture('sign-in-register');

  const startTest = async () => {
    await admin.wait(`!document.querySelector('[data-action=signin-test]').disabled`, 'the test button');
    await admin.click('[data-action=signin-test]');
    await admin.wait(`document.querySelector('.sign-in-wait')`, 'the page to wait for Microsoft');
  };
  await startTest();
  const slowReturn = await directory(adminContext);
  const { targetId } = (await slowReturn.cdp('Target.getTargetInfo')).targetInfo;
  const returnTarget = async () => (await admin.cdp('Target.getTargets')).targetInfos.find((t) => t.targetId === targetId);
  check('sign-in test: the directory window has no handle on the console', await slowReturn.eval('window.opener === null'));
  // Let the server record the result while the browser is still waiting for the callback response.
  const { promise: held, resolve: releaseReturn } = Promise.withResolvers();
  await slowReturn.rules([{ match: (u) => u === `${server.url}/api/v1/auth/entra/callback`, holdResponse: held }]);
  try {
    // Let the click navigate after DevTools has returned from evaluating this expression.
    await slowReturn.eval(`setTimeout(() => [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Otto Operator').click(), 0)`);
    await admin.wait(`document.querySelector('#signin-test-error')?.textContent`, 'the refusal of the test');
    check('sign-in test: the console receives the refusal while the window is still at Microsoft', (await returnTarget())?.url.startsWith('https://localhost:'));
    const unsafe = admin.problems.filter((p) => p.includes('Unsafe attempt to initiate navigation'));
    check('sign-in test: the console can report a refusal before the popup returns without a browser error', unsafe.length === 0, unsafe.join(' | '));
  } finally {
    releaseReturn();
  }
  await wait(async () => !(await returnTarget()), 'the Microsoft window to close after returning');
  check('sign-in test: an account without the administrator role does not pass, and the page says why', /admin/i.test(await admin.text('#signin-test-error')) && !(await config()).canActivate, await admin.text('#signin-test-error'));
  await startTest();
  await look(admin, 'signin-settings-waiting');
  // The page reads its data again every half minute. Here the answer differs, as after a change elsewhere.
  await admin.rules([{ match: (u) => u.endsWith('/api/v1/auth/entra/config'), rewrite: (j) => ({ ...j, directorySessionMinutes: 61 }) }]);
  await sleep(32000);
  check('waiting for Microsoft: the page does not draw itself again and drop the wait', await admin.exists('.sign-in-wait'));
  await admin.rules([]);
  await choose(adminContext, 'Ada Admin');
  await admin.wait(`/Last successful test/.test(document.querySelector('#signin-tested')?.textContent||'')`, 'the successful test');
  check('sign-in test: an administrator account passes, and it can be switched on', (await config()).canActivate);
  // A role change can invalidate the saved proof during a retest. Exercise
  // a real refusal, with a configuration response that has lost the proof.
  await admin.rules([{ match: (u) => u.endsWith('/api/v1/auth/entra/config'), rewrite: (j) => ({ ...j, canActivate: false, testedAt: null }) }]);
  try {
    await startTest();
    await choose(adminContext, 'Otto Operator');
    await admin.wait(`document.querySelector('#signin-test-error')?.textContent && document.querySelector('[data-action=signin-activate]')?.disabled`, 'failed retest with refreshed approval state');
    check('sign-in retest: the old test is no longer offered for activation', !(await admin.text('#signin-tested')).includes('Last successful test') &&
      !/Nothing was changed/.test(await admin.text('#signin-test-error')));
  } finally {
    await admin.rules([]);
  }
  await startTest();
  await choose(adminContext, 'Ada Admin');
  await admin.wait(`!document.querySelector('[data-action=signin-activate]').disabled`, 'renewed sign-in test');
  await look(admin, 'signin-settings-tested');
  await confirmWithPassword(admin, 'signin-activate', 'signin-dialog-activate');
  await admin.wait(`document.querySelector('#signin-state')?.textContent.trim()==='On'`, 'the state On');
  check('sign-in settings: on, with the certificate in use', (await config()).active && (await admin.exists('#signin-certificate')));
  await look(admin, 'signin-settings-on');

  // ===========================================================================================
  // S2. A person of the directory signs in.
  // ===========================================================================================
  const person = await browser.newPage({ context: personContext });
  const gate = async () => {
    await person.goto(server.url + '/');
    await person.wait(`document.querySelector('#sign-in-microsoft')`, 'the sign-in page with the Microsoft button');
  };
  await gate();
  check('sign-in page: the Microsoft button comes first; the name and password form is behind a link that says who it is for', !(await person.visible('#signin-username')) && /Local administrator sign-in/.test(await person.text('#gate [data-action=show-local-sign-in]')), await person.text('#gate-body'));
  await look(person, 'gate-microsoft');
  await person.click('[data-action=show-local-sign-in]');
  check('sign-in page: the link opens the local form and says that only local administrators can use it', (await person.visible('#signin-username')) && /Only local administrators/.test(await person.text('#sign-in-form')));
  await look(person, 'gate-microsoft-local-open');

  /** Presses the button on the sign-in page and picks the account at the directory: a whole-page round trip. */
  const signInAs = async (who, atTheDirectory = async () => {}) => {
    await person.click('#sign-in-microsoft');
    await person.wait(`location.hostname==='localhost' && [...document.querySelectorAll('button')].some(b=>b.textContent.trim()===${JSON.stringify(who)})`, `the account ${who} at the directory`);
    await atTheDirectory();
    await person.clickText(who);
    await person.wait(`location.hostname==='127.0.0.1' && (document.querySelector('#shell')?.hidden===false || document.querySelector('#sign-in-problem'))`, 'the console after the sign-in');
  };
  await signInAs('Ada Admin');
  check('sign-in: the person is in the console, and the address carries nothing from the sign-in', (await person.visible('#shell')) && /Ada/.test(await person.text('#operator')) && !(await person.eval('location.search')), await person.text('#operator'));
  check('sign-in: the header shows the administrator role and source', /Administrator.*Microsoft Entra/.test(await person.text('#operator-access')));
  const ada = (await users()).find((u) => u.source === 'entra' && /ada/i.test(u.name));
  check('sign-in: the person is a user of the directory with the role of the app role', ada?.role === 'admin', JSON.stringify(ada));
  await hash(person, 'settings/users');
  check('users: the list uses the same Microsoft Entra label as the header', /Microsoft Entra/.test(await person.eval(`[...document.querySelectorAll('#main tr')].find(r=>r.textContent.includes(${JSON.stringify(ada.name)}))?.textContent||''`)));

  // ===========================================================================================
  // S3. Changes of that person are confirmed at Microsoft, not with a password.
  // ===========================================================================================
  await hash(person, 'settings/users/new');
  check('new user (Microsoft): no password to confirm with, and the dialog says a Microsoft window opens', !(await person.exists('#user-form-ownPassword')) && /opens a Microsoft window/.test(await person.text('#modal')));
  await person.fill('#user-form-username', 'night-operator');
  await person.fill('#user-form-role', 'operator');
  await person.fill('#user-form-password', 'a-night-operator-password-1');
  await person.fill('#user-form-repeat', 'a-night-operator-password-1');
  await person.click('#user-form-submit');
  await person.wait(`document.querySelector('.sign-in-wait')`, 'the page to wait for Microsoft');
  await look(person, 'confirm-waiting-form');
  await choose(personContext, 'Ada Admin');
  await person.wait(`location.hash==='#settings/users'`, 'the user list');
  check('new user (Microsoft): created after signing in again', (await users()).some((u) => u.name === 'night-operator'));

  // The new session must confirm its first approval at Microsoft, even though
  // the old session just confirmed the creation of a user.
  await person.click('#sign-out');
  await person.wait(`!document.querySelector('#gate').hidden && document.querySelector('#sign-in-microsoft')`, 'the sign-in page after sign-out');
  await signInAs('Ada Admin');

  // The earlier renewal walk leaves this certificate due. Move the fixture's
  // CA window forward so approval here doesn't start a competing issuance.
  const certificatePath = `/api/v1/certificates/${ids.prodCertId}`;
  await fixture(`renewal-window?${new URLSearchParams({ certificate: ids.prodCertId })}`);
  await wait(async () => {
    const certificate = await get(certificatePath);
    const session = await get('/api/v1/session');
    return Date.parse(certificate.renewalStartsAt) > Date.parse(session.serverTime);
  }, 'the future CA renewal window');
  await hash(person, `certificates/${ids.prodCertId}`);
  await person.click('[data-action=standing-approval]');
  await person.wait(`document.querySelector('#standing-form')`, 'the standing-approval form');
  check('standing approval (Microsoft): no password field, and the dialog says a Microsoft window opens', !(await person.exists('#standing-form-ownPassword')) && /opens a Microsoft window/.test(await person.text('#modal')));
  await person.eval(`document.querySelectorAll('#standing-form [name=bindingIds]').forEach(b=>b.checked||b.click())`);
  await person.fill('#standing-form-reason', 'Check: given by a person of the directory');
  await look(person, 'dialog-standing-approval-microsoft');
  await person.click('#standing-form-submit');
  await person.wait(`document.querySelector('.sign-in-wait')`, 'the page to wait for Microsoft');
  await look(person, 'dialog-standing-approval-waiting');
  // Somebody else at the Microsoft window is not this person.
  await choose(personContext, 'Otto Operator');
  await person.wait(`/\\w/.test(document.querySelector('#standing-form-error')?.textContent||'') && !/Working/.test(document.querySelector('#standing-form-error').textContent)`, 'the refusal');
  check('standing approval (Microsoft): confirming with another account approves nothing, and says so', !(await standingFor(ada.id)), await person.text('#standing-form-error'));
  await person.click('#standing-form-submit');
  await choose(personContext, 'Ada Admin');
  await person.wait(`document.querySelector('#modal').open===false`, 'the dialog to close');
  check('standing approval (Microsoft): given after signing in again, in the person\'s name', !!(await standingFor(ada.id)), JSON.stringify(await standingFor()));

  // The recent directory confirmation covers the next explicitly approved action.
  await askAgain('1h');
  await hash(person, `certificates/${ids.prodCertId}`);
  await openReissue(person);
  await confirmDialog(person, 'Renew Production shop now');
  check('approval dialog (Microsoft): shows recent directory confirmation with no password or typed name', !(await person.exists('#approval-confirm')) && !(await person.exists('#approval-password')) && /Confirmed \d\d:\d\d at Microsoft/.test(await person.text('#modal')), await person.text('#modal'));
  await person.click('#action-submit');
  const result = await person.wait(`document.querySelector('#action-error')?.textContent || document.querySelector('#modal').open===false`, 'the reissue request to finish', 60000);
  if (typeof result === 'string') throw new Error(`Microsoft reissue was refused: ${result}`);
  const forced = (await get('/api/v1/approvals')).approvals.find((a) => a.kind === 'single_use' && a.action === 'reissue_deliver' && a.createdBy === ada.id);
  check('approval dialog (Microsoft): reissue uses the approval from the recent confirmation', forced?.state === 'used', JSON.stringify(forced));
  await askAgain('always');

  // A single-use approval the person has given and nothing has spent yet: the page has no button that
  // leaves one behind, so it is made with the console's own calls and confirmation.
  // The wait is shown outside the page: its reload after the last action would drop a wait inside it.
  await person.eval(`(()=>{const V=window.Vernimp; const body={kind:'single_use',action:'force_renew',objects:[{type:'certificate',id:${JSON.stringify(ids.prodCertId)}}],expiresInMinutes:60};
    window.__given=V.confirm.proof({route:'reauthApproval',body,host:document.body.appendChild(document.createElement('div'))}).then(p=>V.api.call('createApproval',{body:{...body,...p},idempotencyKey:crypto.randomUUID()})); return true})()`);
  await choose(personContext, 'Ada Admin');
  const single = await person.eval('window.__given');
  check('single-use approval (Microsoft): confirmed at Microsoft and not yet spent', single?.state === 'active' && single.createdBy === ada.id, JSON.stringify(single));

  // Cancelled at Microsoft: nothing changes.
  await hash(person, 'settings/signin');
  await person.click('[data-action=signin-deactivate]');
  await person.wait(`document.querySelector('#modal').open && document.querySelector('#confirm-form')`, 'the dialog to switch off');
  check('switch off (Microsoft): no password field, and a warning that the person is signed out too', !(await person.exists('#confirm-form-ownPassword')) && /you included/.test(await person.text('#modal')));
  await person.click('#confirm-form-submit');
  await choose(personContext, 'Cancel');
  await person.wait(`/Nothing was changed/.test(document.querySelector('#confirm-form-error')?.textContent||'')`, 'the refusal');
  check('switch off (Microsoft): cancelled at Microsoft leaves it on and says nothing was changed', (await config()).active, await person.text('#confirm-form-error'));
  await look(person, 'confirm-cancelled');
  await person.key('Escape', 27);

  // ===========================================================================================
  // S4. An administrator disables that person: both lists before, one alert per standing approval after.
  // ===========================================================================================
  await hash(admin, 'settings/users');
  const openDisable = async () => {
    await admin.click(`[data-action=disable-user][data-id="${ada.id}"]`);
    await admin.wait(`document.querySelector('#modal').open && document.querySelector('#confirm-form-ownPassword')`, 'the disable dialog');
  };
  await openDisable();
  check('disable: before confirming, the dialog lists what is revoked and what stays in force', (await admin.eval(`document.querySelectorAll('#disable-single li').length`)) === 1 && (await admin.eval(`document.querySelectorAll('#disable-standing li').length`)) === 1 && /Production shop/.test(await admin.text('#disable-standing')), await admin.text('#modal'));
  await look(admin, 'dialog-disable-user');
  await admin.fill('#confirm-form-ownPassword', ADMIN.password);
  await admin.click('#confirm-form-submit');
  await admin.wait(`document.querySelector('#modal').open===false`, 'the disable dialog to close');
  const approvalsAfter = (await get('/api/v1/approvals')).approvals;
  check('disable: the person is disabled, the unspent approval is revoked, the standing one stays', (await users()).find((u) => u.id === ada.id)?.disabled === true && approvalsAfter.find((a) => a.id === single.id)?.state === 'revoked' && !!(await standingFor(ada.id)));
  await wait(async () => (await openAlerts()).length === 1, 'the approver_disabled alert');
  await hash(admin, 'alerts');
  check('alerts: the disabled approver is one alert that names the certificate and leads to its approval', /Production shop/.test(await admin.text('[data-alert=approver_disabled]')) && await admin.exists('[data-alert=approver_disabled] a[href^="#approvals"]'), await admin.text('[data-alert=approver_disabled]'));
  await look(admin, 'alerts-approver-disabled');

  // The person's open page learns it at its next request; signing in again does not work.
  await person.eval(`location.hash='#overview'`);
  await person.wait(`document.querySelector('#sign-in-microsoft') && !document.querySelector('#gate').hidden`, 'the session to have ended');
  check('disabled person: the open page says the session ended and offers to sign in again in a window', /Your session ended/.test(await person.text('#gate')) && (await person.eval(`document.querySelector('#sign-in-microsoft').tagName`)) === 'BUTTON');
  await look(person, 'gate-session-ended-microsoft');
  await person.click('#sign-in-microsoft');
  const refused = await directory(personContext);
  await refused.wait(`[...document.querySelectorAll('button')].some(b=>b.textContent.trim()==='Ada Admin')`, 'the accounts at the directory');
  check('disabled person: the sign-in window has no handle on the console', await refused.eval('window.opener === null'));
  await refused.clickText('Ada Admin');
  await refused.wait(`location.hostname==='127.0.0.1' && document.querySelector('#sign-in-problem')?.textContent`, 'the refusal of the disabled person');
  check('disabled person: signing in is refused in words, and the page behind keeps waiting', /disabled/i.test(await refused.text('#sign-in-problem')) && /Your session ended/.test(await person.text('#gate')), await refused.text('#sign-in-problem'));
  await look(refused, 'gate-refused-disabled');
  await refused.close();

  // Another administrator gives the standing approval again: the alert closes.
  await hash(admin, `certificates/${ids.prodCertId}`);
  await admin.click('[data-action=standing-approval]');
  await admin.wait(`document.querySelector('#standing-form')`, 'the standing-approval form');
  if (await admin.exists('#standing-form-ownPassword')) await admin.fill('#standing-form-ownPassword', ADMIN.password);
  await admin.eval(`document.querySelectorAll('#standing-form [name=bindingIds]').forEach(b=>b.checked||b.click())`);
  await admin.click('#standing-form-submit');
  await admin.wait(`document.querySelector('#modal').open===false`, 'the dialog to close');
  await wait(async () => (await openAlerts()).length === 0, 'the alert to close');
  check('replaced: a new standing approval by another administrator closes the alert', !(await standingFor(ada.id)) && !!(await standingFor()));

  await hash(admin, 'settings/users');
  await confirmWithPassword(admin, `enable-user][data-id="${ada.id}"`, 'dialog-enable-user');
  check('enable: the person may sign in again', (await users()).find((u) => u.id === ada.id)?.disabled === false);

  // The page that was waiting carries on when the person signs in again.
  await person.click('#sign-in-microsoft');
  await choose(personContext, 'Ada Admin').catch(async (error) => {
    // The window closes as soon as the waiting page sees the session, which can be before it is gone from the list.
    if (!(await person.visible('#shell'))) throw error;
  });
  await person.wait(`document.querySelector('#shell').hidden===false && document.querySelector('#gate').hidden`, 'the page to carry on');
  check('ended session: signing in again in the window brings the same page back', /Ada/.test(await person.text('#operator')));

  // ===========================================================================================
  // S4b. Platform updates: check, prepare and install. The development server's stand-in plays the
  // release source and the root updater; the service in between is the real one.
  // ===========================================================================================
  await fixture('update-offer');
  const stateIs = (p, words) => p.wait(`document.querySelector('#update-state')?.textContent.includes(${JSON.stringify(words)})`, `the update state ${words}`, 15000);
  const offered = (p) => p.eval(`[...document.querySelectorAll('#update-actions button:not([disabled])')].map(b=>b.textContent.trim()).join('|')`);
  const waiting = async () => !(await dev.control('POST', '/fixture/update-root'))?.error;
  await hash(admin, 'settings/updates');
  await stateIs(admin, 'Ready to check');
  check('updates: with a release source and nothing known yet, the only step is to check', (await offered(admin)) === 'Check for updates', await offered(admin));
  await admin.click('[data-action=update-check]');
  await stateIs(admin, 'Update available');
  check('updates: after the check the newer release is shown and can be prepared, not installed', (await offered(admin)) === 'Download & verify|Check again' && /2\.0\.0/.test(await admin.text('#main')), await offered(admin));
  await admin.click('.update-notes summary');
  check('updates: notes are available before download and markup stays text',
    (await admin.text('.update-notes summary')).includes('Release notes for 2.0.0') &&
    (await admin.text('.update-notes-text')).includes('<em>Plain text</em>') && !(await admin.exists('.update-notes em')));
  await look(admin, 'updates-available');
  await admin.click('[data-action=update-prepare]');
  await stateIs(admin, 'Preparing');
  const preparing = await fixture('update-root');
  check('updates: Prepare asks the updater for exactly that release, and the page says it is at work with nothing to press', preparing.action === 'prepare' && preparing.version === '2.0.0' && !(await admin.exists('#update-actions')) && /downloading and checking/.test(await admin.text('#update-step')), JSON.stringify(preparing));
  await look(admin, 'updates-preparing');
  await fixture('update-finish');
  await stateIs(admin, 'Ready to install');
  check('updates: the page follows the updater by itself to a prepared release with Install and Cancel, and says why there is no check', (await offered(admin)) === 'Review installation|Cancel prepared release' && /No new check runs/.test(await admin.text('#update-no-step')), await offered(admin));
  check('updates: refresh, install and cancel align on the same row', await admin.eval(`(() => {
    const rects = [...document.querySelectorAll('.update-panel [data-action="update-refresh"], #update-actions button')].map(b => b.getBoundingClientRect());
    return rects.length === 3 && rects.every(r => r.height > 0 && Math.abs(r.top - rects[0].top) < 1 && Math.abs(r.bottom - rects[0].bottom) < 1);
  })()`));
  await look(admin, 'updates-prepared');

  await admin.click('[data-action=update-cancel]');
  await stateIs(admin, 'Cancelling');
  check('updates: until the updater has taken it, the page says it is cancelling, not downloading', /discard the prepared release/.test(await admin.text('#update-step')) && !/downloading/i.test(await admin.text('#update-state') + await admin.text('#update-step')), await admin.text('#update-step'));
  await hash(person, 'settings/updates');
  await stateIs(person, 'Cancelling');
  check('updates: a second administrator sees the pending cancellation', !(await person.exists('.update-track [aria-current=step]')));
  await hash(person, 'overview');
  const cancelling = await fixture('update-root');
  await stateIs(admin, 'Update available');
  check('updates: Cancel asks the updater to discard exactly that release, and it can be prepared again', cancelling.action === 'cancel' && cancelling.version === '2.0.0' && (await offered(admin)) === 'Download & verify|Check again', `${JSON.stringify(cancelling)} ${await offered(admin)}`);
  await admin.click('[data-action=update-prepare]');
  await stateIs(admin, 'Preparing');
  await fixture('update-root');
  await fixture('update-finish');
  await stateIs(admin, 'Ready to install');

  await admin.click('[data-action=update-install]');
  await admin.wait(`document.querySelector('#modal').open && document.querySelector('#confirm-form-ownPassword')`, 'the install dialog');
  const installText = await admin.text('#modal');
  check('install (local): the dialog explains the backup and release verification and asks for the password',
    /backs up its database/.test(await admin.text('#install-effects')) &&
      /checks the archive and verifies the signature if signing keys are configured/.test(installText) &&
      /Your VERNIMP password/.test(installText) && /fresh confirmation/.test(installText) &&
      await admin.eval(`!!document.querySelector('#confirm-form-ownPassword[type=password][autocomplete=current-password]')`), installText);
  await look(admin, 'updates-dialog-install');
  await admin.key('Escape', 27);
  check('install (local): closing the dialog asks the updater for nothing', !(await waiting()));

  await hash(person, 'settings/updates');
  await stateIs(person, 'Ready to install');
  await person.click('[data-action=update-install]');
  await person.wait(`document.querySelector('#modal').open && document.querySelector('#confirm-form')`, 'the install dialog');
  check('install (Microsoft): no password field, and the dialog says a Microsoft window opens', !(await person.exists('#confirm-form-ownPassword')) && /opens a Microsoft window/.test(await person.text('#modal')));
  await person.click('#confirm-form-submit');
  await person.wait(`document.querySelector('.sign-in-wait')`, 'the dialog to wait for Microsoft');
  await look(person, 'updates-dialog-install-waiting');
  check('install (Microsoft): nothing is asked of the updater before the person has signed in again', !(await waiting()));
  await choose(personContext, 'Ada Admin');
  await person.wait(`document.querySelector('#modal').open===false`, 'the install dialog to close');
  await stateIs(person, 'Installing');
  const installing = await fixture('update-root');
  check('install (Microsoft): confirmed for exactly this release', installing.action === 'install' && installing.version === '2.0.0', JSON.stringify(installing));
  await person.wait(`document.querySelector('#update-hold-state') && document.querySelector('#update-banner')`, 'the hold as the server reports it', 15000);
  check('install: the page shows the hold and its effects as the server reports them, and offers no step', /renewals/.test(await person.text('#main')) && !(await person.exists('#update-actions')), await person.text('#main'));
  await look(person, 'updates-installing');
  await fixture('update-finish');
  await stateIs(person, 'Update complete');
  await person.wait(`!document.querySelector('#update-hold-state')`, 'the hold to end');
  check('install: the page follows to Update complete with the new installed version', /2\.0\.0/.test(await person.text('#main')) && (await offered(person)) === 'Reload console|Check again', await offered(person));
  await look(person, 'updates-complete');

  // ===========================================================================================
  // S5. Microsoft cannot be reached: the sign-in page says so and the local way in is open.
  // ===========================================================================================
  await person.click('#sign-out');
  await person.wait(`document.querySelector('#sign-in-microsoft')`, 'the sign-in page');
  // The browser reaches the directory; the server no longer does when it comes to fetch the token.
  await signInAs('Ada Admin', () => fixture('directory-down'));
  check('directory down: the page says once that Microsoft cannot be reached and shows the local form', (await person.eval(`(document.querySelector('#gate-body').textContent.match(/cannot reach Microsoft/g)||[]).length`)) === 1 && (await person.visible('#signin-username')) && !(await person.visible('#shell')), await person.text('#gate-body'));
  await look(person, 'gate-directory-down');
  await signIn(person, ADMIN);
  check('directory down: a local administrator gets in', await person.visible('#shell'));
  await person.click('#sign-out');
  await person.wait(`document.querySelector('#sign-in-microsoft')`, 'the sign-in page');
  await fixture('directory-up');

  // ===========================================================================================
  // S6. Switched off again.
  // ===========================================================================================
  await hash(admin, 'settings/signin');
  await confirmWithPassword(admin, 'signin-deactivate', 'signin-dialog-deactivate');
  await admin.wait(`document.querySelector('#signin-state')?.textContent.trim()==='Off'`, 'the state Off');
  check('switch off: off, and the certificate is kept', !(await config()).active && (await admin.exists('#signin-certificate')));
  await person.goto(server.url + '/');
  await person.wait(`document.querySelector('#sign-in-form')`, 'the plain sign-in page');
  check('switched off: the sign-in page is the name and password form again', !(await person.exists('#sign-in-microsoft')) && (await person.visible('#signin-username')));

  // Use only the disposable server's freshly generated public RSA certificate as
  // a form fixture. No identity provider is contacted or activated here.
  const pem = await admin.eval(`(async () => {
    const response = await fetch('/api/v1/auth/entra/credential');
    if (!response.ok) throw new Error('test certificate unavailable');
    const der = new Uint8Array(await response.arrayBuffer());
    return '-----BEGIN CERTIFICATE-----\\n' + btoa(String.fromCharCode(...der)) + '\\n-----END CERTIFICATE-----';
  })()`);
  const previous = await config();
  const edit = 'details[data-detail="signin-registration"] > summary';
  await admin.click(edit);
  await admin.click('#signin-protocol-saml');
  await admin.fill('#signin-form-samlSigningCertificate', pem);
  await admin.fill('#signin-form-loginLabel', 'Staff access');
  await admin.fill('#signin-form-ownPassword', ADMIN.password);
  await admin.click('#signin-form-submit');
  await admin.wait(`document.querySelector('#signin-entity-id') && document.activeElement?.dataset.action === 'signin-test'`, 'saved SAML settings');
  await admin.goto(server.url + '/#settings/signin');
  await admin.wait(`document.querySelector('#signin-entity-id')`, 'reloaded SAML settings');
  const saml = await config();
  check('SAML: the saved identifier, label and public fingerprint agree after reload',
    saml.protocol === 'saml' && !saml.active && !saml.canActivate && saml.prepared?.sha256 === previous.certificate.sha256 &&
    (await admin.text('#signin-entity-id')) === server.url && (await admin.text('#signin-button-label')) === 'Staff access' &&
    (await admin.text('[data-detail=saml-signing-key] code')) === previous.certificate.sha256);
  check('SAML: testing is available, activation and OIDC key preparation are not',
    await admin.exists('[data-action=signin-test]:enabled') && await admin.exists('[data-action=signin-activate]:disabled') && !(await admin.exists('[data-action=signin-prepare]')));
  await look(admin, 'signin-settings-saml-saved');

  // Leave the same inactive OIDC configuration for the rest of the walk.
  await admin.click(edit);
  await admin.click('#signin-protocol-oidc');
  await admin.fill('#signin-form-loginLabel', previous.loginLabel || '');
  await admin.fill('#signin-form-ownPassword', ADMIN.password);
  await admin.click('#signin-form-submit');
  await admin.wait(`document.querySelector('#signin-certificate')`, 'the retained OIDC certificate');
  const restored = await config();
  check('switching back keeps the OIDC certificate and requires a new test', restored.protocol === 'oidc' &&
    restored.certificate?.sha256 === previous.certificate.sha256 && !restored.canActivate && !restored.active);
  const problems = [...admin.problems, ...person.problems].filter((p) => !p.includes('Failed to load resource'));
  check('sign-in: no script error, CSP violation or console error', problems.length === 0, problems.join(' | '));
  await admin.close();
  await person.close();
  await browser.disposeContext(adminContext);
  await browser.disposeContext(personContext);
}
