// Console editors against the loopback development server. All credentials are disposable fixtures.
import { missedFields } from './reach.mjs';

export async function dialogsWalk({ page, get, check, hash, server, dev, selectLabel, signIn, submitForm, confirmDialog, ADMIN, CONTRAST }) {
  const widthModes = [1280, 390];
  const moreTrigger = '#main [popovertarget="access-more"]';
  const nativeClose = async () => {
    for (let press = 0; press < 3; press++) await page.key('Escape', 27);
    // CDP key events stay cancelable on some browser builds. Cover the same
    // native close event deterministically on those builds as well.
    await page.eval(`document.querySelector('#modal').close()`);
    // The open flag clears before the close event parks the non-secret draft.
    await page.wait(`!document.querySelector('#modal').open && !document.querySelector('#modal-body .editor')`,
      'the native close handler to finish before reopening the draft');
  };
  const fieldPlacement = async (label, left, right) => {
    const layout = await page.eval(`(() => {
      // A form without columns counts as the left one.
      const column = (selector) => document.querySelector(selector)?.closest('[data-editor-column], .editor-fields')?.dataset.editorColumn || 'left';
      const fields = document.querySelector('.editor-fields');
      const placements = [['left', ${JSON.stringify(left)}], ['right', ${JSON.stringify(right)}]];
      return { viewport: [innerWidth, innerHeight], overflowY: fields.scrollHeight - fields.clientHeight,
        misplaced: placements.flatMap(([side, fields]) => fields.filter(selector => column(selector) !== side)) };
    })()`);
    check(label, layout.viewport.join('x') === '1280x900' && layout.overflowY <= 1 && !layout.misplaced.length, JSON.stringify(layout));
  };
  const layouts = async (name) => {
    for (const width of widthModes) {
      await page.size(width, width === 390 ? 844 : 900);
      await page.eval(`document.querySelector('.editor-fields')?.scrollTo(0, 0)`);
      for (const theme of ['light', 'dark']) {
        await page.scheme(theme);
        const layout = await page.eval(`(() => {
          const modal = document.querySelector('#modal');
          const columns = modal.querySelector('.editor-columns');
          return { columns: columns ? getComputedStyle(columns).gridTemplateColumns.split(' ').length : 0,
            overflow: modal.open && modal.scrollWidth > modal.clientWidth + 1,
            pageOverflow: document.documentElement.scrollWidth > innerWidth,
            horizontalClip: modal.open && modal.getBoundingClientRect().right > innerWidth };
        })()`);
        check(`${name} ${theme} ${width}px fits the viewport`, !layout.overflow && !layout.pageOverflow && !layout.horizontalClip
          && (!layout.columns || layout.columns === (width === 390 ? 1 : 2)), JSON.stringify(layout));
        if (name === 'certificate-new' && width === 390) {
          check(`certificate preview follows the fields at 390px in ${theme}`, await page.eval(`document.querySelector('#plan-preview').getBoundingClientRect().top
            >= document.querySelector('#certificate-form-environment').getBoundingClientRect().bottom`));
        }
        const contrast = await page.eval(CONTRAST);
        check(`${name} ${theme} ${width}px text contrast`, contrast.bad.length === 0, contrast.bad.join(' | '));
        await page.shot(`editors-${name}-${theme}-${width}`);
        if (name === 'connection') {
          // Focus alone does not scroll to a button that already has it. At the lower edge the menu has to open upwards.
          await page.eval(`(() => { const more = document.querySelector(${JSON.stringify(moreTrigger)}); more.scrollIntoView({ block: 'end' }); more.focus(); })()`);
          await page.key('Enter', 13, '\r');
          const menu = '#access-more:popover-open';
          check(`More opens the credential action at ${width}px in ${theme}`, await page.visible(`${menu} [data-action=replace-connection]`));
          check(`the open menu fits the viewport at ${width}px in ${theme}`, await page.eval(`(() => {
            const box = document.querySelector(${JSON.stringify(menu)})?.getBoundingClientRect();
            return !!box && box.left >= 0 && box.right <= innerWidth && box.top >= 0 && box.bottom <= innerHeight;
          })()`));
          await page.shot(`editors-connection-more-${theme}-${width}`);
          await page.key('Escape', 27);
          check(`Escape closes More at ${width}px in ${theme}`, await page.eval(`!document.querySelector(${JSON.stringify(menu)}) && document.activeElement.matches(${JSON.stringify(moreTrigger)})`));
        }
      }
    }
    await page.size(1280, 900);
  };

  const lab = (await get('/api/v1/connection-profiles')).connectionProfiles.find((p) => p.name === 'Lab firewall');
  await hash(page, 'settings/connections');
  check('legacy connection list bookmark leads to Systems, which lists the connection', await page.eval(`location.hash==='#systems' && [...document.querySelectorAll('#main tbody a')].some((a) => a.textContent === 'Lab firewall')`));
  await layouts('systems');
  // A system with a menu for its connection. The answer is the one of a connection nobody signed in to yet.
  await page.rules([{ match: (url, method) => url.endsWith('/api/v1/connection-profiles') && method === 'GET', rewrite: (body) => ({
    ...body, connectionProfiles: body.connectionProfiles.map((p) => p.id === lab.id ? { ...p, deviceIdentity: '', status: 'ok' } : p) }) }]);
  try {
    await hash(page, `consumers/connections/${lab.id}`);
    check('a connection awaiting first contact has no device identity or working state', await page.eval(`(() => {
      const facts = document.querySelector('#system-access, details:has([data-action=test-connection])').textContent.replace(/\\s+/g, ' ');
      return /State\\s*Not contacted yet/.test(facts) && /Identity\\s*Recorded at the first contact/.test(facts) && !/working/i.test(facts);
    })()`), await page.text('#main'));
    await layouts('connection');
  } finally {
    await page.rules([]);
  }
  await hash(page, 'settings/connections/new');
  await page.wait(`document.querySelector('#connection-form')`, 'the bookmarked connection dialog');
  check('legacy connection create bookmark redirects and opens its dialog', await page.eval(`location.hash==='#consumers/connections/new' && document.querySelector('#modal').open`));
  await selectLabel(page, '#connection-form-adapter', 'Microsoft Entra Application Proxy');
  const guidance = await page.text('#connection-form');
  check('Entra prerequisites appear before saving IDs', ['Application.ReadWrite.OwnedBy', 'admin consent', 'service principal', 'public certificate'].every((term) => guidance.includes(term)));
  await layouts('entra-connection-setup');
  await page.fill('#connection-form-config_tenant_id', 'not-an-id');
  await page.click('#connection-form-submit');
  check('Entra validation explains the requested identifier', (await page.text('#connection-form-config_tenant_id-error')).includes('Directory (tenant) ID'));
  await selectLabel(page, '#connection-form-adapter', 'FortiGate');
  check('Changing the destination removes previous setup instructions', !(await page.text('#connection-form')).includes('Application.ReadWrite.OwnedBy'));
  await page.fill('#connection-form-host', 'firewall.example.test');
  await fieldPlacement('Add connection starts with every field in view at 1280 × 900',
    ['#connection-form-adapter', '#connection-form-environment', '#connection-form-host', '#connection-form-token'], []);
  await layouts('connection-new');
  await page.click('#connection-form-cancel');
  await page.click('[data-discard-edits]');
  await page.wait(`location.hash==='#systems' && !document.querySelector('#modal').open`, 'the systems after discarding');

  await hash(page, 'consumers/connections/new');
  await selectLabel(page, '#connection-form-adapter', 'FortiGate');
  await page.fill('#connection-form-name', 'Unused dialog connection');
  await page.check('#connection-form [name=environment][value=lab]');
  await page.fill('#connection-form-host', server.device.host);
  await page.fill('#connection-form-port', String(server.device.port));
  await page.fill('#connection-form-token', server.device.token);
  await page.check('#connection-form-allowLoopback');
  await page.wait("document.querySelector('#connection-form [data-approve-key]')", 'the device certificate', 7000);
  const inspection = page.requests.findLast((r) => r.url.includes('/connection-profiles/inspect-certificate'));
  check('certificate inspection excludes credentials even when already entered', !!inspection?.body &&
    Object.keys(JSON.parse(inspection.body)).sort().join(',') === 'adapter,allowLoopback,environment,host,port');
  await page.click('#connection-form-submit');
  check('a certificate read alone does not approve the public key',
    (await page.text('#connection-form-pins-error')).includes('Confirm the certificate first') &&
    await page.eval("document.activeElement.matches('[data-approve-key]:not(:checked)')"));
  await page.check('#connection-form [data-approve-key]');
  await page.fill('#connection-form-port', String(server.device.port === 65531 ? 65530 : 65531));
  check('changing the port discards the previous approval', !await page.exists('#connection-form [data-approve-key]'));
  await page.wait(`document.querySelector('#connection-form [data-manual-trust]')`, 'the read that fails at this port', 15000);
  await page.click('#connection-form [data-manual-trust]');
  await page.fill('#connection-form-pins', '1234');
  check('connection verification flags the short pin as it is entered', (await page.text('#connection-form-pins-error')).includes('64 hexadecimal'));
  await page.fill('#connection-form-pins', server.device.pin);
  check('a valid pin clears the error without a submit', !(await page.text('#connection-form-pins-error')));
  // Its help text is always shown, so manual trust in Add connection may scroll. Nothing may be out of reach.
  await layouts('connection-manual');
  const missed = await missedFields(page, 'connection-form', '#connection-form-pins');
  check('Add connection with manual trust: every field is reached by keyboard and by scrolling at 1280 × 900', !missed.length, missed.join(' | '));
  await page.click('#connection-form [data-field=trustedRootsPem] summary');
  await layouts('connection-manual-ca');
  await page.click('#connection-form [data-field=trustedRootsPem] summary');
  await page.fill('#connection-form-token', server.device.token);
  await page.click('#connection-form-submit');
  await page.wait(`/^#secure\\/system\\//.test(location.hash) && /could not be read/.test(document.querySelector('#main').textContent)`, 'the answer of the first sign-in', 30000);
  check('a connection that does not answer is kept, and the next page says so with its cause', /Unused dialog connection could not be read/.test(await page.text('#main')) && await page.exists('#main .cause, #main .secure-cause') && !(await page.text('#main')).includes(server.device.token));
  await layouts('connection-saved-not-working');
  const unused = (await get('/api/v1/connection-profiles')).connectionProfiles.find((p) => p.name === 'Unused dialog connection');
  await hash(page, `settings/connections/${unused.id}`);
  check('legacy connection detail bookmark opens the same connection', await page.eval(`location.hash===${JSON.stringify(`#consumers/connections/${unused.id}`)} && document.querySelector('#main h1')?.textContent.trim().startsWith('Unused dialog connection')`));
  await page.click('[data-action=change-management-address]');
  await page.wait(`document.querySelector('#change-address-pins')`, 'the form for another address');
  await layouts('connection-address');
  await page.check('#change-address-allowLoopback');
  await page.fill('#change-address-host', server.device.host);
  await page.wait(`document.querySelector('#change-address [data-manual-trust]')`, 'the read of the new address', 15000);
  await page.click('#change-address [data-manual-trust]');
  await page.click('#change-address [data-field=trustedRootsPem] summary');
  await layouts('connection-address-ca');
  await page.click('#change-address-cancel');
  if (await page.exists('.editor-discard:not([hidden])')) await page.click('[data-discard-edits]');
  await page.wait(`!document.querySelector('#modal').open`, 'the form for another address to close');
  await hash(page, `consumers/connections/${unused.id}/pins`);
  await page.click('[data-action=edit-connection-pins]');
  const draftPin = 'a'.repeat(64);
  await page.fill('#pins-form-pins', draftPin);
  await nativeClose();
  await page.wait(`!document.querySelector('#modal').open`, 'the pinned keys editor to close');
  await page.click('[data-action=edit-connection-pins]');
  check('native close also preserves a pinned-key draft opened from an action', await page.eval(`document.querySelector('#pins-form-pins').value === ${JSON.stringify(draftPin)}`));
  await layouts('connection-pins-edit');
  await page.click('#pins-form-cancel');
  await page.click('[data-discard-edits]');
  await hash(page, `consumers/connections/${unused.id}/edit`);
  await layouts('connection-edit');
  await page.fill('#connection-edit-name', 'Renamed dialog connection');
  await submitForm(page, 'connection-edit', `consumers/connections/${unused.id}`);
  await page.click('#main [data-action=remove-system]');
  await page.wait(`document.querySelector('#remove-system-name')`, 'the dialog that removes the system');
  await layouts('connection-delete');
  await page.fill('#remove-system-name', 'Unused dialog connection');
  check('removing a connection requires typing its current name', await page.eval(`document.querySelector('#remove-system-submit').disabled`) && /The connection and its stored credential/.test(await page.text('#modal')));
  await page.fill('#remove-system-name', 'Renamed dialog connection');
  await page.click('#remove-system-submit');
  await page.wait(`location.hash==='#systems' && !document.querySelector('#modal').open`, 'the list after removing the unused connection');
  check('the unused connection is removed from the server', !(await get('/api/v1/connection-profiles')).connectionProfiles.some((p) => p.id === unused.id));

  // The dialog from its menu: focus, the discard prompt, and a draft that keeps no credential.
  const openAdd = async () => {
    await page.click('#main [popovertarget="systems-more"]');
    await page.eval(`document.querySelector('#main a[href="#consumers/connections/new"]').focus()`);
    await page.key('Enter', 13, '\r');
    await page.wait(`document.querySelector('#modal').open && document.activeElement.id === 'connection-form-adapter'`, 'the first field to receive focus');
  };
  const backAtMenu = `!document.querySelector('#modal').open && location.hash === '#systems' && document.activeElement.matches('[popovertarget="systems-more"]')`;
  await hash(page, 'systems');
  await openAdd();
  await selectLabel(page, '#connection-form-adapter', 'FortiGate');
  await page.key('Escape', 27);
  await page.wait(`document.querySelector('.editor-discard:not([hidden])')`, 'the discard prompt');
  await page.click('[data-keep-editing]');
  check('Keep editing retains the selected adapter', await page.eval(`document.querySelector('#connection-form-adapter').value === ${JSON.stringify(server.adapterType)}`));
  await page.key('Escape', 27);
  await page.click('[data-discard-edits]');
  await page.wait(backAtMenu, 'focus to return to the menu that opened the dialog');
  check('Escape and Discard changes return focus to the menu of Systems', true);

  await openAdd();
  await selectLabel(page, '#connection-form-adapter', 'FortiGate');
  await page.fill('#connection-form-host', 'draft.example.test');
  await page.fill('#connection-form-token', server.device.token);
  await nativeClose();
  await page.wait(backAtMenu, 'the systems after a native close');
  await openAdd();
  await page.wait(`document.querySelector('#connection-form-host')?.value === 'draft.example.test'`, 'the draft after reopening Add connection');
  check('three Escapes and a native close preserve the draft without its token', await page.eval(`document.querySelector('#connection-form-token').value === ''`));
  await page.click('#connection-form-cancel');
  await page.click('[data-discard-edits]');

  // A refused save is repeated with the same key, so it never adds the system twice.
  await hash(page, 'consumers/connections/new');
  await selectLabel(page, '#connection-form-adapter', 'FortiGate');
  await page.fill('#connection-form-name', 'Dialog lab connection');
  await page.fill('#connection-form-host', server.device.host);
  await page.fill('#connection-form-port', String(server.device.port === 65534 ? 65533 : 65534));
  await page.check('#connection-form-allowLoopback');
  await page.check('#connection-form [name=environment][value=lab]');
  await page.wait(`document.querySelector('#connection-form [data-manual-trust]')`, 'the read that fails at this port', 15000);
  await page.click('#connection-form [data-manual-trust]');
  await page.fill('#connection-form-pins', server.device.pin);
  check('Add connection says folded which access the credential needs', (await page.text('#connection-form [data-field=token] .access-help:not([open])')).includes('REST API administrator'));
  await page.fill('#connection-form-token', server.device.token);
  const creates = () => page.requests.filter((request) => request.method === 'POST' && request.url.endsWith('/api/v1/connection-profiles'));
  const earlier = creates().length;
  await page.rules([{ match: (url, method) => url.endsWith('/api/v1/connection-profiles') && method === 'POST', fulfill: { code: 409, body: { error: 'Connection could not be saved in this test.' } } }]);
  try {
    await page.click('#connection-form-submit');
    await page.wait(`document.querySelector('#connection-form-error').textContent.includes('could not be saved in this test')`, 'the refused save');
  } finally {
    await page.rules([]);
  }
  check('refused save: everything but the credential stays in the form', await page.eval(`document.querySelector('#connection-form-token').value === '' && document.querySelector('#connection-form-pins').value === ${JSON.stringify(server.device.pin)} && document.querySelector('#connection-form-name').value === 'Dialog lab connection'`));
  await page.fill('#connection-form-token', server.device.token);
  await page.click('#connection-form-submit');
  await page.wait(`/^#secure\\/system\\//.test(location.hash)`, 'the system after the retry');
  const keys = creates().slice(earlier).map((request) => request.headers['Idempotency-Key']);
  check('refused save: the retry reuses its idempotency key and adds one connection', keys.length === 2 && !!keys[0] && keys[0] === keys[1]
    && (await get('/api/v1/connection-profiles')).connectionProfiles.filter((p) => p.name === 'Dialog lab connection').length === 1, keys.join(' '));
  const connection = (await get('/api/v1/connection-profiles')).connectionProfiles.find((p) => p.name === 'Dialog lab connection');
  await hash(page, `systems/${connection.id}`);
  check('the page of the system shows its connection, how it is recognized and the replacement of the credential', /recognized by 1 pinned key/.test(await page.text('#main')) && await page.exists('#main [data-action="replace-connection"]'));

  // The start of "Add a certificate" offers every system there is, and a computer that waits for its confirmation says so.
  for (const state of ['host-active', 'host-pending']) {
    const result = await dev.control('POST', '/fixture/' + state);
    if (!result?.ok) throw new Error('could not seed the loopback host');
  }
  const { hosts } = await get('/api/v1/hosts');
  await hash(page, 'secure');
  await page.wait(`document.querySelector('#secure-systems a')`, 'the systems to choose from');
  const offered = await page.eval(`[...document.querySelectorAll('#secure-systems a')].map((a) => ({ to: a.getAttribute('href'), text: a.textContent }))`);
  check('Add a certificate offers the connections and the confirmed computers, and a new computer has to be confirmed first', offered.some((s) => s.to.startsWith('#secure/system/' + lab.id) && /Lab firewall/.test(s.text))
    && hosts.filter((h) => h.state === 'active').every((h) => offered.some((s) => s.to.startsWith('#secure/') && s.text.includes(h.hostname)))
    && hosts.filter((h) => h.state === 'pending').every((h) => offered.some((s) => s.to === '#hosts/' + h.id && /Confirm this server first/.test(s.text))), JSON.stringify(offered));
  await layouts('secure-systems');
  await hash(page, 'secure/new');
  await selectLabel(page, '#secure-system-form-adapter', 'Windows or Linux server');
  await page.wait(`document.querySelector('#secure-system-form-submit').textContent.trim() === 'Get the agent'`, 'the way to the agent');
  check('a Windows or Linux server asks for no address or credential, and leads to the agent', !(await page.exists('#secure-system-form :is([name=host], [name=port], [name=token])')) && /Install the VERNIMP agent/.test(await page.text('#secure-system-form')));
  await layouts('secure-server');
  await selectLabel(page, '#secure-system-form-adapter', 'FortiGate');
  await layouts('secure-new');
  await page.clickText('Cancel', '#secure-system-form');
  if (await page.exists('.editor-discard:not([hidden])')) await page.click('[data-discard-edits]');

  await hash(page, 'settings/ca/new');
  check('ACME CA catalogue choice is labelled Start from and offers manual entry', await page.eval(`document.querySelector('label[for="ca-form-catalogueId"]').textContent === 'Start from'
    && Array.from(document.querySelector('#ca-form-catalogueId').options).some(o=>o.text === 'Another ACME CA (enter the details)')`));
  await page.fill('#ca-form-catalogueId', 'letsencrypt-staging');
  check('catalogue CA with a directory pre-fills a read-only URL and hides EAB', await page.eval(`document.querySelector('#ca-form-directoryUrl').value.includes('acme-staging')
    && document.querySelector('#ca-form-directoryUrl').readOnly && !document.querySelector('#ca-form-eabHmacKey')`));
  check('fixed directories explain where to enter a custom URL', !await page.exists('#ca-form-useDifferentUrl')
    && (await page.text('#ca-form-directoryUrl-hint')).includes('Another ACME CA'));
  await page.fill('#ca-form-catalogueId', 'digicert-tlm');
  check('hosted DigiCert has a fixed URL with EAB', await page.eval(`document.querySelector('#ca-form-directoryUrl').readOnly
    && document.querySelector('#ca-form-directoryUrl').value.startsWith('https://one.digicert.com/') && !!document.querySelector('#ca-form-eabHmacKey')`));
  await page.fill('#ca-form-eabKid', 'example-id');
  await page.fill('#ca-form-eabHmacKey', 'example-only');
  await page.fill('#ca-form-catalogueId', 'other');
  check('custom URL selection discards previous directory and EAB fields', await page.eval(`!document.querySelector('#ca-form-directoryUrl').readOnly
    && ['directoryUrl', 'eabKid', 'eabHmacKey'].every(name => document.querySelector('#ca-form-' + name).value === '')`));
  await page.fill('#ca-form-catalogueId', 'digicert');
  await fieldPlacement('ACME CA credentials sit beside profile fields without scrolling at 1280 × 900',
    ['#ca-form-name', '#ca-form-contactEmail', '#ca-form-environment'],
    ['#ca-form-directoryUrl', '#ca-form-eabKid', '#ca-form-eabHmacKey']);
  check('DigiCert asks for the three account values together and leaves advanced trust closed', await page.eval(`(() => {
    const url = document.querySelector('#ca-form-directoryUrl');
    return !url.value && !url.placeholder && !url.readOnly && document.querySelector('#ca-form-eabHmacKey').type === 'password'
      && document.querySelector('#ca-form-directoryUrl-hint').textContent.includes('CertCentral') && !document.querySelector('[data-form-advanced]').open
      && document.querySelector('output#ca-form-environment').textContent === 'Production';
  })()`));
  await layouts('ca-new');
  await hash(page, 'certificates/new');
  await page.fill('#certificate-form-name', 'Dialog example');
  await selectLabel(page, '#certificate-form-caProfileId', 'Lab CA');
  const dns = await page.eval(`document.querySelector('#certificate-form [name=dnsProfileIds]')?.id`);
  await page.check(`#${dns}`);
  check('certificate environment defaults to the selected lab profiles', await page.eval(`document.querySelector('#certificate-form-environment').value === 'lab'`));
  await page.fill('#certificate-form-names', `*.lab.${server.zone}`);
  await page.wait(`document.querySelector('#plan-preview')?.textContent.includes(${JSON.stringify(`*.lab.${server.zone}`)})`, 'the live issuance plan');
  await fieldPlacement('certificate names and the issuance plan sit beside settings without scrolling at 1280 × 900',
    ['#certificate-form-name', '#certificate-form-names', '#plan-preview'],
    ['#certificate-form-caProfileId', '[data-field=dnsProfileIds]', '#certificate-form-keyPolicy', '#certificate-form-renewalMode', '#certificate-form-environment']);
  await layouts('certificate-new');
  await page.deleteCookies();
  await page.eval('Vernimp.app.reload()');
  await page.wait(`document.querySelector('#signin-username') && !document.querySelector('#gate').hidden && !document.querySelector('#modal').open`, 'the sign-in after the draft session expires');
  await signIn(page, ADMIN);
  check('certificate dialog restores the draft after re-sign-in', await page.eval(`document.querySelector('#modal').open && document.querySelector('#certificate-form-name').value === 'Dialog example'`));

  await hash(page, 'settings/ca/vernimp/new');
  const { publicationOrigin } = await get('/api/v1/ca-catalogue');
  const caFields = () => page.eval(`[...document.querySelectorAll('#issuing-ca-form .field')].filter((f) => f.checkVisibility()).map((f) => f.dataset.field).join()`);
  check('the VERNIMP CA dialog asks for six things and keeps the rest closed', await caFields() === 'kind,environment,name,ekuTemplate,leafValidityDays,allowedNamePatterns');
  await layouts('vernimp-ca-new');
  await page.click('#issuing-ca-form .form-advanced > summary');
  const publicationBase = JSON.stringify(publicationOrigin + '/pki/<generation>');
  check('VERNIMP CA shows URL suggestions as monospaced text', await page.eval(`['issuerUrl', 'crlUrl'].every((name, i) => {
    const url = document.querySelector('output.mono#issuing-ca-form-' + name);
    return url.textContent === ${publicationBase} + (i ? '.crl' : '.crt');
  })`));
  await layouts('vernimp-ca-advanced');
  await page.check('#issuing-ca-form-useCustomUrls');
  check('Use custom URLs pre-fills the suggestions', await page.eval(`['issuerUrl', 'crlUrl'].every((name, i) => {
    const url = document.querySelector('input#issuing-ca-form-' + name);
    return !url.readOnly && url.value === ${publicationBase} + (i ? '.crl' : '.crt');
  })`));
  await layouts('vernimp-ca-custom');
  await page.fill('#issuing-ca-form-name', 'Dialogs lab issuing CA');
  await page.fill('#issuing-ca-form-environment', 'lab');
  await submitForm(page, 'issuing-ca-form');
  await hash(page, 'settings/acme/new');
  check('M19 bookmark opens an ACME profile dialog over the enrollment list', await page.eval(`document.querySelector('#main h1').textContent === 'ACME enrollment' && !!document.querySelector('#modal[open] #acme-profile')`));
  await fieldPlacement('the ACME profile fits both columns without scrolling at 1280 × 900',
    ['#acme-profile-name', '#acme-profile-caId', '[data-field=keyTypes]'],
    ['[data-field=challenges]', '#acme-profile-validationNetworks', '#acme-profile-profileFailuresPerHour']);
  await layouts('acme-profile-new');
  await page.fill('#acme-profile-name', 'Dialogs lab ACME profile');
  await selectLabel(page, '#acme-profile-caId', 'Dialogs lab issuing CA');
  await page.fill('#acme-profile-identifiers', `dialog.lab.${server.zone}`);
  await submitForm(page, 'acme-profile');
  check('M19 profile creation saves through the dialog', (await get('/api/v1/acme-profiles')).profiles.some((p) => p.name === 'Dialogs lab ACME profile'));
  await hash(page, 'settings/ca');
  await page.rules([{ match: (url, method) => url.endsWith('/api/v1/ca-catalogue') && method === 'GET', rewrite: (body) => ({ ...body, publicationOrigin: '' }) }]);
  try {
    await hash(page, 'settings/ca/vernimp/new');
    check('With no origin, the dialog names the server address and requires both URLs', await page.eval(`document.querySelector('[data-publication-notice]').textContent.includes('server address')
      && !document.querySelector('#issuing-ca-form-useCustomUrls') && ['issuerUrl', 'crlUrl'].every(name => {
        const url = document.querySelector('#issuing-ca-form-' + name);
        return !url.readOnly && !url.value && url.getAttribute('aria-required') === 'true';
      })`));
    await page.fill('#issuing-ca-form-name', 'Test missing publication URLs');
    await page.click('#issuing-ca-form-submit');
    check('Both missing URLs are explained at their fields', !!(await page.text('#issuing-ca-form-issuerUrl-error')) && !!(await page.text('#issuing-ca-form-crlUrl-error')));
    await hash(page, 'settings/ca');
  } finally {
    await page.rules([]);
  }
}
