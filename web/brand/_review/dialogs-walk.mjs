// Console editors against the loopback development server. All credentials are disposable fixtures.
import { missedFields } from './reach.mjs';

export async function dialogsWalk({ page, get, check, hash, server, dev, selectLabel, signIn, submitForm, confirmDialog, ADMIN, CONTRAST }) {
  const widthModes = [1280, 390];
  const moreTrigger = '#main [popovertarget="connection-actions-connection_uncontacted_example"]';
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
      const column = (selector) => document.querySelector(selector)?.closest('[data-editor-column]')?.dataset.editorColumn;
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
        if (name === 'connections' && width === 1280) {
          check(`connection row actions fit on one line at 1280px in ${theme}`, await page.eval(`(() => {
            const table = document.querySelector('#panel-all-connections').closest('.panel').querySelector('.table-wrap');
            const rows = [...table.querySelectorAll('.connection-row-actions')];
            return table.scrollWidth <= table.clientWidth + 1 && rows.every((row) => {
              const actions = [...row.querySelectorAll('a,button')].filter((action) => action.getClientRects().length);
              return actions.every((action) => Math.abs(action.getBoundingClientRect().top - actions[0].getBoundingClientRect().top) < 2);
            });
          })()`));
        }
        await page.shot(`editors-${name}-${theme}-${width}`);
        if (name === 'connections') {
          // Focus alone does not scroll to a button that already has it. At the lower edge the menu has to open upwards.
          await page.eval(`(() => { const more = document.querySelector(${JSON.stringify(moreTrigger)}); more.scrollIntoView({ block: 'end' }); more.focus(); })()`);
          await page.key('Enter', 13, '\r');
          const menu = '#connection-actions-connection_uncontacted_example:popover-open';
          check(`More opens the credential action at ${width}px in ${theme}`, await page.visible(`${menu} [data-action=replace-connection]`));
          check(`the open menu fits the viewport at ${width}px in ${theme}`, await page.eval(`(() => {
            const box = document.querySelector(${JSON.stringify(menu)})?.getBoundingClientRect();
            return !!box && box.left >= 0 && box.right <= innerWidth && box.top >= 0 && box.bottom <= innerHeight;
          })()`));
          await page.shot(`editors-connections-more-${theme}-${width}`);
          await page.key('Escape', 27);
          check(`Escape closes More at ${width}px in ${theme}`, await page.eval(`!document.querySelector(${JSON.stringify(menu)}) && document.activeElement.matches(${JSON.stringify(moreTrigger)})`));
        }
      }
    }
    await page.size(1280, 900);
  };

  await page.rules([{ match: (url, method) => url.endsWith('/api/v1/connection-profiles') && method === 'GET', rewrite: (body) => ({
    ...body,
    connectionProfiles: [{
      id: 'connection_uncontacted_example', name: 'Lab firewall awaiting contact', adapter: server.adapterType, host: 'new-fw.example.test',
      port: 443, environment: 'lab', pins: [server.device.pin], status: 'ok',
    }, ...body.connectionProfiles, {
      id: 'connection_layout_example', name: 'Application Proxy layout example', adapter: 'entra-appproxy', host: '', port: 0,
      environment: 'production', pins: [], config: { credential_kind: 'certificate_assertion' }, status: 'ok',
      deviceIdentity: '00000003-aaaa-aaaa-aaaa-aaaaaaaaaaaa', inUse: true, environmentLocked: true,
    }],
  }) }]);
  try {
    await hash(page, 'settings/connections');
    check('legacy connection list bookmark redirects to Consumers', await page.eval(`location.hash==='#consumers/connections' && document.querySelector('[aria-label="Consumer sections"] [aria-current="page"]').textContent==='Connections'`));
    check('a connection awaiting first contact has no device identity or working state', await page.eval(`(() => {
      const row = [...document.querySelectorAll('#main tbody tr')].find((item) => item.querySelector('strong')?.textContent === 'Lab firewall awaiting contact');
      return row?.querySelector('[data-label=State]').textContent.trim() === 'Not contacted yet'
        && row.querySelector('[data-label=Device]').innerText.trim() === '—';
    })()`));
    await layouts('connections');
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
    ['#connection-form-name', '#connection-form-adapter', '#connection-form-host', '#connection-form-port', '#connection-form-environment'], ['#connection-form-token']);
  await layouts('connection-new');
  await page.click('#connection-form-cancel');
  await page.click('[data-discard-edits]');
  await page.wait(`location.hash==='#consumers/connections' && !document.querySelector('#modal').open`, 'the connection list after discarding');

  await hash(page, 'consumers/connections/new');
  await selectLabel(page, '#connection-form-adapter', 'FortiGate');
  await page.fill('#connection-form-name', 'Unused dialog connection');
  await page.fill('#connection-form-environment', 'lab');
  await page.fill('#connection-form-host', server.device.host);
  await page.fill('#connection-form-port', String(server.device.port));
  await page.fill('#connection-form-token', server.device.token);
  await page.check('#connection-form-allowLoopback');
  await page.click('#connection-form [data-inspect-certificate]');
  await page.wait("document.querySelector('#connection-form [data-approve-key]')", 'the device certificate', 7000);
  const inspection = page.requests.findLast((r) => r.url.includes('/connection-profiles/inspect-certificate'));
  check('certificate inspection excludes credentials even when already entered', !!inspection?.body &&
    Object.keys(JSON.parse(inspection.body)).sort().join(',') === 'adapter,allowLoopback,environment,host,port');
  await page.click('#connection-form-submit');
  check('a certificate read alone does not approve the public key',
    (await page.text('#connection-form-pins-error')).includes('confirm the public key') &&
    await page.eval("document.activeElement.matches('[data-approve-key]:not(:checked)')"));
  await page.check('#connection-form [data-approve-key]');
  await page.fill('#connection-form-port', String(server.device.port === 65531 ? 65530 : 65531));
  check('changing the port discards the previous approval', !await page.exists('#connection-form [data-approve-key]') &&
    (await page.text('[data-certificate-status]')).includes('destination changed'));
  await page.click('#connection-form [data-manual-trust]');
  await page.fill('#connection-form-pins', '1234');
  check('connection verification flags the short pin as it is entered', (await page.text('#connection-form-pins-error')).includes('64 hexadecimal'));
  await page.fill('#connection-form-pins', server.device.pin);
  check('a valid pin clears the error without a submit', !(await page.text('#connection-form-pins-error')));
  // Its help text is always shown, so manual trust in Add connection may scroll. Nothing may be out of reach.
  await layouts('connection-manual');
  const missed = await missedFields(page, 'connection-form', '#connection-form-pins');
  check('Add connection with manual trust: every field is reached by keyboard and by scrolling at 1280 × 900', !missed.length, missed.join(' | '));
  await page.click('#connection-form .field-fold > summary');
  await layouts('connection-manual-ca');
  await page.click('#connection-form .field-fold > summary');
  await page.fill('#connection-form-token', server.device.token);
  await page.check('#connection-form-allowLoopback');
  await submitForm(page, 'connection-form', 'consumers/connections');
  const unused = (await get('/api/v1/connection-profiles')).connectionProfiles.find((p) => p.name === 'Unused dialog connection');
  await hash(page, `settings/connections/${unused.id}`);
  check('legacy connection detail bookmark opens the same connection', await page.eval(`location.hash===${JSON.stringify(`#consumers/connections/${unused.id}`)} && document.querySelector('#main h1')?.textContent.trim()==='Unused dialog connection'`));
  await page.click('[data-action=change-management-address]');
  await page.wait(`document.querySelector('#change-address-pins')`, 'the form for another address');
  await layouts('connection-address');
  await page.click('#change-address [data-manual-trust]');
  await page.click('#change-address .field-fold > summary');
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
  await page.click('[data-action=delete-connection]');
  await confirmDialog(page, 'Delete connection');
  await layouts('connection-delete');
  await page.click('#action-submit');
  check('deleting a connection requires typing its current name', (await page.text('#action-error')).includes('exactly as shown'));
  await page.fill('#delete-connection-name', 'Renamed dialog connection');
  await page.click('#action-submit');
  await page.wait(`location.hash==='#consumers/connections' && !document.querySelector('#modal').open`, 'the list after deleting the unused connection');
  check('the unused connection is removed from the server', !(await get('/api/v1/connection-profiles')).connectionProfiles.some((p) => p.id === unused.id));

  await hash(page, 'consumers');
  await page.eval(`document.querySelector('a[href="#consumers/new"]').focus()`);
  await page.key('Enter', 13, '\r');
  await page.wait(`document.activeElement.id === 'consumer-form-name'`, 'the first field to receive focus');
  await selectLabel(page, '#consumer-form-adapter', 'FortiGate');
  check('consumer dialog filters existing connections by kind', await page.eval(`Array.from(document.querySelector('#consumer-form-connectionProfileId').options).filter(o=>o.value).every(o=>o.text.includes('firewall'))`));
  await selectLabel(page, '#consumer-form-connectionProfileId', 'Lab firewall');
  const modalWidth = await page.eval(`document.querySelector('#modal').getBoundingClientRect().width`);
  check('existing connection shows the inherited environment', !(await page.exists('#consumer-form-environment')) && (await page.text('.editor-summary')).includes('Lab'));
  await layouts('consumer-existing');
  await page.key('Escape', 27);
  await page.wait(`document.querySelector('.editor-discard:not([hidden])')`, 'the discard prompt');
  await page.click('[data-keep-editing]');
  check('Keep editing retains the selected adapter', await page.eval(`document.querySelector('#consumer-form-adapter').value === ${JSON.stringify(server.adapterType)}`));
  await page.key('Escape', 27);
  await page.click('[data-discard-edits]');
  await page.wait(`document.activeElement.getAttribute('href') === '#consumers/new' && !document.querySelector('#modal').open`, 'focus to return to Add consumer');
  check('Escape and Discard changes return focus to Add consumer', true);

  await page.click('#main a[href="#consumers/new"]');
  await page.wait(`document.querySelector('#consumer-form-name')`, 'the reopened consumer form');
  await page.fill('#consumer-form-name', 'Keep this draft');
  await selectLabel(page, '#consumer-form-adapter', 'FortiGate');
  await page.check('#consumer-form-connectionMode-new');
  await page.fill('#consumer-form-token', server.device.token);
  await nativeClose();
  await page.wait(`location.hash==='#consumers' && !document.querySelector('#modal').open &&
    document.querySelector('#main a[href="#consumers/new"]')`, 'the consumer list after a native close');
  await page.click('#main a[href="#consumers/new"]');
  await page.wait(`document.querySelector('#consumer-form-name')?.value === 'Keep this draft'`, 'the draft after reopening Add consumer');
  check('three Escapes and a native close preserve the draft without its token', await page.eval(`document.querySelector('#consumer-form-token').value === ''`));
  await page.click('#consumer-form-cancel');
  await page.click('[data-discard-edits]');

  await hash(page, 'consumers/new');
  await selectLabel(page, '#consumer-form-adapter', 'FortiGate');
  await page.check('#consumer-form-connectionMode-new');
  await page.fill('#consumer-form-name', 'Dialog lab consumer');
  await page.fill('#consumer-form-connectionName', 'Dialog lab connection');
  await page.fill('#consumer-form-host', server.device.host);
  await page.fill('#consumer-form-port', String(server.device.port === 65534 ? 65533 : 65534));
  await page.fill('#consumer-form-environment', 'lab');
  await page.check('#consumer-form-allowLoopback');
  await page.click('#consumer-form [data-check-device]');
  await page.wait(`/Address allowed/.test(document.querySelector('#consumer-form [data-certificate-status]').textContent)`, 'the allowed address');
  await fieldPlacement('consumer with an inline connection fits without scrolling at 1280 × 900 after Check address',
    ['#consumer-form-name', '#consumer-form-host'], ['#consumer-form-token', '#consumer-form-allowLoopback', '#consumer-form-testAfterSave']);
  await page.click('#consumer-form [data-manual-trust]');
  await page.fill('#consumer-form-pins', server.device.pin);
  check('the Add consumer dialog keeps its width and shows only folded access and service guidance for new connections', await page.eval(`(() => {
    const guidance = [...document.querySelectorAll('#modal .editor-summary > *')];
    return document.querySelector('#modal').getBoundingClientRect().width === ${modalWidth} && guidance.length === 2
      && guidance[0].matches('details[data-access-help]:not([open])') && guidance[0].textContent.includes('dedicated API administrator')
      && guidance[1].matches('details[data-service-help]:not([open])') && guidance[1].textContent.includes('Saving this consumer adds no bindings');
  })()`));
  await fieldPlacement('consumer with an inline connection uses both columns without scrolling at 1280 × 900',
    ['#consumer-form-name', '#consumer-form-adapter', '#consumer-form-connectionMode', '#consumer-form-host', '#consumer-form-port', '#consumer-form-environment'],
    ['#consumer-form-pins', '#consumer-form-trustedRootsPem', '#consumer-form-token', '#consumer-form-allowLoopback']);
  await layouts('consumer-inline');
  await page.click('#consumer-form .field-fold > summary');
  await layouts('consumer-inline-ca');
  await page.click('#consumer-form .field-fold > summary');
  await page.fill('#consumer-form-token', server.device.token);
  const start = page.requests.length;
  await page.rules([{ match: (url, method) => url.endsWith('/api/v1/consumers') && method === 'POST', fulfill: { code: 409, body: { error: 'Consumer could not be saved in this test.' } } }]);
  try {
    await page.click('#consumer-form-submit');
    await page.wait(`document.querySelector('#consumer-form-connectionProfileId-hint')?.textContent.includes('was saved')`, 'the saved connection to be selected after a consumer failure');
  } finally {
    await page.rules([]);
  }
  const connection = (await get('/api/v1/connection-profiles')).connectionProfiles.find((p) => p.name === 'Dialog lab connection');
  check('partial save: the connection is selected, the API failure is shown and the credential field is removed', !!connection
    && (await page.eval(`document.querySelector('#consumer-form-connectionProfileId').value`)) === connection.id
    && (await page.text('#consumer-form-error')).includes('Consumer could not be saved') && !(await page.exists('#consumer-form-token')));
  await page.click('#consumer-form-cancel');
  check('discarding the partial draft names the connection that stays saved', (await page.text('[data-discard-note]')).includes('Dialog lab connection stays saved.'));
  await layouts('consumer-partial-discard');
  await page.click('[data-keep-editing]');
  await page.click('#consumer-form-submit');
  await page.wait(`/^#consumers\\/[^/]+\\/bind$/.test(location.hash) && document.querySelector('#main h1')`, 'the binding page after the retry');
  const requests = page.requests.slice(start).filter((request) => request.method === 'POST' && /\/api\/v1\/(connection-profiles|consumers)$/.test(request.url));
  check('partial save: retry posts only the consumer and reuses its idempotency key', requests.map((r) => r.url.split('/').pop()).join(',') === 'connection-profiles,consumers,consumers'
    && !!requests[1].headers['Idempotency-Key'] && requests[1].headers['Idempotency-Key'] === requests[2].headers['Idempotency-Key']);
  const consumer = (await get('/api/v1/consumers')).consumers.find((p) => p.name === 'Dialog lab consumer');
  await hash(page, `consumers/${consumer.id}`);
  check('consumer detail shows its connection, pins and replacement action', (await page.text('#main')).includes('Dialog lab connection')
    && (await page.text('#main')).includes(server.device.pin) && await page.exists('#main [data-action="replace-connection"]'));
  await layouts('consumer-detail');

  let { hosts } = await get('/api/v1/hosts');
  if (!hosts.some((h) => h.state === 'active')) {
    const result = await dev.control('POST', '/fixture/host-active');
    if (!result?.ok) throw new Error('could not seed the loopback host');
    ({ hosts } = await get('/api/v1/hosts'));
  }
  const { adapters } = await get('/api/v1/adapters');
  const worker = adapters.find((a) => a.capabilities.async_external_actor);
  await hash(page, 'consumers/new');
  await page.fill('#consumer-form-adapter', worker.type);
  const options = await page.eval(`Array.from(document.querySelector('#consumer-form-connectionProfileId').options).map(o=>o.value).filter(Boolean)`);
  check('host agent only offers active enrolled hosts and links to Hosts', options.length > 0 && options.every((id) => hosts.some((h) => h.state === 'active' && h.connection_profile_id === id))
    && !(await page.exists('#consumer-form-host, #consumer-form-port, #consumer-form-token, #consumer-form-connectionMode')) && await page.exists('#consumer-form a[href="#hosts"]'));
  await layouts('consumer-host');
  await page.click('#consumer-form-cancel');
  await page.click('[data-discard-edits]');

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
  await fieldPlacement('VERNIMP CA dialog groups CA identity and policy and fits at 1280 × 900',
    ['#issuing-ca-form-kind', '#issuing-ca-form-keyPolicy', '#issuing-ca-form-crlValidityDays'],
    ['#issuing-ca-form-ekuTemplate', '#issuing-ca-form-issuerUrl', '#issuing-ca-form-crlUrl']);
  const publicationBase = JSON.stringify(publicationOrigin + '/pki/<generation>');
  check('VERNIMP CA shows URL suggestions as monospaced text', await page.eval(`['issuerUrl', 'crlUrl'].every((name, i) => {
    const url = document.querySelector('output.mono#issuing-ca-form-' + name);
    return url.textContent === ${publicationBase} + (i ? '.crl' : '.crt');
  })`));
  await layouts('vernimp-ca-new');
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
    check('With no origin, the dialog explains public_url and requires both URLs', await page.eval(`document.querySelector('[data-publication-notice]').textContent.includes('public_url')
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
