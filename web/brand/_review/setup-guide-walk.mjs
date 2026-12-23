const PATH = '/api/v1/setup-guide';
const POLICY = '/api/v1/policy';
const SIZES = [[1280, 900], [1440, 900], [320, 800]];

async function checkFormRefreshFailure(page, check) {
  await page.eval(`(() => {
    const host = document.createElement('div');
    host.id = 'setup-form-test';
    document.querySelector('#main').append(host);
    host.dataset.calls = '0';
    Vernimp.forms.mount(host, {
      id: 'setup-form-test-form', submit: 'Save', fields: [],
      onSubmit() { host.dataset.calls = String(Number(host.dataset.calls) + 1); return {}; },
      onSuccess() { throw new Error('test refresh failure'); },
    });
    host.querySelector('form').requestSubmit();
  })()`);
  await page.wait(`document.querySelector('#setup-form-test-form-error')?.textContent`, 'post-save refresh error');
  check('forms: a refresh failure is reported as saved and cannot submit the write again', await page.eval(`(() => {
    const host = document.querySelector('#setup-form-test');
    const form = host.querySelector('form');
    const msg = form.querySelector('.form-error').textContent;
    form.requestSubmit();
    return /saved.*refresh/i.test(msg) && form.querySelector('[type=submit]').disabled && host.dataset.calls === '1';
  })()`));
  await page.eval(`document.querySelector('#setup-form-test').remove()`);
}

export async function setupGuideWalk({ page, check, hash, get, api, CONTRAST, OVERFLOW }) {
  const step = (name) => page.wait(`document.querySelector('[data-setup-step="${name}"]')`, `setup step ${name}`);
  const action = (name) => page.click(`[data-setup-action="${name}"]`);
  const current = () => get(PATH);
  const change = async (version, action) => {
    const response = await api.call('PUT', PATH, { version, action });
    if (response.status !== 200) throw new Error(`setup progress answered ${response.status}`);
    return response.body;
  };
  const shots = async (name) => {
    for (const [width, height] of SIZES) {
      await page.size(width, height);
      if (name === 'welcome') {
        check(`setup: every Settings tab fits at ${width}px`, await page.eval(`(() => {
          const nav = document.querySelector('.section-tabs');
          return nav && [...nav.querySelectorAll('a')].every((link) => {
            const box = link.getBoundingClientRect();
            return box.width > 0 && box.left >= 0 && box.right <= innerWidth && box.right <= nav.getBoundingClientRect().right + 1;
          });
        })()`));
        if (width === 320) {
          const tabs = await page.eval(`[...document.querySelectorAll('.section-tabs a')].map(a => a.hash)`);
          await page.eval(`document.querySelector('.section-tabs a').focus()`);
          const reached = [await page.eval(`document.activeElement.hash`)];
          for (let i = 1; i < tabs.length; i++) {
            await page.key('Tab', 9);
            reached.push(await page.eval(`document.activeElement.hash`));
          }
          check('setup: every Settings tab is reachable with Tab at 320 px', tabs.length > 0 && reached.every((href, i) => tabs[i] === href));
          await page.eval(`window.scrollTo(0, 0)`);
        }
      }
      for (const theme of ['light', 'dark']) {
        await page.scheme(theme);
        const layout = await page.eval(OVERFLOW);
        check(`setup ${name}: no overflow at ${width} in ${theme}`, layout.scroll <= 1 && !layout.over.length, JSON.stringify(layout));
        const contrast = await page.eval(CONTRAST);
        check(`setup ${name}: contrast at ${width} in ${theme}`, contrast.judged > 0 && !contrast.bad.length, contrast.bad.join(', '));
        await page.shot(`setup-${name}-${theme}-${width}`);
      }
    }
    await page.size(1280, 900);
  };

  await step('welcome');
  check('setup automatically opens for the bootstrap administrator and records the offer', (await current()).autoOpen === false);
  await page.goto(await page.eval(`location.origin + '/'`));
  await page.wait(`document.querySelector('a[data-continue-setup]')`, 'the setup guide on Overview after reloading');
  check('setup: a fresh console load offers the setup guide instead of opening the guide again', await page.eval(`Vernimp.current.name === 'overview'`));
  await page.click('[data-continue-setup]');
  await step('welcome');
  await checkFormRefreshFailure(page, check);
  const { nodes } = await page.cdp('Accessibility.getFullAXTree');
  check('setup: the accessibility tree exposes progress and named actions',
    nodes.some((node) => node.role?.value === 'progressbar' && node.name?.value === 'Current setup step' && node.value?.value === 1) &&
    nodes.some((node) => node.role?.value === 'button' && node.name?.value === 'Finish later'));
  await shots('welcome');
  await page.eval(`document.querySelector('[data-setup-action="pause"]').focus()`);
  await page.key('Tab', 9);
  check('setup: Tab reaches Continue from Finish later', await page.eval(`document.activeElement.dataset.setupAction === 'continue' && document.activeElement.textContent.trim() === 'Continue'`));
  await page.key('Enter', 13, '\r');
  await step('administrator');
  check('setup: advancing focuses the new heading', await page.eval(`document.activeElement.id === 'setup-heading'`));
  check('setup: programmatic heading focus has no outline',
    await page.eval(`getComputedStyle(document.activeElement).outlineStyle === 'none'`));
  await page.key('Tab', 9);
  check('setup: keyboard focus on an action has a visible outline',
    await page.eval(`document.activeElement.matches('a,button') && getComputedStyle(document.activeElement).outlineStyle === 'solid'`));
  await shots('administrator');
  await action('save');
  await page.wait(`document.querySelector('#setup-status')?.textContent.includes('saved')`, 'save stays on the administrator step');
  check('setup: Save persists the current step without advancing', (await current()).steps.administrator === 'saved');

  // Change progress from another session while the browser is on the older version.
  await change((await current()).version, 'continue');
  await action('continue');
  await step('platform');
  check('setup: stale writes show the conflict and focus its message',
    await page.eval(`document.activeElement.id === 'setup-error' && /another administrator/i.test(document.activeElement.textContent)`));
  await shots('platform');
  await action('pause');
  await page.wait(`Vernimp.current.name === 'overview' && document.querySelector('#main h1')`, 'the overview after Finish later');
  await hash(page, 'settings/ca');
  await page.click('#main a[href="#settings"]');
  await page.wait(`document.querySelector('.settings-index a[href="#settings/setup"]')`, 'setup link in Settings');
  await page.click('.settings-index a[href="#settings/setup"]');
  await step('platform');
  check('setup: the Settings link resumes the current step', (await current()).step === 'platform');
  await action('back');
  await step('administrator');
  await action('continue');
  await step('platform');
  await action('continue');

  const before = await get(POLICY);
  const changed = { ...before, autoRollback: !before.autoRollback };
  const savePolicy = async (body) => {
    const response = await api.call('PUT', POLICY, body);
    if (response.status !== 204) throw new Error(`test policy answered ${response.status}`);
  };
  await savePolicy(changed);
  try {
    for (const name of ['signin', 'sources', 'dns', 'targets', 'notifications', 'policies']) {
      await step(name);
      if (name === 'targets') check('setup: fresh Targets has no stray zero in its text', await page.eval(`(() => {
        const nodes = document.createTreeWalker(document.querySelector('.setup-panel'), NodeFilter.SHOW_TEXT);
        while (nodes.nextNode()) if (nodes.currentNode.textContent.trim() === '0') return false;
        return true;
      })()`));
      await shots(name);
      if (name === 'policies') check('setup: saved and deferred steps are visible in the rail',
        (await page.text('.setup-steps')).includes('Reviewed') && (await page.text('.setup-steps')).includes('Deferred'));
      await action('defer');
    }
    await step('review');
    await shots('review');
    check('setup: deferring Policies retains saved settings', (await get(POLICY)).autoRollback === changed.autoRollback);
    check('setup: review identifies deferred steps', /sign-in.*certificate sources.*DNS validation/i.test(await page.text('#setup-deferred')));
    await action('finish');
    await page.wait(`Vernimp.current.name === 'overview' && document.querySelector('#main h1')`, 'the overview after Finish');
    check('setup: completion only records progress', (await current()).finished === true && (await get(POLICY)).autoRollback === changed.autoRollback);
    check('setup: Overview removes the setup guide after completion', await page.eval(`!document.querySelector('[data-continue-setup]')`));
  } finally {
    await savePolicy(before);
  }
}

export async function setupEditorsWalk({ page, check, hash, get, api, server, submitDialog, wait, CONTRAST, OVERFLOW }) {
  const action = (name) => page.click(`[data-setup-action="${name}"]`);
  const step = (name) => page.wait(`document.querySelector('[data-setup-step="${name}"]')`, `setup step ${name}`);
  const onStep = (name) => page.eval(`location.hash === '#settings/setup' && document.querySelector('.setup-layout').dataset.setupStep === '${name}'`);
  let state = await get(PATH);
  while (state.step !== 'sources') {
    const result = await api.call('PUT', PATH, { version: state.version, action: 'back' });
    if (result.status !== 200 || result.body.step === state.step) throw new Error('Could not return to Certificate sources');
    state = result.body;
  }
  const proofCA = await api.call('POST', '/api/v1/ca-profiles', {
    name: 'Setup guide ACME', directoryUrl: server.ca.directoryUrl, environment: 'lab',
    tlsRootsPem: server.ca.tlsRootsPem, issuerRootsPem: server.ca.issuerRootsPem, allowLoopback: true,
  });
  if (proofCA.status !== 201) throw new Error('Could not create the local ACME profile for the guide');
  await hash(page, 'settings/setup');
  await step('sources');
  check('setup: certificate sources mount the ACME and VERNIMP CA editors',
    await page.eval(`!!document.querySelector('#ca-form') && !!document.querySelector('#issuing-ca-form')`));
  await page.click('#setup-issuing-ca-title');
  check('setup: the embedded root editor defaults to staging',
    await page.eval(`document.querySelector('#issuing-ca-form-environment').value === 'staging'`));
  await page.fill('#issuing-ca-form-name', 'Setup guide lab CA');
  await page.fill('#issuing-ca-form-environment', 'lab');
  await variants('sources-editor');
  await page.click('#issuing-ca-form-submit');
  await page.wait(`document.querySelector('[data-setup-list="sources"]')?.textContent.includes('Setup guide lab CA')`, 'saved VERNIMP CA in the guide');
  const ca = (await get('/api/v1/ca-profiles')).caProfiles.find((p) => p.name === 'Setup guide lab CA');
  check('setup: the embedded CA uses the existing API and stays on Certificate sources', !!ca && await onStep('sources'));
  await page.click('#setup-test-certificate-title');
  await page.fill('#certificate-form-caProfileId', ca.id);
  await page.fill('#certificate-form-name', 'Setup guide lab leaf');
  await page.fill('#certificate-form-names', 'setup-guide.example.test');
  await page.fill('#certificate-form-environment', 'lab');
  await page.click('#certificate-form-submit');
  await page.wait(`document.querySelector('[data-setup-list="issuance"] [data-action=issue]')`, 'the saved test certificate and its Issue action');
  const cert = (await get('/api/v1/certificates')).certificates.find((p) => p.name === 'Setup guide lab leaf');
  await page.click('[data-setup-list="issuance"] [data-action=issue]');
  await submitDialog(page);
  await wait(async () => (await get(`/api/v1/certificates/${cert.id}`)).versions.length === 1, 'VERNIMP to sign the guide test certificate');
  await page.wait(`!document.querySelector('#modal').open && document.querySelector('[data-action=setup-refresh]')`, 'the issuance dialog to close');
  await page.click('[data-action=setup-refresh]');
  await page.wait(`document.querySelector('[data-setup-list="issuance"]')?.textContent.includes('Certificate issued')`, 'the result of test issuance in the guide');
  check('setup: explicit test issuance stays on Certificate sources', await onStep('sources'));

  // Exercise the real certificate form and server together, without placing an ACME order.
  await page.click('#setup-test-certificate-title');
  await page.fill('#certificate-form-caProfileId', proofCA.body.id);
  await page.fill('#certificate-form-name', 'Setup guide existing validation');
  await page.fill('#certificate-form-names', 'proof.example.test');
  await page.check('#certificate-form-acmePreauthorizedOnly');
  await page.wait(`document.querySelector('#plan-preview [data-existing-proof]')`, 'CA validation preview');
  check('setup: relying on the CA hides DNS choices and explains renewal',
    await page.eval(`document.querySelector('[data-field=dnsProfileIds]').hidden`) && /renewal stops/.test(await page.text('#plan-preview')));
  await page.click('#certificate-form-submit');
  await page.wait(`document.querySelector('[data-setup-list="issuance"]')?.textContent.includes('Setup guide existing validation')`, 'saved validation choice');
  const saved = (await get('/api/v1/certificates')).certificates.find(c => c.name === 'Setup guide existing validation');
  const detail = await get(`/api/v1/certificates/${saved.id}`);
  check('setup: saving keeps the validation choice and issues nothing',
    saved.acmePreauthorizedOnly && detail.acmePreauthorizedOnly && !detail.dnsProfiles.length &&
    detail.caProfileId === proofCA.body.id && !detail.currentVersion && await onStep('sources'));
  await action('continue');
  await step('dns');
  await page.click('#setup-dns-title');
  check('setup: Save & continue submits the open DNS editor',
    await page.eval(`document.querySelector('[data-setup-action=continue]').form?.id === 'dns-form' && document.querySelector('[data-setup-action=continue]').textContent.trim() === 'Save & continue'`));
  await page.fill('#dns-form-name', 'Setup guide lab DNS');
  await page.fill('#dns-form-provider', server.dnsProviderId);
  await page.wait(`document.querySelector('#dns-form-credential_management_url')`, 'embedded DNS credential fields');
  await page.fill('#dns-form-zones', server.zone);
  // Capture the active editor without putting a credential in the screenshots.
  await variants('dns-editor');
  await page.fill('#dns-form-credential_management_url', server.dns.managementUrl);
  await page.fill('#dns-form-credential_dns_address', server.dns.dnsAddress);
  await page.check('#dns-form-allowLoopback');
  await page.eval(`(() => {
    const API = Vernimp.api;
    const call = API.call;
    API.call = async (name, ...args) => {
      if (name !== 'createDnsProfile') return call(name, ...args);
      API.call = call;
      await new Promise(resolve => { window.finishSetupTestSave = resolve; });
      throw new API.ApiError('Simulated DNS save failure');
    };
  })()`);
  await page.click('#dns-form-submit');
  await page.wait(`typeof window.finishSetupTestSave === 'function'`, 'embedded DNS save to start');
  const nav = `[...document.querySelectorAll('.setup-footer button[data-setup-action]')]`;
  check('setup: an embedded save disables all step navigation', await page.eval(`${nav}.length === 4 && ${nav}.every(button => button.disabled)`));
  await page.eval(`window.finishSetupTestSave(); delete window.finishSetupTestSave`);
  await page.wait(`document.querySelector('#dns-form-error')?.textContent.includes('Simulated DNS save failure')`, 'embedded DNS save failure');
  check('setup: step navigation returns after a save fails', await page.eval(`${nav}.every(button => !button.disabled)`));
  await page.click('#dns-form-submit');
  await page.wait(`document.querySelector('[data-setup-list="dns"]')?.textContent.includes('Setup guide lab DNS')`, 'saved DNS provider in the guide');
  const dns = (await get('/api/v1/dns-profiles')).dnsProfiles.find((p) => p.name === 'Setup guide lab DNS');
  check('setup: DNS save uses the existing API and stays on DNS validation',
    !!dns && await onStep('dns') && page.requests.some((r) => r.method === 'POST' && r.url.endsWith('/api/v1/dns-profiles')));
  await page.click(`[data-action=test-dns][data-id="${dns.id}"]`);
  await submitDialog(page);
  await page.wait(`document.querySelector('#dns-test-summary')?.textContent.includes('Test passed')`, 'DNS test result');
  await page.click('#action-cancel');
  await page.wait(`document.querySelector('[data-setup-list="dns"]')?.textContent.includes('Test passed')`, 'DNS result in the step');
  check('setup: the existing DNS test keeps the guide on DNS validation', await onStep('dns'));
  await variants('dns');
  await action('continue');
  await step('targets');
  await page.click('#setup-services summary');
  await page.fill('#setup-service-search', 'tomcat PKCS12');
  check('setup: service search includes a matching Linux service and its verification requirements',
    await page.eval(`(() => {
      const shown = [...document.querySelectorAll('#setup-services li:not([hidden]) [data-service]:not([hidden])')];
      return shown.length === 1 && shown[0].dataset.service === 'pkcs12_unit' && shown[0].textContent.includes('live check');
    })()`));
  await variants('service-search');
  await page.fill('#setup-service-search', 'absent-system-test');
  check('setup: missing service offers monitoring without opening another page',
    /No match.*Monitor endpoints/.test(await page.text('#setup-service-status')) && await onStep('targets'));
  await page.fill('#setup-service-search', '');
  check('setup: clearing the filter restores all adapters', !await page.exists('#setup-services li[hidden]'));
  await page.click('#setup-services summary');
  await page.click('#setup-connection-title');
  await page.fill('#connection-form-name', 'Setup guide lab firewall');
  await page.fill('#connection-form-adapter', 'fortios');
  await page.wait(`document.querySelector('#connection-form-token')`, 'embedded FortiGate connection fields');
  await variants('targets-editor');
  await page.fill('#connection-form-host', server.device.host);
  await page.fill('#connection-form-port', '1');
  await page.fill('#connection-form-environment', 'lab');
  await page.click('#connection-form [data-manual-trust]');
  await page.fill('#connection-form-pins', server.device.pin);
  check('setup: the CA certificates are folded in the embedded connection', await page.eval(`document.querySelector('#connection-form .field-fold > summary').checkVisibility() && !document.querySelector('#connection-form-trustedRootsPem').checkVisibility()`));
  await variants('targets-manual');
  await page.click('#connection-form .field-fold > summary');
  await variants('targets-manual-ca');
  for (const [width, height] of [[1280, 900], [390, 844]]) {
    await page.size(width, height);
    await page.eval(`document.documentElement.style.fontSize = '175%'`); // twice the console's 87.5 %
    const layout = await page.eval(OVERFLOW);
    check(`setup: the embedded connection with a CA has no overflow at ${width} with 200 % text`, layout.scroll <= 1 && !layout.over.length, JSON.stringify(layout));
  }
  await page.eval(`document.documentElement.style.removeProperty('font-size')`);
  await page.size(1280, 900);
  await page.click('#connection-form .field-fold > summary');
  await page.fill('#connection-form-token', server.device.token);
  await page.check('#connection-form-allowLoopback');
  await page.click('#connection-form-submit');
  await page.wait(`document.querySelector('[data-setup-list="connections"]')?.textContent.includes('Setup guide lab firewall')`, 'saved target connection in the guide');
  const connection = (await get('/api/v1/connection-profiles')).connectionProfiles.find((p) => p.name === 'Setup guide lab firewall');
  check('setup: the embedded connection uses the existing API and stays on Targets', !!connection && await onStep('targets'));
  await page.click('#setup-consumer-title');
  await page.fill('#consumer-form-adapter', 'fortios');
  await page.fill('#consumer-form-name', 'Setup guide lab consumer');
  await page.fill('#consumer-form-connectionProfileId', connection.id);
  await action('continue');
  await step('notifications');
  check('setup: Save & continue creates a consumer through the existing API before advancing',
    (await get('/api/v1/consumers')).consumers.some((p) => p.name === 'Setup guide lab consumer') && await onStep('notifications'));
  await page.click('#setup-channel-title');
  await page.fill('#notification-channel-form-name', 'Setup guide webhook');
  await page.fill('#notification-channel-form-kind', 'webhook');
  await page.wait(`document.querySelector('#notification-channel-form-webhook_url')`, 'embedded webhook fields');
  await variants('notifications-editor');
  await page.fill('#notification-channel-form-webhook_url', server.url + '/unused-setup-notification');
  await page.click('#notification-channel-form-submit');
  await page.wait(`document.querySelector('[data-setup-list="notifications"]')?.textContent.includes('Setup guide webhook')`, 'saved channel in the guide');
  const channel = (await get('/api/v1/notification-channels')).channels.find((c) => c.name === 'Setup guide webhook');
  check('setup: the embedded channel uses the existing API and stays on Notifications',
    !!channel?.secret_set?.url && await onStep('notifications') && page.requests.some((r) => r.method === 'POST' && r.url.endsWith('/api/v1/notification-channels')));
  await page.click(`[data-action=test-notification][data-id="${channel.id}"]`);
  await submitDialog(page);
  await page.wait(`document.querySelector('.approval-result')`, 'notification test result');
  await page.click('#action-cancel');
  await page.wait(`document.querySelector('[data-setup-list="notifications"]')?.textContent.includes('Stopped')`, 'failed notification test in the guide');
  check('setup: notification test stays on Notifications and the outbox records the failure',
    await onStep('notifications') && (await get('/api/v1/notification-outbox')).messages.some((m) => m.channel_id === channel.id && m.event === 'test' && !!m.result?.cause));
  await variants('notifications');

  async function variants(name) {
    for (const [width, height] of SIZES) {
      await page.size(width, height);
      for (const theme of ['light', 'dark']) {
        await page.scheme(theme);
        const layout = await page.eval(OVERFLOW);
        check(`setup ${name}: no overflow at ${width} in ${theme}`, layout.scroll <= 1 && !layout.over.length, JSON.stringify(layout));
        if (name === 'notifications' && width >= 1280) {
          const measured = await page.eval(`Array.from(document.querySelectorAll('.setup-panel .worklist-body'), body => Math.floor(body.getBoundingClientRect().width))`);
          check(`setup: embedded notification text columns are at least 240 px at ${width}px in ${theme}`,
            measured.length > 0 && measured.every(size => size >= 240), measured.join(', '));
        }
        if (width === 320) {
          check(`setup ${name}: mobile rail starts collapsed in ${theme}`,
            await page.eval(`document.querySelector('#setup-rail-toggle').getAttribute('aria-expanded') === 'false' && getComputedStyle(document.querySelector('.setup-steps')).display === 'none'`));
          await page.eval(`window.scrollTo(0, document.documentElement.scrollHeight)`);
          check(`setup ${name}: compact rail stays visible in ${theme}`, await page.eval(`(() => { const r = document.querySelector('.setup-rail').getBoundingClientRect(); return r.top >= 0 && r.bottom < innerHeight; })()`));
          check(`setup ${name}: editor disclosures have a 44 px touch target in ${theme}`,
            await page.eval(`[...document.querySelectorAll('.setup-editor summary')].filter((summary) => summary.checkVisibility()).every((summary) => summary.getBoundingClientRect().height >= 44)`));
        }
        await page.eval(`window.scrollTo(0, 0)`);
        const contrast = await page.eval(CONTRAST);
        check(`setup ${name}: contrast at ${width} in ${theme}`, contrast.judged > 0 && !contrast.bad.length, contrast.bad.join(', '));
        await page.shot(`setup-${name}-${theme}-${width}`);
      }
    }
    await page.size(1280, 900);
  }
}
