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

async function checkProposedName(page, check) {
  const names = await page.eval(`(() => {
    const host = document.createElement('div');
    document.querySelector('#main').append(host);
    Vernimp.forms.mount(host, {
      id: 'setup-name-test', submit: 'Save', brief: ['kind'], redrawOn: ['kind'], start: { kind: 'Mail' },
      propose: { name: (v) => v.kind }, taken: ['Mail', 'Mail 2'],
      fields: (v) => [{ name: 'name', label: 'Name', type: 'text', required: true, value: v.kind },
        { name: 'kind', label: 'Kind', type: 'select', options: ['Mail', 'Chat', 'Log'].map((x) => ({ value: x, label: x })) }],
      onSubmit() {},
    });
    const name = () => host.querySelector('#setup-name-test-name');
    const set = (el, value) => { el.value = value; el.dispatchEvent(new Event('change', { bubbles: true })); return name().value; };
    const kind = (value) => set(host.querySelector('#setup-name-test-kind'), value);
    const seen = [name().value, kind('Chat'), kind('Mail'), set(name(), 'My own name'), kind('Log'), host.querySelectorAll('details #setup-name-test-name').length];
    host.remove();
    return seen;
  })()`);
  check('forms: a proposed name is free, follows the answers and never replaces what a person typed',
    JSON.stringify(names) === JSON.stringify(['Mail 3', 'Chat', 'Mail 3', 'My own name', 'My own name', 1]), JSON.stringify(names));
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
      if (name === 'platform') {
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

  await step('platform');
  check('setup automatically opens for the bootstrap administrator and records the offer', (await current()).autoOpen === false);
  await page.goto(await page.eval(`location.origin + '/'`));
  await page.wait(`document.querySelector('.ways a[href="#settings/setup"]')`, 'the setup guide on Overview after reloading');
  check('setup: a fresh console load offers the setup guide instead of opening the guide again', await page.eval(`Vernimp.current.name === 'overview'`));
  await page.click('.ways a[href="#settings/setup"]');
  await step('platform');
  await checkFormRefreshFailure(page, check);
  await checkProposedName(page, check);
  const { nodes } = await page.cdp('Accessibility.getFullAXTree');
  check('setup: the accessibility tree exposes progress and named actions',
    nodes.some((node) => node.role?.value === 'progressbar' && node.name?.value === 'Current setup step' && node.value?.value === 1) &&
    nodes.some((node) => node.role?.value === 'button' && node.name?.value === 'Finish later'));
  await shots('platform');
  await page.eval(`document.querySelector('[data-setup-action="pause"]').focus()`);
  await page.key('Tab', 9);
  check('setup: Tab reaches Skip this step from Finish later', await page.eval(`document.activeElement.dataset.setupAction === 'defer' && document.activeElement.textContent.trim() === 'Skip this step'`));
  await page.key('Enter', 13, '\r');
  await step('sources');
  check('setup: advancing focuses the new heading', await page.eval(`document.activeElement.id === 'setup-heading'`));
  check('setup: programmatic heading focus has no outline',
    await page.eval(`getComputedStyle(document.activeElement).outlineStyle === 'none'`));
  await page.key('Tab', 9);
  check('setup: keyboard focus on the first answer has a visible outline',
    await page.eval(`document.activeElement.matches('[data-setup-pick=sources]') && [document.activeElement, document.activeElement.closest('label')].some((el) => getComputedStyle(el).outlineStyle === 'solid')`));
  await page.key(' ', 32, ' ');
  check('setup: an answer opens its form without another click', await page.eval(`document.querySelector('#ca-form').checkVisibility()`));
  check('setup: no step offers a button that cannot be used', await page.eval(`![...document.querySelectorAll('.setup-panel button:disabled')].some((button) => button.checkVisibility())`));
  await shots('sources');

  // Change progress from another session while the browser is on the older version.
  await change((await current()).version, 'defer');
  await action('defer');
  await step('dns');
  check('setup: stale writes show the conflict and focus its message',
    await page.eval(`document.activeElement.id === 'setup-error' && /another administrator/i.test(document.activeElement.textContent)`));
  await shots('dns');
  await action('pause');
  await page.wait(`Vernimp.current.name === 'overview' && document.querySelector('#main h1')`, 'the overview after Finish later');
  await hash(page, 'settings/ca');
  await page.click('#page-back a[href="#settings"]');
  await page.wait(`document.querySelector('.settings-index a[href="#settings/setup"]')`, 'setup link in Settings');
  await page.click('.settings-index a[href="#settings/setup"]');
  await step('dns');
  check('setup: the Settings link resumes the current step', (await current()).step === 'dns');
  await action('back');
  await step('sources');
  await action('defer');

  const before = await get(POLICY);
  const changed = { ...before, autoRollback: !before.autoRollback };
  const savePolicy = async (body) => {
    const response = await api.call('PUT', POLICY, body);
    if (response.status !== 204) throw new Error(`test policy answered ${response.status}`);
  };
  await savePolicy(changed);
  try {
    // Without a CA that asks for proof, the guide passes over the DNS step.
    for (const name of ['targets', 'notifications', 'signin']) {
      await step(name);
      if (name === 'targets') check('setup: fresh Targets has no stray zero in its text', await page.eval(`(() => {
        const nodes = document.createTreeWalker(document.querySelector('.setup-panel'), NodeFilter.SHOW_TEXT);
        while (nodes.nextNode()) if (nodes.currentNode.textContent.trim() === '0') return false;
        return true;
      })()`));
      await shots(name);
      if (name === 'signin') {
        await page.click('[data-setup-pick=signin][value=ldap]');
        await page.fill('#ldap-form-servers', 'dc1.corp.example.test');
        const proposed = () => page.eval(`['baseDn', 'upnSuffix'].map((field) => document.querySelector('#ldap-form-' + field).value).join(' ')`);
        const first = await proposed();
        await page.fill('#ldap-form-upnSuffix', 'example.test');
        await page.fill('#ldap-form-servers', 'dc1.other.example.test');
        check('setup: the directory server proposes the base DN and UPN suffix, and a typed value stays',
          first === 'DC=corp,DC=example,DC=test corp.example.test' && await proposed() === 'DC=other,DC=example,DC=test example.test', first);
        await page.click('[data-setup-pick=signin][value=local]');
      }
      await action(name === 'signin' ? 'continue' : 'defer');
    }
    await step('policies');
    await shots('policies');
    check('setup: saved and skipped steps are visible in the rail',
      (await page.text('.setup-steps')).includes('Reviewed') && (await page.text('.setup-steps')).includes('Skipped'));
    check('setup: the last step keeps saved settings', (await get(POLICY)).autoRollback === changed.autoRollback);
    check('setup: the last step names what was skipped', /Backup.*Certificate source.*First delivery.*Alerts/.test(await page.text('#setup-deferred')));
    await action('finish');
    await page.wait(`Vernimp.current.name === 'overview' && document.querySelector('#main h1')`, 'the overview after Finish');
    check('setup: completion only records progress', (await current()).finished === true && (await get(POLICY)).autoRollback === changed.autoRollback);
    check('setup: Overview removes the setup guide after completion', await page.eval(`!document.querySelector('.ways a[href="#settings/setup"]')`));
  } finally {
    await savePolicy(before);
  }
}

export async function setupEditorsWalk({ page, check, hash, get, api, server, submitDialog, wait, CONTRAST, OVERFLOW }) {
  const action = (name) => page.click(`[data-setup-action="${name}"]`);
  const step = (name) => page.wait(`document.querySelector('[data-setup-step="${name}"]')`, `setup step ${name}`);
  const onStep = (name) => page.eval(`location.hash === '#settings/setup' && document.querySelector('.setup-layout').dataset.setupStep === '${name}'`);
  // Opens what is folded around an element, the way a person does.
  const reveal = async (selector) => {
    while (await page.eval(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      const folds = [];
      for (let d = el.closest('details'); d; d = d.parentElement.closest('details')) folds.unshift(d);
      document.querySelectorAll('[data-walk]').forEach((e) => e.removeAttribute('data-walk'));
      const fold = folds.find((d) => !d.open);
      fold?.querySelector('summary').setAttribute('data-walk', '');
      return !!fold;
    })()`)) await page.click('[data-walk]');
  };
  const pick = async (id, value) => {
    await reveal(`[data-setup-pick="${id}"]`);
    await page.click(`[data-setup-pick="${id}"][value="${value}"]`);
  };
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
  await pick('sources', 'own');
  check('setup: a CA of your own asks only for a name', await page.eval(`[...document.querySelectorAll('#issuing-ca-form .field')].filter((f) => f.checkVisibility()).length === 1`));
  check('setup: the embedded root editor defaults to staging',
    await page.eval(`document.querySelector('#issuing-ca-form-environment').value === 'staging'`));
  await page.fill('#issuing-ca-form-name', 'Setup guide lab CA');
  await variants('sources-own');
  await reveal('#issuing-ca-form-environment');
  await page.fill('#issuing-ca-form-environment', 'lab');
  await variants('sources-editor');
  await page.click('#issuing-ca-form-submit');
  await page.wait(`document.querySelector('[data-setup-list="sources"]')?.textContent.includes('Setup guide lab CA')`, 'saved VERNIMP CA in the guide');
  const ca = (await get('/api/v1/ca-profiles')).caProfiles.find((p) => p.name === 'Setup guide lab CA');
  check('setup: the embedded CA uses the existing API and stays on Certificate sources', !!ca && await onStep('sources') && (await get(PATH)).steps.sources === 'saved');
  const line = '[data-setup-list="issuance"]';
  const says = (words) => page.wait(`document.querySelector('${line}')?.textContent.includes(${JSON.stringify(words)})`, `the test certificate to say "${words}"`, 30000);
  const newTest = async (name, host) => {
    await reveal('#certificate-form-caProfileId');
    await page.fill('#certificate-form-caProfileId', ca.id);
    await page.fill('#certificate-form-name', name);
    await page.fill('#certificate-form-names', host);
    await page.fill('#certificate-form-environment', 'lab');
  };
  // A refused order leaves the certificate, its reason and the way on. The order then runs without another click.
  await newTest('Setup guide lab leaf', 'setup-guide.example.test');
  check('setup: the button of the test form is not repeated in the footer',
    await page.eval(`document.querySelector('#certificate-form-submit').textContent.trim() === 'Create and issue' && document.querySelector('#setup-next').type === 'button'`));
  await variants('test-form');
  // The order is refused, and the server does not answer about the certificate until "silent" ends. The pauses of the
  // guide pass 20 times faster here and are written down.
  await page.eval(`(() => {
    const { api } = Vernimp, call = api.call, later = window.setTimeout;
    const seen = window.testReads = { silent: true, reads: 0, pauses: [], end() { api.call = call; window.setTimeout = later; } };
    window.setTimeout = (run, ms, ...rest) => (ms >= 2000 && seen.pauses.push(ms), later(run, ms >= 2000 ? ms / 20 : ms, ...rest));
    api.call = (name, options) => {
      if (name === 'issue') return Promise.reject(new api.ApiError('Simulated refusal of the order.', { status: 409 }));
      if (name !== 'certificateWithDestinations') return call(name, options);
      seen.reads++;
      return seen.silent ? Promise.reject(new api.ApiError('Simulated outage.', { status: 503 })) : call(name, options);
    };
  })()`);
  await page.click('#certificate-form-submit');
  await says('Couldn’t check the order. Trying again.');
  await page.wait(`window.testReads.pauses.includes(4000) && window.testReads.pauses.includes(8000)`, 'longer pauses after each failed read', 30000);
  check('setup: while the server does not answer, the guide says so and offers no order', /Setup guide lab leaf\s*Lab[^]*Simulated refusal/.test(await page.text(line)) && !/Not ordered/.test(await page.text(line)) && !await page.exists(`${line} [data-action=issue]`), await page.text(line));
  await variants('test-unknown');
  await page.eval(`(window.testReads.silent = false, true)`);
  await page.wait(`!/Couldn’t check/.test(document.querySelector('${line}')?.textContent)`, 'the server to answer again', 30000);
  const reads = await page.eval(`window.testReads.reads`);
  await page.eval(`new Promise((done) => requestAnimationFrame(() => { const until = performance.now() + 1500, wait = () => performance.now() > until ? done(true) : requestAnimationFrame(wait); wait(); }))`);
  check('setup: the guide does not ask again about an order that does not run', await page.eval(`window.testReads.reads`) === reads);
  await page.eval(`(window.testReads.end(), true)`);
  await says('Simulated refusal of the order.');
  check('setup: a refused order says so and offers to issue the certificate that was made', /Not ordered/.test(await page.text(line)) && await page.exists(`${line} [data-action=issue]`)
    && await page.eval(`document.activeElement === document.querySelector('${line}')`), await page.text(line));
  await variants('test-refused');
  const cert = (await get('/api/v1/certificates')).certificates.find((p) => p.name === 'Setup guide lab leaf');
  await page.click(`${line} [data-action=issue]`);
  await submitDialog(page);
  await says('Valid until');
  check('setup: the line follows the order by itself and stays on Certificate sources', await onStep('sources')
    && (await get(`/api/v1/certificates/${cert.id}`)).versions.length === 1 && !/Simulated|Not ordered/.test(await page.text(line)));
  // One button makes and issues the next one. Everything the line says on the way is kept.
  await newTest('Setup guide second leaf', 'setup-second.example.test');
  await page.eval(`(() => {
    window.testLines = [];
    window.testWatch = new MutationObserver(() => { const t = document.querySelector('${line}')?.textContent; if (t) window.testLines.push(t); });
    window.testWatch.observe(document.querySelector('#main'), { childList: true, subtree: true, characterData: true });
  })()`);
  const before = page.requests.length;
  await page.click('#certificate-form-submit');
  await page.wait(`/Setup guide second leaf[^]*Valid until/.test(document.querySelector('${line}')?.textContent)`, 'the second test certificate to be issued by one button', 30000);
  const lines = await page.eval(`(window.testWatch.disconnect(), window.testLines)`);
  check('setup: one button makes and issues the test certificate, with one order', page.requests.slice(before).filter((r) => r.method === 'POST' && r.url.endsWith('/issue')).length === 1
    && !await page.eval(`document.querySelector('#modal').open`));
  check('setup: a certificate that is being made never needs attention', lines.length > 0 && !lines.some((t) => /Needs attention/.test(t)), lines.join(' | '));
  await variants('test-issued');
  await page.eval(`(window.beforeReload = true, location.reload())`);
  await page.wait(`!window.beforeReload && /Setup guide second leaf[^]*Valid until/.test(document.querySelector('${line}')?.textContent)`, 'the test certificate after a reload', 30000);
  check('setup: after a reload the guide finds the certificate on the server and says what it knows of it', await onStep('sources') && /Last certificate without a system/.test(await page.text(line)));
  await variants('test-last');

  // Exercise the real certificate form and server together, without placing an ACME order.
  await reveal('#certificate-form-caProfileId');
  await page.fill('#certificate-form-caProfileId', proofCA.body.id);
  await page.fill('#certificate-form-name', 'Setup guide existing validation');
  await page.fill('#certificate-form-names', 'proof.example.test');
  await page.check('#certificate-form-acmePreauthorizedOnly');
  await page.wait(`document.querySelector('#plan-preview [data-existing-proof]')`, 'CA validation preview');
  check('setup: relying on the CA hides DNS choices and explains renewal',
    await page.eval(`document.querySelector('[data-field=dnsProfileIds]').hidden`) && /renewal stops/.test(await page.text('#plan-preview')));
  await page.click('#certificate-form-submit');
  await page.wait(`/Setup guide existing validation[^]*(Not issued|Not ordered)/.test(document.querySelector('${line}')?.textContent)`, 'the reason why the CA does not issue it', 60000);
  await variants('test-failed');
  check('setup: an order that fails says why and has a way on', (await page.text(line)).length > 80 && await page.exists(`${line} .actions :is(a, button)`), await page.text(line));
  const saved = (await get('/api/v1/certificates')).certificates.find(c => c.name === 'Setup guide existing validation');
  const detail = await get(`/api/v1/certificates/${saved.id}`);
  check('setup: the order keeps the validation choice and nothing is issued',
    saved.acmePreauthorizedOnly && detail.acmePreauthorizedOnly && !detail.dnsProfiles.length &&
    detail.caProfileId === proofCA.body.id && !detail.currentVersion && await onStep('sources'));
  await action('continue');
  await step('dns');
  await reveal('#dns-form-provider');
  // The complete walk already has a DNS provider at this point, the setup walk alone has none.
  if ((await get('/api/v1/dns-profiles')).dnsProfiles.length) {
    check('setup: a step that is done offers to continue, not to skip it',
      await page.exists('[data-setup-action=continue]') && !await page.exists('[data-setup-action=defer]'));
  } else {
    check('setup: a step that is not done offers to skip it, not to continue',
      !await page.exists('[data-setup-action=continue]') && await page.text('[data-setup-action=defer]') === 'Skip this step');
  }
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
  check('setup: an embedded save disables all step navigation', await page.eval(`${nav}.length === 3 && ${nav}.every(button => button.disabled)`));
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
  await reveal('#dns-form-provider');
  check('setup: Save & continue submits an editor that was opened again',
    await page.eval(`document.querySelector('[data-setup-action=continue]').form?.id === 'dns-form' && document.querySelector('[data-setup-action=continue]').textContent.trim() === 'Save & continue'`));
  await page.click('#setup-dns-title');
  await action('continue');
  await step('targets');
  await reveal('#setup-service-search');
  await page.fill('#setup-service-search', 'tomcat PKCS12');
  check('setup: service search includes a matching Linux service and its verification requirements',
    await page.eval(`(() => {
      const shown = [...document.querySelectorAll('#setup-services li:not([hidden]) [data-service]:not([hidden])')];
      return shown.length === 1 && shown[0].dataset.service === 'pkcs12_unit' && shown[0].textContent.includes('live check');
    })()`));
  await variants('service-search');
  await page.fill('#setup-service-search', 'absent-system-test');
  check('setup: missing service offers monitoring without opening another page',
    /No match.*Only watch a system/.test(await page.text('#setup-service-status')) && await onStep('targets'));
  await page.fill('#setup-service-search', '');
  check('setup: clearing the filter restores all adapters', !await page.exists('#setup-services li[hidden]'));
  await page.click('#setup-services summary');
  // The first system is added with the form of "Add a certificate", and the guide is where a person comes back to.
  const system = '#secure-system-form';
  // The complete walk already has systems at this point, the setup walk alone has none.
  if (await page.exists(system + '-adapter')) {
    await page.fill(system + '-adapter', 'fortios');
    await page.wait(`document.querySelector('${system}-token')`, 'embedded FortiGate connection fields');
    check('setup: the first system needs no way out of its own', !await page.exists(system + '-cancel'));
    await variants('targets-editor');
    await page.fill(system + '-host', server.device.host);
    await page.fill(system + '-port', '1');
    await page.check(system + '-allowLoopback');
    await page.check(system + ' [name=environment][value=lab]');
    await page.wait(`document.querySelector('${system} [data-manual-trust]')`, 'the read that fails at this port', 15000);
    await page.click(system + ' [data-manual-trust]');
    await page.fill(system + '-pins', server.device.pin);
    check('setup: the CA certificates are folded in the embedded connection', await page.eval(`document.querySelector('${system} [data-field=trustedRootsPem] summary').checkVisibility() && !document.querySelector('${system}-trustedRootsPem').checkVisibility()`));
    await variants('targets-manual');
    await page.click(system + ' [data-field=trustedRootsPem] summary');
    await variants('targets-manual-ca');
    for (const [width, height] of [[1280, 900], [390, 844]]) {
      await page.size(width, height);
      await page.eval(`document.documentElement.style.fontSize = '175%'`); // twice the console's 87.5 %
      const layout = await page.eval(OVERFLOW);
      check(`setup: the embedded connection with a CA has no overflow at ${width} with 200 % text`, layout.scroll <= 1 && !layout.over.length, JSON.stringify(layout));
    }
    await page.eval(`document.documentElement.style.removeProperty('font-size')`);
    await page.size(1280, 900);
    await page.click(system + ' [data-field=trustedRootsPem] summary');
    await page.fill(system + '-token', server.device.token);
    await page.click(system + '-submit');
    await page.wait(`location.hash.startsWith('#secure/system/')`, 'the system that was added', 15000);
    await hash(page, 'settings/setup');
    await step('targets');
  }
  const systems = (await get('/api/v1/connection-profiles')).connectionProfiles;
  check('setup: the step lists the systems of "Add a certificate" and leads there', systems.length > 0 && await page.eval(`document.querySelector('#secure-systems a')?.getAttribute('href').startsWith('#secure/')`));
  await variants('targets-systems');
  await action('defer');
  await step('notifications');
  await reveal('#notification-channel-form-kind');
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
