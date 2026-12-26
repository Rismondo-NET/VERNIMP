// The first connection to a system when the device address policy refuses the management host.
// Against the loopback development server: its production list holds one documentation address and its
// staging list is empty, so the refusals below come from the real server. Only IP literals reach it, so
// no name is ever resolved; the name-based cases and the refusals of a later save are answered in the
// browser and never leave it. The token is a disposable fixture.
//
// The certificate is read by itself, once for every complete destination, and never with the credential. The walk
// also proves the way back: a correction made outside the form (DNS, the device, the server's address lists) is
// picked up by reading again on the same form, without retyping anything but the cleared token, and a refused
// save says that it reached the server. Pins and CA entered by hand survive every refusal, and a changed host,
// port or environment never shows the answer that belonged to the old destination.
export async function firstConnectionWalk({ page, check, hash, selectLabel, server, ADMIN, get, api }) {
  const form = '#connection-form';
  const token = 'synthetic-first-connection-token-0001';
  const inspections = () => page.requests.filter((r) => r.url.includes('/connection-profiles/inspect-certificate'));
  const saves = () => page.requests.filter((r) => r.method === 'POST' && /\/api\/v1\/connection-profiles$/.test(r.url));
  const text = (selector) => page.eval(`document.querySelector(${JSON.stringify(selector)})?.textContent.replace(/\\s+/g,' ').trim() || ''`);
  const settled = `!document.querySelector('${form} .device-trust').hasAttribute('aria-busy') && !/Checking/.test(document.querySelector('${form} [data-server-addresses]').textContent)`;
  // What a person does, and the one read that follows from it.
  const read = async (what, act = () => page.click(`${form} [data-inspect-certificate]`)) => {
    const before = inspections().length;
    await act();
    await page.wait(settled, what, 15000);
    return inspections().slice(before);
  };
  const env = (value) => page.check(`${form} [name=environment][value=${value}]`);
  const trust = () => text(`${form} .device-trust`);
  const isInspect = (url) => url.includes('/connection-profiles/inspect-certificate');
  const isSave = (url, method) => method === 'POST' && /\/api\/v1\/connection-profiles$/.test(url);
  const refusal = (code, environment, error) => ({ code: code === 'device_name_unresolved' ? 400 : 403, body: {
    error, cause: { code, severity: 'warning', summary: `Server sentence for ${code}, so nothing was sent to the device.`, evidence: { environment } } } });

  await hash(page, 'consumers/connections/new');
  await selectLabel(page, `${form}-adapter`, 'TrueNAS Community Edition');
  await page.wait(`document.querySelector('${form}-host')`, 'the new connection fields');
  await page.fill(`${form}-name`, 'Example NAS connection');
  check('first connection: no environment is chosen in advance', await page.eval(`![...document.querySelectorAll('${form} [name=environment]')].some((e) => e.checked)`));
  await page.fill(`${form}-host`, '192.0.2.10');
  check('first connection: without the environment nothing is read, and the form says what is missing',
    !inspections().length && /Choose the environment\./.test(await trust()), await trust());

  // Production, an address outside the production device addresses. The token field is still empty.
  const sent = await read('the refused read', () => env('production'));
  const body = sent.length === 1 && sent[0].body ? JSON.parse(sent[0].body) : {};
  check('first connection: the certificate is read by itself, with the destination only and without a token',
    Object.keys(body).sort().join(',') === 'adapter,allowLoopback,environment,host,port' && !(await text(`${form}-token-error`)), sent[0]?.body);
  await page.fill(`${form}-token`, token);
  const hostError = await text(`${form}-host-error`);
  const status = await trust();
  check('first connection: the refusal is told at the address', /outside the device addresses for Production/.test(hostError), hostError);
  check('first connection: the read says what did not happen, how the addresses are corrected and what to do then',
    /not read\. Nothing was sent to the system\./.test(status) && /Settings → Device addresses/.test(status) &&
    /Then read the certificate again\./.test(status), status);
  check('first connection: one message, not a second one under the certificate', !(await text(`${form}-pins-error`)), await text(`${form}-pins-error`));
  check('first connection: no raw server words appear',
    !/environment refused|netguard|lookup /.test(await text(form)), await text(form));
  await page.shot('first-connection-refused-dark-1280');
  await page.scheme('light');
  await page.shot('first-connection-refused-light-1280');
  await page.scheme('dark');

  // Saving the refused destination stops in the browser, at the field to correct, without suggesting manual pins.
  const savesBefore = saves().length;
  await page.click(`${form}-submit`);
  check('first connection: saving stops before anything is sent and points at the address',
    /^One field needs attention before this can be saved\. Nothing was sent\.$/.test(await text(`${form}-error`)) &&
    await page.eval(`document.activeElement?.id === '${form.slice(1)}-host'`) && saves().length === savesBefore,
    `${await text(`${form}-error`)} | focus ${await page.eval('document.activeElement?.id')} | ${await page.eval(`[...document.querySelectorAll('${form} .has-error')].map((e) => e.dataset.field + ': ' + e.querySelector('.field-error').textContent).join(' | ')`)}`);
  check('first connection: no manual pins offered as a way around the refusal', !(await page.exists(`${form} [data-manual-trust]`)));
  await read('the repeated read');
  check('first connection: reading again without a change is refused again', /outside the device addresses for Production/.test(await text(`${form}-host-error`)));

  // Another environment: the old result is gone, and the new one names the environment field.
  await read('the staging read', () => env('staging'));
  check('first connection: an environment without device addresses is told at the environment',
    /No device addresses are configured for Staging yet\./.test(await text(`${form}-environment-error`)) &&
    /Settings → Device addresses/.test(await trust()) && !(await text(`${form}-host-error`)));
  // While somebody types, the old answer is gone and nothing is read yet.
  const quiet = inspections().length;
  await page.eval(`(() => { const e = document.querySelector('${form}-host'); e.value = '192.0.2.1'; e.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  check('first connection: typing clears the environment refusal and reads nothing', !(await text(`${form}-environment-error`)) && inspections().length === quiet, await trust());

  // Lab, the double on loopback: refused until loopback is allowed, then read.
  await env('lab');
  await read('the loopback read', () => page.fill(`${form}-host`, `https://${server.device.host}:${server.device.port}/login`));
  check('first connection: a pasted URL fills the address and the port',
    await page.eval(`document.querySelector('${form}-host').value === '${server.device.host}' && document.querySelector('${form}-port').value === '${server.device.port}'`) &&
    (await text(`${form} [data-field=port] summary`)) === `Change port (${server.device.port})`);
  check('first connection: loopback is told with the lab switch and the lab network that allow it',
    /this server itself/.test(await text(`${form}-host-error`)) && /Allow a loopback address/.test(await trust()) &&
    /lab networks under Settings → Server settings/.test(await trust()), await trust());

  // DNS or the device is still wrong: refused. Corrected outside the form: the same form reads at once.
  await page.rules([{ match: (url) => isInspect(url), fulfill: refusal('device_name_unresolved', 'lab', 'environment refused: the management host did not resolve to an address on this server') }]);
  try {
    await read('the read before the correction', () => page.check(`${form}-allowLoopback`));
  } finally {
    await page.rules([]);
  }
  check('first connection: a refusal before the correction is told at the address',
    /does not resolve on the VERNIMP server/.test(await text(`${form}-host-error`)) && /Then read the certificate again\./.test(await trust()));
  await read('the read after the correction');
  check('first connection: after the correction the same form reads the certificate without any change',
    await page.exists(`${form} [data-approve-key]`) && !(await text(`${form}-host-error`)) &&
    (await text(`${form} [data-certificate-review]`)).includes(server.device.host));
  check('first connection: the review says where to compare the fingerprint, and the credential field when it is sent',
    (await text(`${form} [data-compare-where]`)).includes(`https://${server.device.host}:`) &&
    /sends it only once the certificate is trusted\./.test(await text(`${form} [data-field=token] .hint`)), await text(`${form} [data-compare-where]`));
  await page.check(`${form} [data-approve-key]`);

  // The address changed between the read and the save: the server refuses the save. That request did reach
  // the server, so nothing claims otherwise; the token was cleared and is typed again, and saving again is
  // possible at once, without reading the certificate again.
  const refusedSave = refusal('device_address_outside_environment', 'lab', 'environment refused: the management host is outside the configured lab device addresses');
  await page.rules([{ match: (url, method) => isSave(url, method), fulfill: refusedSave }]);
  try {
    const before = saves().length;
    const readsBefore = inspections().length;
    await page.click(`${form}-submit`);
    await page.wait(`document.querySelector('${form}-error')?.textContent.trim() && !/Working/.test(document.querySelector('${form}-error').textContent)`, 'the refused save');
    const error = await text(`${form}-error`);
    const saved = saves().slice(before);
    check('first connection: a refused save reached the server with the token, once',
      saved.length === 1 && /connection-profiles$/.test(saved[0].url) && saved[0].body.includes(token), saved.map((r) => r.url).join(' '));
    check('first connection: a refused save says what the server said and what to do, never that nothing was sent',
      /Server sentence for device_address_outside_environment/.test(error) && /Then save again\./.test(error) && /Re-enter the cleared secret fields\./.test(error) &&
      !/Nothing was sent\.|stayed in this form/.test(error) && /outside the device addresses for Lab/.test(await text(`${form}-host-error`)), error);
    check('first connection: the token is cleared after the attempt', (await page.eval(`document.querySelector('${form}-token').value`)) === '');
    // Saving again at once: only the cleared token is typed again; the confirmed key still stands.
    await page.fill(`${form}-token`, token);
    await page.click(`${form}-submit`);
    await page.wait(`document.querySelector('${form}-error')?.textContent.trim() && !/Working/.test(document.querySelector('${form}-error').textContent)`, 'the repeated save');
    check('first connection: a repeated refused save is sent again and told the same way, without another read',
      saves().length === before + 2 && /Then save again\./.test(await text(`${form}-error`)) && inspections().length === readsBefore,
      `${saves().length - before} saves`);
  } finally {
    await page.rules([]);
  }
  await page.fill(`${form}-port`, String(server.device.port === 65531 ? 65530 : 65531));
  check('first connection: a changed port discards the confirmed key', !(await page.exists(`${form} [data-approve-key]`)));

  // A name the server cannot resolve. The answer is made in the browser, so no name reaches a resolver.
  await page.rules([{ match: (url) => isInspect(url), fulfill: refusal('device_name_unresolved', 'production', 'environment refused: the management host did not resolve to an address on this server') },
    { match: (url, method) => isSave(url, method), fulfill: { code: 500, body: { error: 'not expected' } } }]);
  try {
    await env('production');
    await read('the unresolved read', () => page.fill(`${form}-host`, 'https://nas.example.test'));
    check('first connection: a name that does not resolve is told at the address with what to try',
      /does not resolve on the VERNIMP server/.test(await text(`${form}-host-error`)) && /IP address/.test(await trust()));
    const before = saves().length;
    await page.fill(`${form}-token`, token);
    await page.click(`${form}-submit`);
    check('first connection: the unresolved name is not saved', saves().length === before);
  } finally {
    await page.rules([]);
  }
  // Manual trust, refused by the server on save: the entered pin and CA stay, only the token is cleared, the
  // refusal is told at the field, and nothing claims that the request did not leave the browser.
  const pin = 'c'.repeat(64);
  // A synthetic PEM block (not a certificate): only the field's form matters here, nothing is saved.
  const ca = '-----BEGIN CERTIFICATE-----\nU3ludGhldGljIHRlc3QgdmFsdWUsIG5vdCBhIGNlcnRpZmljYXRl\n-----END CERTIFICATE-----';
  const entered = async () => (await page.eval(`document.querySelector('${form}-pins').value`)) === pin &&
    (await page.eval(`document.querySelector('${form}-trustedRootsPem').value`)) === ca;
  await page.rules([{ match: (url) => isInspect(url), fulfill: { code: 502, body: { error: 'the system did not answer' } } }]);
  try {
    await read('a system that does not answer', () => page.fill(`${form}-host`, '10.245.71.29'));
    check('first connection: a system that does not answer can still be added by hand', /did not answer/.test(await text(`${form}-pins-error`)) && await page.visible(`${form} [data-manual-trust]`));
    await page.click(`${form} [data-manual-trust]`);
  } finally {
    await page.rules([]);
  }
  await page.fill(`${form}-pins`, pin);
  await page.fill(`${form}-trustedRootsPem`, ca);
  await page.fill(`${form}-token`, token);
  const checks = () => page.requests.filter(r => r.url.includes('/settings/device-addresses'));
  const mark = checks().length;
  await page.click(`${form}-submit`);
  await page.wait(`document.querySelector('${form} [data-pick-address]')`, 'a private address to review before anything is saved');
  check('first connection: nothing was saved for an address that is not allowed', !saves().some((q) => q.body.includes('10.245.71.29')));
  check('first connection: a private address needs an explicit choice', await page.eval(`!document.querySelector('${form} [data-pick-address]').checked`));
  await page.check(`${form} [data-pick-address]`);
  await page.wait(`document.querySelector('${form} [data-address-password]')`, 'the question for the password');
  await page.fill(`${form} [data-address-password]`, ADMIN.password);
  await page.click(`${form} [data-save-address]`);
  await page.wait(`/The address is allowed/.test(document.querySelector('${form} [data-certificate-status]').textContent)`, 'address accepted on the same form');
  check('first connection: granting the one IP sends no token or pin and preserves the draft',
    await entered() && await page.eval(`document.querySelector('${form}-token').value === '${token}'`) &&
    checks().slice(mark).length >= 3 && checks().slice(mark).every(r => !r.body?.includes(token) && !r.body?.includes(pin)));
  await page.rules([{ match: (url, method) => isSave(url, method), fulfill: refusal('device_address_outside_environment', 'production', 'environment refused: outside') }]);
  try {
    const before = saves().length;
    await page.click(`${form}-submit`);
    await page.wait(`document.querySelector('${form}-error')?.textContent.trim() && !/Working/.test(document.querySelector('${form}-error').textContent)`, 'the refused manual save');
    const error = await text(`${form}-error`);
    check('first connection: a refused manual save keeps the entered pin and CA, clears only the token and names the host',
      saves().length === before + 1 && await entered() && (await page.eval(`document.querySelector('${form}-token').value`)) === '' &&
      /outside the device addresses for Production/.test(await text(`${form}-host-error`)) && /Then save again\./.test(error) && !/Nothing was sent\.|stayed in this form/.test(error), error);
  } finally {
    await page.rules([]);
  }

  await hash(page, 'settings/devices');
  // The page itself is driven by device-addresses.test.mjs. Here: the grant made in the form is an entry
  // of the list, and the entries below are what the NAS form then corrects.
  const entry = (kind, ip, environment) => `[data-device-change="${kind}"][data-address="${ip}"][data-environment="${environment}"]`;
  const listed = (ip, environment) => page.wait(`document.querySelector('[data-device-change][data-address="${ip}"][data-environment="${environment}"]')`, `${ip} in ${environment}`);
  const confirm = async (area) => {
    await page.fill(`${area} [data-address-password]`, ADMIN.password);
    await page.click(`${area} [data-save-address]`);
  };
  const reviewed = () => page.wait(`document.querySelector('#modal [data-device-confirm]')`, 'the review');
  const closed = () => page.wait(`!document.querySelector('#modal').open`, 'the dialog to close');
  await listed('10.245.71.29', 'production');
  await page.shot('device-addresses-dark-1280');
  await page.scheme('light');
  await page.shot('device-addresses-light-1280');
  await page.scheme('dark');
  await page.click(entry('remove', '10.245.71.29', 'production'));
  await reviewed();
  await confirm('#modal');
  await closed();
  await page.wait(`document.querySelector('${entry('release', '10.245.71.29', 'production')}')`, 'the confirmed removal');
  check('device addresses: a removed grant stays reserved for its environment', !(await page.exists(entry('remove', '10.245.71.29', 'production'))));
  // Mistaken Staging choice. Only the TLS inspection is simulated. Address
  // changes and the connection use the local API.
  const first = '10.245.71.30';
  const third = '10.245.71.32';
  await page.click('[data-add-devices]');
  await page.fill('#device-add-form-environment', 'staging');
  await page.fill('#device-add-form-addresses', [first, third].join('\n'));
  await page.click('#device-add-form-submit');
  await reviewed();
  await confirm('#modal');
  await closed();
  await listed(third, 'staging');
  await page.click(entry('remove', first, 'staging'));
  await reviewed();
  await confirm('#modal');
  await closed();
  await page.wait(`document.querySelector('${entry('release', first, 'staging')}')`, 'one of the two NAS addresses reserved');

  // Use one additional certificate definition backed only by the lab doubles.
  // Never order a certificate or start a delivery from this browser test.
  const create = async (path, body) => {
    const reply = await api.call('POST', '/api/v1/' + path, body);
    if (reply.status !== 201) throw new Error(`Creating the test ${path} returned ${reply.status}`);
    return reply.body.id;
  };
  const caProfileId = await create('ca-profiles', { name: 'NAS test issuer', directoryUrl: server.ca.directoryUrl, environment: 'lab', tlsRootsPem: server.ca.tlsRootsPem, issuerRootsPem: server.ca.issuerRootsPem, allowLoopback: true });
  const dnsProfileId = await create('dns-profiles', { name: 'NAS test zone', provider: server.dnsProviderId, environment: 'lab', zones: [server.zone], allowLoopback: true, credential: { management_url: server.dns.managementUrl, dns_address: server.dns.dnsAddress } });
  const certificateId = await create('certificates', { name: 'NAS HTTPS', names: [`nas.${server.zone}`], caProfileId, dnsProfileId, environment: 'production', keyPolicy: 'ecdsa-p256' });

  await hash(page, 'consumers/connections/new');
  await selectLabel(page, `${form}-adapter`, 'TrueNAS Community Edition');
  await page.wait(`document.querySelector('${form}-host')`, 'new TrueNAS connection');
  await page.fill(`${form}-name`, 'NAS management');
  await env('production');
  await page.fill(`${form}-token`, token);
  const begin = checks().length;
  // Combine two real server answers to simulate a multi-address DNS result
  // without touching DNS. One address is reserved, the other still active.
  const answers = await Promise.all([first, third].map(host => api.call('POST',
    '/api/v1/settings/device-addresses/check', { host, environment: 'production' })));
  const multi = { ...answers[0].body, answers: answers.flatMap(r => r.body.answers) };
  await page.rules([{ match: url => url.endsWith('/settings/device-addresses/check'), fulfill: { code: 200, body: multi } }]);
  await page.fill(`${form}-host`, first);
  await page.wait(`document.querySelector('${form} [data-move-ip]')?.textContent.includes('Move all 2')`, 'one action for both NAS addresses');
  await page.click(`${form} [data-move-ip]`);
  const groupReview = await text(`${form} [data-device-confirm]`);
  check('first connection: both NAS addresses, source and destination are visible together',
    groupReview.includes(first) && groupReview.includes(third) && groupReview.includes('from Staging to Production'));
  await page.click(`${form} [data-cancel-address]`);
  check('first connection: cancel does not submit either address', checks().slice(begin).every(r => r.method !== 'PUT'));
  await page.rules([]);
  await page.click(`${form} [data-inspect-certificate]`);
  await page.wait(`document.querySelector('${form} [data-move-ip]')`, 'inline move for a blocked NAS address');
  await page.click(`${form} [data-move-ip]`);
  await page.shot('nas-address-review');
  check('first connection: review names both environments and the exact IP', (await text(`${form} [data-device-confirm]`)).includes(`${first} from Staging to Production`));
  await page.click(`${form} [data-cancel-address]`);
  await page.rules([{ match: url => url.endsWith('/settings/device-addresses/check'), fulfill: { code: 200, body: multi } }]);
  await page.click(`${form} [data-inspect-certificate]`);
  await page.wait(`document.querySelector('${form} [data-move-ip]')?.textContent.includes('Move all 2')`, 'review both again');
  await page.click(`${form} [data-move-ip]`);
  await page.rules([{ match: (url) => isInspect(url), fulfill: { code: 200, body: {
    host: first, port: 443, spki: 'a'.repeat(64), fingerprint: 'b'.repeat(64), subject: 'nas', issuer: 'nas', notAfter: '2030-01-01T00:00:00Z', nameMatch: true, chainResult: 'untrusted' } } }]);
  try {
    await confirm(form);
    await page.wait(`document.querySelector('${form} [data-approve-key]')`, 'certificate review after the move');
    const changes = checks().slice(begin).filter(r => r.method === 'PUT');
    check('first connection: a single confirmed move sends exactly the two reviewed addresses',
      changes.length === 1 && JSON.stringify(JSON.parse(changes[0].body).addresses) === JSON.stringify([first, third]));
    check('first connection: the corrected host is no longer marked invalid', !(await text(`${form}-host-error`)) &&
      await page.eval(`!document.querySelector('${form}-host').hasAttribute('aria-invalid')`));
    check('first connection: no NAS credential sent during correction, no auto-trust',
      checks().slice(begin).every(r => !r.body?.includes(token)) &&
      await page.eval(`!document.querySelector('${form} [data-approve-key]').checked && document.querySelector('${form}-token').value === '${token}' && document.querySelector('${form}-host').value === '${first}'`));
    await page.check(`${form} [data-approve-key]`);
    const before = saves().length;
    await page.click(`${form}-submit`);
    await page.wait(`!document.querySelector('${form}')`, 'the saved TrueNAS connection');
    check('first connection: one real connection created in the loopback server', saves().length === before + 1);
  } finally {
    await page.rules([]);
  }
  // Saving leads to the certificate of the system. Nothing answers at this address, so the place is chosen by hand.
  await page.wait(`/^#secure\\/system\\//.test(location.hash) && [...document.querySelectorAll('#main button')].some((b) => b.textContent.trim() === 'Choose the place myself')`, 'the system that could not be read', 60000);
  check('first connection: a system that does not answer is said to be saved, with its cause', /NAS management could not be read/.test(await text('#main')), await text('#main'));
  // The certificate was made for this system, so the person comes from its page.
  await hash(page, `${(await page.eval('location.hash')).slice(1)}?certificate=${certificateId}`);
  await page.wait(`[...document.querySelectorAll('#main button')].some((b) => b.textContent.trim() === 'Choose the place myself')`, 'the system with the certificate', 60000);
  await page.clickText('Choose the place myself', '#main');
  await page.wait(`document.querySelector('[data-place]')`, 'the places of the NAS');
  if (!(await page.exists('[data-place]:checked'))) await page.click('[data-place]');
  await page.wait(`[...document.querySelectorAll('.secure-option')].some((o) => o.textContent.includes('NAS HTTPS'))`, 'the certificates that fit');
  await page.eval(`[...document.querySelectorAll('.secure-option')].find((o) => o.textContent.includes('NAS HTTPS')).querySelector('input').click()`);
  check('first connection: the place is checked at the address of its connection', /Checked at the address of the connection/.test(await text('.secure-place.is-on')), await text('.secure-place.is-on'));
  await page.clickText('Review', '#main');
  await page.wait(`document.querySelector('#secure-confirm')`, 'the review of the NAS');
  const review = await text('#main');
  const { systemSetups } = await get('/api/v1/system-setups');
  const draft = await get(`/api/v1/system-setups/${systemSetups.find((s) => s.connectionName === 'NAS management').id}`);
  check('first connection: the review pairs the NAS web UI with the selected certificate, and nothing is done yet',
    /NAS HTTPS/.test(review) && review.includes(first) && /Nothing is ordered or delivered yet\./.test(review) && draft.state === 'draft' && draft.plan.places.length === 1 &&
    draft.plan.places[0].kind === 'web_ui' && draft.plan.certificateId === certificateId && !(await get('/api/v1/consumers')).consumers.some((c) => c.connectionProfileId === draft.connectionProfileId),
    JSON.stringify(draft.plan) + review);
  // Leave the review so the next walk starts from a plain page.
  await hash(page, 'systems');
}
