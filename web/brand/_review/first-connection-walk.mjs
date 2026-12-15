// The first connection of a new consumer when the device address policy refuses the management host.
// Against the loopback development server: its production list holds one documentation address and its
// staging list is empty, so the refusals below come from the real server. Only IP literals reach it, so
// no name is ever resolved; the name-based cases and the refusals of a later save are answered in the
// browser and never leave it. The token is a disposable fixture.
//
// It also proves the way back: a correction made outside the form (DNS, the device, the server's address
// lists) is picked up by checking again on the same form, in normal and in manual mode, without retyping
// anything but the cleared token, and a refused save says that it reached the server. The first check needs
// no API token, pins and CA entered by hand survive every refusal, and a changed host, port or environment
// never shows the answer that belonged to the old destination.
export async function firstConnectionWalk({ page, check, hash, selectLabel, server, ADMIN, get, api, approve, confirmDialog, dialogGone }) {
  const form = '#consumer-form';
  const token = 'synthetic-first-connection-token-0001';
  const inspections = () => page.requests.filter((r) => r.url.includes('/connection-profiles/inspect-certificate'));
  const saves = () => page.requests.filter((r) => r.method === 'POST' && /\/api\/v1\/(connection-profiles|consumers)$/.test(r.url));
  const text = (selector) => page.eval(`document.querySelector(${JSON.stringify(selector)})?.textContent.replace(/\\s+/g,' ').trim() || ''`);
  const settled = `!document.querySelector('${form} [data-inspect-certificate]').disabled && !/Reading|Checking/.test(document.querySelector('${form} [data-certificate-status]').textContent)`;
  const read = async (what, button = `${form} [data-inspect-certificate]`) => {
    const before = inspections().length;
    await page.click(button);
    await page.wait(settled, what, 15000);
    return inspections().slice(before);
  };
  const isInspect = (url) => url.includes('/connection-profiles/inspect-certificate');
  const isSave = (url, method) => method === 'POST' && /\/api\/v1\/(connection-profiles|consumers)$/.test(url);
  const refusal = (code, environment, error) => ({ code: code === 'device_name_unresolved' ? 400 : 403, body: {
    error, cause: { code, severity: 'warning', summary: `Server sentence for ${code}, so nothing was sent to the device.`, evidence: { environment } } } });

  await hash(page, 'consumers/new');
  await selectLabel(page, `${form}-adapter`, 'TrueNAS Community Edition');
  await page.eval(`document.querySelector('${form} [name=connectionMode][value=new]').click()`);
  await page.wait(`document.querySelector('${form}-host')`, 'the new connection fields');
  await page.fill(`${form}-name`, 'Example NAS');
  await page.fill(`${form}-connectionName`, 'Example NAS connection');
  await page.fill(`${form}-environment`, 'production');
  await page.fill(`${form}-host`, '192.0.2.10');
  await page.fill(`${form}-port`, '443');

  // The first check needs no API token: it is offered, and answered, with the token field still empty.
  check('first connection: the first check is offered before any API token is entered',
    !(await page.eval(`document.querySelector('${form} [data-inspect-certificate]').disabled`)) &&
    (await page.eval(`document.querySelector('${form}-token').value`)) === '');
  // Production, an address outside the production device addresses.
  const sent = await read('the refused read');
  const body = sent.length === 1 && sent[0].body ? JSON.parse(sent[0].body) : {};
  check('first connection: the first read sends the destination only and asks for no token',
    Object.keys(body).sort().join(',') === 'adapter,allowLoopback,environment,host,port' && !(await text(`${form}-token-error`)) &&
    !/token (is )?required|enter the (api )?token/i.test(await text(`${form} [data-certificate-status]`)), sent[0]?.body);
  await page.fill(`${form}-token`, token);
  const hostError = await text(`${form}-host-error`);
  const status = await text(`${form} [data-certificate-status]`);
  check('first connection: the refusal is told at the management host', /outside the device addresses for Production/.test(hostError), hostError);
  check('first connection: the read says what did not happen, how the addresses are corrected and what to do then',
    /not read\. Nothing was sent to the device, and the API token stayed in this form\./.test(status) && /Settings → Device addresses/.test(status) &&
    /Then read the certificate again\.$/.test(status), status);
  check('first connection: one message, not a second one under the pins', !(await text(`${form}-pins-error`)), await text(`${form}-pins-error`));
  check('first connection: no raw server words appear',
    !/environment refused|netguard|lookup /.test(await text(form)), await text(form));
  await page.shot('first-connection-refused-dark-1280');
  await page.scheme('light');
  await page.shot('first-connection-refused-light-1280');
  await page.scheme('dark');

  // Saving the refused destination stops in the browser, at the field to correct, without suggesting manual pins.
  const savesBefore = saves().length;
  await page.click(`${form}-submit`);
  check('first connection: saving stops before anything is sent and points at the management host',
    /^One field needs attention before this can be saved\. Nothing was sent\.$/.test(await text(`${form}-error`)) &&
    await page.eval(`document.activeElement?.id === '${form.slice(1)}-host'`) && saves().length === savesBefore,
    `${await text(`${form}-error`)} | focus ${await page.eval('document.activeElement?.id')} | ${await page.eval(`[...document.querySelectorAll('${form} .has-error')].map((e) => e.dataset.field + ': ' + e.querySelector('.field-error').textContent).join(' | ')`)}`);
  check('first connection: no manual pins offered as a way around the refusal', !/manually/.test(await text(`${form}-pins-error`)));

  // Manual trust keeps the refusal for the same destination, and offers its own way to check again.
  await page.click(`${form} [data-manual-trust]`);
  await page.click(`${form}-submit`);
  check('first connection: manual trust keeps the refusal for the same destination', saves().length === savesBefore &&
    /outside the device addresses/.test(await text(`${form}-host-error`)) && /The management host was refused\./.test(await text(`${form} [data-certificate-status]`)));
  check('first connection: manual trust can check the address again, and says so as the last step',
    await page.visible(`${form} [data-address-recheck]`) && /Then check the address again\.$/.test(await page.eval(`document.querySelector('${form} [data-address-step]').textContent.trim()`)),
    await text(`${form} [data-certificate-status]`));
  const pin = 'c'.repeat(64);
  // A synthetic PEM block (not a certificate): only the field's form matters here, nothing is saved.
  const ca = '-----BEGIN CERTIFICATE-----\nU3ludGhldGljIHRlc3QgdmFsdWUsIG5vdCBhIGNlcnRpZmljYXRl\n-----END CERTIFICATE-----';
  await page.fill(`${form}-pins`, pin);
  await page.fill(`${form}-trustedRootsPem`, ca);
  const entered = async () => (await page.eval(`document.querySelector('${form}-pins').value`)) === pin &&
    (await page.eval(`document.querySelector('${form}-trustedRootsPem').value`)) === ca;
  // A repeated refusal from the real server: still refused, the pin is kept, no token was sent.
  const again = await read('the repeated manual check', `${form} [data-address-recheck]`);
  check('first connection: a repeated check without a change is refused again, keeps the entered pin and CA and sends no token',
    again.length === 1 && !again[0].body.includes(token) && !again[0].body.includes(pin) && /outside the device addresses/.test(await text(`${form}-host-error`)) &&
    await entered() && await page.visible(`${form} [data-address-recheck]`),
    `${again.length} ${await text(`${form} [data-certificate-status]`)}`);
  // The address list was corrected on the server: the next check is accepted, on the same form, with nothing retyped.
  await page.rules([{ match: (url) => isInspect(url), fulfill: { code: 200, body: {
    host: '192.0.2.10', port: 443, spki: 'a'.repeat(64), fingerprint: 'b'.repeat(64), subject: 'nas', issuer: 'nas', notAfter: '2030-01-01T00:00:00Z', nameMatch: true, chainResult: 'untrusted' } } }]);
  try {
    await read('the accepted manual check', `${form} [data-address-recheck]`);
  } finally {
    await page.rules([]);
  }
  check('first connection: after the correction the same form is accepted, the refusal is gone and the pin and CA are kept',
    !(await text(`${form}-host-error`)) && /The management host was accepted\. The pins and CA certificates entered here are kept\./.test(await text(`${form} [data-certificate-status]`)) &&
    await entered() && !(await page.exists(`${form} [data-address-recheck]`)),
    `${await text(`${form}-host-error`)} | ${await text(`${form} [data-certificate-status]`)}`);
  // The acceptance belongs to that host: another host drops it, and going back does not bring the old answer back.
  await page.fill(`${form}-host`, '192.0.2.11');
  check('first connection: another host drops the accepted result and keeps the entered pin and CA',
    !(await text(`${form} [data-certificate-status]`)) && !(await text(`${form}-host-error`)) && await entered(), await text(`${form} [data-certificate-status]`));
  await page.fill(`${form}-host`, '192.0.2.10');
  check('first connection: returning to the first host shows no old result, accepted or refused',
    !(await text(`${form} [data-certificate-status]`)) && !(await text(`${form}-host-error`)) && await entered(), await text(`${form} [data-certificate-status]`));
  await page.click(`${form} [data-manual-trust]`);

  // Back in normal mode the real server refuses the same destination again: a new answer, not the old one.
  await read('the read after manual trust');
  check('first connection: reading again after a success asks the server again and shows its answer',
    /outside the device addresses for Production/.test(await text(`${form}-host-error`)) && /Then read the certificate again\./.test(await text(`${form} [data-certificate-status]`)));

  // Another environment: the old result is gone, and the new one names the environment field.
  await page.fill(`${form}-environment`, 'staging');
  check('first connection: changing the environment clears the old refusal without another message',
    !(await text(`${form}-host-error`)) && !(await text(`${form} [data-certificate-status]`)));
  await read('the staging read');
  check('first connection: an environment without device addresses is told at the environment',
    /No device addresses are configured for Staging yet\./.test(await text(`${form}-environment-error`)) &&
    /Settings → Device addresses/.test(await text(`${form} [data-certificate-status]`)) && !(await text(`${form}-host-error`)));
  await page.fill(`${form}-port`, '8443');
  check('first connection: changing the port clears the environment refusal too', !(await text(`${form}-environment-error`)) && !(await text(`${form} [data-certificate-status]`)));

  // Lab, the double on loopback: refused until loopback is allowed, then read.
  await page.fill(`${form}-environment`, 'lab');
  await page.fill(`${form}-host`, server.device.host);
  await page.fill(`${form}-port`, String(server.device.port));
  await read('the loopback read');
  check('first connection: loopback is told with the lab switch and the lab network that allow it',
    /this server itself/.test(await text(`${form}-host-error`)) && /Allow a loopback address/.test(await text(`${form} [data-certificate-status]`)) &&
    /lab_networks/.test(await text(`${form} [data-certificate-status]`)));
  await page.check(`${form}-allowLoopback`);
  check('first connection: allowing loopback clears the refusal', !(await text(`${form}-host-error`)));

  // DNS or the device is still wrong: refused. Corrected outside the form: the same form reads at once.
  await page.rules([{ match: (url) => isInspect(url), fulfill: refusal('device_name_unresolved', 'lab', 'environment refused: the management host did not resolve to an address on this server') }]);
  try {
    await read('the read before the correction');
  } finally {
    await page.rules([]);
  }
  check('first connection: a refusal before the correction is told at the management host',
    /does not resolve on the VERNIMP server/.test(await text(`${form}-host-error`)) && /Then read the certificate again\./.test(await text(`${form} [data-certificate-status]`)));
  await read('the read after the correction');
  check('first connection: after the correction the same form reads the certificate without any change',
    await page.exists(`${form} [data-approve-key]`) && !(await text(`${form}-host-error`)) &&
    (await text(`${form} [data-certificate-review]`)).includes(server.device.host));
  check('first connection: the review says where to compare the fingerprint and that no token is sent before the confirmation',
    /certificate details on the device itself/.test(await text(`${form} [data-compare-where]`)) &&
    (await text(`${form} [data-compare-where]`)).includes(`https://${server.device.host}:`) &&
    /No API token is sent until you confirm\./.test(await text(`${form} [data-compare-where]`)), await text(`${form} [data-compare-where]`));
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
  check('first connection: a changed port discards the confirmed key', !(await page.exists(`${form} [data-approve-key]`)) &&
    /destination changed/.test(await text(`${form} [data-certificate-status]`)));

  // A name the server cannot resolve. The answer is made in the browser, so no name reaches a resolver.
  await page.rules([{ match: (url) => isInspect(url), fulfill: refusal('device_name_unresolved', 'production', 'environment refused: the management host did not resolve to an address on this server') },
    { match: (url, method) => isSave(url, method), fulfill: { code: 500, body: { error: 'not expected' } } }]);
  try {
    await page.fill(`${form}-environment`, 'production');
    await page.fill(`${form}-host`, 'nas.example.test');
    await page.fill(`${form}-port`, '443');
    await read('the unresolved read');
    check('first connection: a name that does not resolve is told at the management host with what to try',
      /does not resolve on the VERNIMP server/.test(await text(`${form}-host-error`)) && /IP address/.test(await text(`${form} [data-certificate-status]`)));
    const before = saves().length;
    await page.fill(`${form}-token`, token);
    await page.click(`${form}-submit`);
    check('first connection: the unresolved name is not saved', saves().length === before);
  } finally {
    await page.rules([]);
  }
  // Manual trust, refused by the server on save: the entered pin and CA stay, only the token is cleared, the
  // refusal is told at the field, and nothing claims that the request did not leave the browser.
  await page.click(`${form} [data-manual-trust]`);
  await page.fill(`${form}-host`, '10.245.71.29');
  await page.fill(`${form}-pins`, pin);
  await page.fill(`${form}-trustedRootsPem`, ca);
  await page.fill(`${form}-token`, token);
  const checks = () => page.requests.filter(r => r.url.includes('/settings/device-addresses'));
  const mark = checks().length;
  await page.click(`${form} [data-check-device]`);
  await page.wait(`document.querySelector('${form} [data-pick-address]')`, 'a private address to review');
  check('first connection: a private address needs an explicit choice', await page.eval(`!document.querySelector('${form} [data-pick-address]').checked`));
  await page.check(`${form} [data-pick-address]`);
  await page.fill(`${form} [data-address-password]`, ADMIN.password);
  await page.click(`${form} [data-save-address]`);
  await page.wait(`/management host was accepted/.test(document.querySelector('${form} [data-certificate-status]').textContent)`, 'address accepted on the same form');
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
  const section = '[data-devices="production"]';
  const remove = `${section} [data-remove-address="10.245.71.29"]`;
  check('device addresses: the settings page shows the exact grant and keeps installation defaults',
    await page.visible(remove) && /Installation defaults/.test(await text(section)) &&
    await page.eval(`document.querySelectorAll('[data-devices]').length === 3`));
  await page.shot('device-addresses-dark-1280');
  await page.scheme('light');
  await page.shot('device-addresses-light-1280');
  await page.scheme('dark');
  await page.click(remove);
  await page.fill(`${section} [data-address-password]`, ADMIN.password);
  await page.click(`${section} [data-save-address]`);
  await page.wait(`!document.querySelector('${remove}')`, 'the confirmed removal');
  check('device addresses: removal leaves the installed list intact', /Installation defaults/.test(await text(section)));
  // Mistaken Staging choice, followed by removal. Only the TLS inspection is
  // simulated. Address changes, connection and consumer use the local API.
  const source = '[data-devices="staging"]';
  const first = '10.245.71.30';
  const second = '10.245.71.31';
  const third = '10.245.71.32';
  const confirm = async (area) => {
    await page.fill(`${area} [data-address-password]`, ADMIN.password);
    await page.click(`${area} [data-save-address]`);
  };
  await page.fill(`${source} [data-enter-address]`, [first, second].join('\n'));
  await page.click(`${source} [data-add-address]`);
  await confirm(source);
  const pick = (area, ip) => `${area} [data-device-pick][value="${ip}"]`;
  await page.wait(`document.querySelector('${pick(source, second)}')`, 'two exact Staging entries');
  for (const ip of [first, second]) await page.check(pick(source, ip));
  await page.click(`${source} [data-move-selected]`);
  await page.click(`${source} [data-cancel-move]`);
  check('device addresses: cancel before choosing a destination keeps focus and the selected addresses',
    !(await page.exists(`${source} [data-move-target]`)) &&
    await page.eval(`document.activeElement.matches('${source} [data-move-selected]') && document.querySelectorAll('${source} [data-device-pick]:checked').length === 2`));
  await page.click(`${source} [data-move-selected]`);
  await page.fill(`${source} [data-move-target]`, 'lab');
  check('device addresses: the bulk move names its destination', await page.visible(`${source} [data-save-address]`) &&
    (await text(`${source} [data-device-confirm]`)).includes('from Staging to Lab'));
  await page.check(pick(source, first), false);
  check('device addresses: no stale move is still armed', !(await page.exists(`${source} [data-save-address]`)));
  await page.check(`${source} [data-pick-all]`);
  await page.click(`${source} [data-remove-selected]`);
  await page.shot('device-bulk-review');
  const summary = await text(`${source} [data-device-confirm]`);
  check('device addresses: both selected addresses are named before removal', summary.includes(first) && summary.includes(second));
  const isChange = (url, method) => method === 'PUT' && url.endsWith('/settings/device-addresses');
  let release;
  const holdResponse = new Promise(resolve => { release = resolve; });
  await page.rules([{ match: isChange, holdResponse }]);
  try {
    await confirm(source);
    await page.wait(`document.querySelector('${source} [data-device-confirm][aria-busy]')`, 'pending batch change');
    check('device addresses: the batch stays fixed until the server answers',
      await page.eval(`document.querySelector('${pick(source, first)}').disabled && document.querySelector('${source} [data-remove-selected]').disabled`));
  } finally {
    release();
    await page.rules([]);
  }
  await page.wait(`!document.querySelector('${pick(source, first)}') && !document.querySelector('${pick(source, second)}')`, 'both entries removed');
  await page.fill(`${section} [data-enter-address]`, second);
  await page.click(`${section} [data-add-address]`);
  await page.wait(`document.querySelector('${section} [data-save-address]')`, 'recover a removed address');
  check('device addresses: a removed entry can explicitly change environments', (await text(`${section} [data-device-confirm]`)).includes('from Staging to Production'));
  await confirm(section);
  await page.wait(`document.querySelector('${pick(section, second)}')`, 'second moved to Production');
  await page.click(`${section} [data-move-address="${second}"]`);
  await page.fill(`${section} [data-move-target]`, 'lab');
  await page.click(`${section} [data-cancel-address]`);
  check('device addresses: Cancel closes the destination picker and restores focus', await page.eval(
    `!document.querySelector('${section} [data-move-target]') && document.activeElement?.dataset.moveAddress === '${second}'`));
  await page.click(`${section} [data-move-address="${second}"]`);
  await page.fill(`${section} [data-move-target]`, 'lab');
  await page.rules([{ match: isChange, fulfill: { code: 502, body: { error: 'No confirmed answer' } } }]);
  try {
    await confirm(section);
    await page.wait(`document.querySelector('${section} [data-address-error]')?.textContent.includes('History')`, 'unconfirmed move');
    check('device addresses: no second submit after a lost reply', await page.eval(`document.querySelector('${section} [data-save-address]').disabled`));
    await page.click(`${section} [data-cancel-address]`);
  } finally {
    await page.rules([]);
  }
  await page.click(`${section} [data-move-address="${second}"]`);
  await page.fill(`${section} [data-move-target]`, 'lab');
  await confirm(section);
  const lab = '[data-devices="lab"]';
  await page.wait(`document.querySelector('${pick(lab, second)}') && !document.querySelector('${pick(section, second)}')`, 'production address reused in Lab');
  await page.fill(`${source} [data-enter-address]`, third);
  await page.click(`${source} [data-add-address]`);
  await page.wait(`document.querySelector('${source} [data-save-address]')`, 'second NAS address in Staging');
  await confirm(source);
  await page.wait(`document.querySelector('${pick(source, third)}')`, 'second NAS address saved');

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

  await hash(page, 'consumers/new');
  await selectLabel(page, `${form}-adapter`, 'TrueNAS Community Edition');
  await page.eval(`document.querySelector('${form} [name=connectionMode][value=new]').click()`);
  await page.wait(`document.querySelector('${form}-host')`, 'new TrueNAS connection');
  await page.fill(`${form}-name`, 'NAS after correction');
  await page.fill(`${form}-connectionName`, 'NAS management');
  await page.fill(`${form}-environment`, 'production');
  await page.fill(`${form}-host`, first);
  await page.fill(`${form}-port`, '443');
  await page.fill(`${form}-token`, token);
  const begin = checks().length;
  // Combine two real server answers to simulate a multi-address DNS result
  // without touching DNS. One address is reserved, the other still active.
  const answers = await Promise.all([first, third].map(host => api.call('POST',
    '/api/v1/settings/device-addresses/check', { host, environment: 'production' })));
  const multi = { ...answers[0].body, answers: answers.flatMap(r => r.body.answers) };
  await page.rules([{ match: url => url.endsWith('/settings/device-addresses/check'), fulfill: { code: 200, body: multi } }]);
  await page.click(`${form} [data-check-device]`);
  await page.wait(`document.querySelector('${form} [data-move-ip]')?.textContent.includes('Move all 2')`, 'one action for both NAS addresses');
  await page.click(`${form} [data-move-ip]`);
  const groupReview = await text(`${form} [data-device-confirm]`);
  check('first connection: both NAS addresses, source and destination are visible together',
    groupReview.includes(first) && groupReview.includes(third) && groupReview.includes('from Staging to Production'));
  await page.click(`${form} [data-cancel-address]`);
  check('first connection: cancel does not submit either address', checks().slice(begin).every(r => r.method !== 'PUT'));
  await page.rules([]);
  await page.click(`${form} [data-check-device]`);
  await page.wait(`document.querySelector('${form} [data-move-ip]')`, 'inline move for a blocked NAS address');
  await page.click(`${form} [data-move-ip]`);
  await page.shot('nas-address-review');
  check('first connection: review names both environments and the exact IP', (await text(`${form} [data-device-confirm]`)).includes(`${first} from Staging to Production`));
  await page.click(`${form} [data-cancel-address]`);
  await page.rules([{ match: url => url.endsWith('/settings/device-addresses/check'), fulfill: { code: 200, body: multi } }]);
  await page.click(`${form} [data-check-device]`);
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
    await page.wait(`!document.querySelector('${form}')`, 'saved TrueNAS consumer');
    check('first connection: one real connection and one consumer created in the loopback server', saves().length === before + 2 && /connection-profiles$/.test(saves()[before].url) && /consumers$/.test(saves()[before+1].url));
  } finally {
    await page.rules([]);
  }
  await page.wait(`document.querySelector('#binding-form-certificateId')`, 'the NAS binding page');
  await selectLabel(page, '#binding-form-certificateId', 'NAS HTTPS');
  check('first connection: the NAS supplies its own verification endpoint', !(await page.visible('#binding-form-endpoints-0-host')));
  await page.click('#binding-form-submit');
  await confirmDialog(page, 'Approve: Pair NAS HTTPS');
  await approve(page);
  await dialogGone(page);
  await page.wait(`!document.querySelector('#binding-form')`, 'NAS pairing');
  const nas = (await get('/api/v1/consumers')).consumers.find(c => c.name === 'NAS after correction');
  const saved = await get(`/api/v1/consumers/${nas.id}`);
  check('first connection: the NAS web UI is paired to the selected certificate',
    saved.bindings.length === 1 && saved.bindings[0].kind === 'web_ui' && saved.bindings[0].certificateId === certificateId);
  // Leave the editor so the next walk starts from a plain page.
  await hash(page, 'consumers');
}
