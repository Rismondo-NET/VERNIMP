// "Add a certificate" in a browser against the real loopback server, its CA, its DNS and its device double: a new
// system to a certificate seen on the wire, then another place of the same system. It counts what a person has to do.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { runConsoleWalk } from './console-walk.mjs';
import { SPACING } from './geometry-walk.mjs';

test('secure a system', () => runConsoleWalk('secure a system', async ({ page, dev, capture, phase }) => {
  const { info } = dev;
  const admin = { username: 'admin', password: randomUUID() };
  const client = dev.client();
  const must = async (method, path, body) => {
    const answer = await client.call(method, '/api/v1/' + path, body);
    assert.ok(answer.status < 300, `${path}: ${answer.status}`);
    return answer.body;
  };
  await must('POST', 'bootstrap', { ...admin, token: info.bootstrapToken });
  await must('POST', 'session', admin);
  // The first system runs under "Every time", so the password field is seen; the second under the default.
  await must('PUT', 'settings/confirm-again', { value: 'always' });
  await must('POST', 'ca-profiles', { name: 'Lab CA', directoryUrl: info.ca.directoryUrl, environment: 'lab', tlsRootsPem: info.ca.tlsRootsPem, issuerRootsPem: info.ca.issuerRootsPem, allowLoopback: true });
  await must('POST', 'dns-profiles', { name: 'Lab DNS', provider: info.dnsProviderId, environment: 'lab', zones: [info.zone], allowLoopback: true,
    credential: { management_url: info.dns.managementUrl, dns_address: info.dns.dnsAddress } });

  const seen = (expression, what, ms = 10000) => page.wait(expression, what, ms);
  const choose = (selector, value) => page.eval(`(() => { const e = document.querySelector('${selector}'); e.value = ${JSON.stringify(value)}; e.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  const main = () => page.text('main');
  const step = async (label) => { counts.clicks++; await page.clickText(label, 'main'); };
  const type = async (selector, value) => { counts.typed++; await page.fill(selector, value); };
  const tick = async (selector) => { counts.clicks++; await page.click(selector); };
  let counts;
  const looks = async (name) => {
    for (const width of [1280, 768, 390]) {
      await page.size(width, 900);
      assert.ok(await page.eval('document.documentElement.scrollWidth <= innerWidth'), `${name} fits at ${width}`);
      assert.deepEqual((await page.eval(SPACING)).tight, [], `${name} at ${width}: button spacing`);
      for (const scheme of capture ? ['light', 'dark'] : []) {
        await page.scheme(scheme);
        await page.shot(`${name}-${scheme}-${width}`, { viewport: true });
      }
    }
    assert.ok(await page.eval(`document.querySelectorAll('main .primary:not([hidden])').length <= 1 || [...document.querySelectorAll('main .primary')].filter((b) => b.getClientRects().length).length <= 1`), `${name} has one main button`);
    await page.size(1280, 900);
  };

  await page.size(1280, 900);
  await page.goto(info.url + '/#secure');
  await seen(`document.querySelector('#signin-username')`, 'the sign-in page');
  await page.fill('#signin-username', admin.username);
  await page.fill('#signin-password', admin.password);
  await page.click('#sign-in-submit');

  // The advice of a cause keeps its words in the line, also inside a step of the progress.
  // Beside the page, which is still being drawn after the sign-in.
  await page.eval(`document.body.insertAdjacentHTML('beforeend', '<ol class="track secure-track" id="advice"><li class="is-failed"><span class="track-icon">!</span><div class="track-copy"><strong>Deliver</strong>' + Vernimp.causes.commands([Vernimp.causes.releaseCommand('Release it')], 'advice').text + '</div></li></ol>'); document.querySelector('#advice details').open = true`);
  assert.equal(await page.eval(`getComputedStyle(document.querySelector('#advice .hint strong')).display`), 'inline');
  assert.equal(await page.eval(`getComputedStyle(document.querySelector('#advice .track-copy > strong')).display`), 'block');
  for (const [width, scheme] of capture ? [[1920, 'light'], [1280, 'dark'], [390, 'light']] : []) {
    await page.size(width, 900);
    await page.scheme(scheme);
    await page.eval(`document.querySelector('#advice').scrollIntoView({ block: 'center' })`);
    await page.shot(`advice-${scheme}-${width}`, { viewport: true });
  }
  await page.size(1280, 900);
  await page.scheme('light');
  await page.eval(`document.querySelector('#advice').remove()`);

  // ---- a new system: one form, no list with nothing in it ----
  const f = '#secure-system-form';
  await seen(`!document.querySelector('#shell').hidden`, 'the shell');
  await page.eval(`location.hash = '#secure'`);
  await seen(`document.querySelector('${f}-adapter')`, 'the form for the first system');
  counts = { clicks: 0, typed: 0 };
  await choose(`${f}-adapter`, info.adapterType);
  await seen(`document.querySelector('${f}-host')`, 'the address');
  assert.ok(await page.eval(`document.querySelector('${f}-submit').getBoundingClientRect().bottom <= innerHeight`), 'the whole form fits on one screen');
  await tick(`${f} [name=environment][value=lab]`);
  // Only a double on the same computer needs this.
  await page.check(`${f}-allowLoopback`);
  await type(`${f}-host`, `${info.device.host}:${info.device.port}`);
  await seen(`document.querySelector('[data-approve-key]')`, 'the certificate of the system without asking for it');
  assert.equal(await page.eval(`document.querySelector('${f}-token').value`), '');
  await tick('[data-approve-key]');
  await type(`${f}-token`, info.device.token);
  await looks('secure-new');
  await step('Add this system');
  await seen(`document.querySelectorAll('[data-place]').length === 4`, 'the places');
  phase('system added');
  await tick('[data-place]');
  await seen(`/Cannot be validated: no DNS provider covers it\\./.test(document.querySelector('#secure-certificate').textContent)`, 'the name that cannot be validated');
  await type('#secure-name', 'fw.example.test');
  await step('Add name');
  await seen(`/Validated through Lab DNS/.test(document.querySelector('#secure-certificate').textContent)`, 'the validated name');
  await looks('secure-places');
  await step('Review');
  await seen(`document.querySelector('#secure-confirm')`, 'the review');
  assert.match(await main(), /Nothing is ordered or delivered yet\./);
  assert.deepEqual((await must('GET', 'certificates')).certificates, [], 'the review creates nothing');
  await looks('secure-review');

  // A wrong password approves nothing and says so at the field.
  await page.fill('#secure-password', 'not-the-password');
  await page.clickText('Order and deliver', 'main');
  await seen(`/The password is wrong\\. Nothing was approved\\./.test(document.querySelector('#secure-confirm-error')?.textContent)`, 'the refusal');
  assert.deepEqual((await must('GET', 'approvals')).approvals, []);
  await type('#secure-password', admin.password);
  counts.clicks++;
  await page.click('#secure-confirm button[type=submit]');
  // Closing the browser in the middle loses nothing.
  await seen(`!document.querySelector('#secure-password')`, 'the start');
  const address = await page.eval('location.href');
  await page.goto('about:blank');
  await page.goto(address);
  await seen(`/serves the new certificate/.test(document.querySelector('main h1')?.textContent)`, 'the end', 30000);
  assert.match(await main(), /serves the new certificate/);
  await looks('secure-done');
  phase('secured');
  assert.deepEqual(counts, { clicks: 7, typed: 4 }, 'a new system: environment and three choices, address, credential, name and password');

  await must('PUT', 'settings/confirm-again', { value: '1h', ownPassword: admin.password });

  // ---- another place of a system that is known: nothing to type ----
  counts = { clicks: 0, typed: 0 };
  await step('Add another certificate…');
  await seen(`document.querySelector('#secure-systems a')`, 'the systems');
  await looks('secure-systems');
  await tick('#secure-systems a');
  await seen(`document.querySelectorAll('[data-place]').length === 3`, 'the places that are left');
  await tick('[data-place]');
  await seen(`document.querySelector('input[name=secure-certificate]:checked')?.value`, 'the certificate that is there already');
  await step('Review');
  await seen(`document.querySelector('#secure-confirm')`, 'the second review');
  assert.equal(await page.exists('#secure-password'), false, 'the sign-in counts');
  counts.clicks++;
  await page.click('#secure-confirm button[type=submit]');
  await seen(`/The certificate is on/.test(document.querySelector('main h1')?.textContent)`, 'the second end', 30000);
  assert.deepEqual(counts, { clicks: 5, typed: 0 }, 'a known system');
  assert.equal((await must('GET', 'certificates')).certificates.length, 1, 'no second certificate');
  assert.equal((await must('GET', 'consumers')).consumers.length, 1, 'no second system');
  phase('second place secured');

  // ---- two people with the same draft: the later save shows what is there now ----
  await page.clickText('Add another certificate…', 'main');
  await seen(`document.querySelector('#secure-systems a')`, 'the systems again');
  await page.click('#secure-systems a');
  await seen(`document.querySelectorAll('[data-place]').length === 2`, 'two places are left');
  // This window came through a link that names the place and the certificate.
  const [{ id: linked }] = (await must('GET', 'certificates')).certificates;
  const link = info.url + '/' + await page.eval(`location.hash.split('?')[0] + '?place=' + encodeURIComponent(document.querySelector('[data-place]').dataset.place)`) + '&certificate=' + linked;
  await page.goto('about:blank');
  await page.goto(link);
  await seen(`document.querySelector('input[name=secure-certificate]:checked')?.value === '${linked}'`, 'the certificate of the link');
  await page.clickText('Review', 'main');
  await seen(`document.querySelector('#secure-confirm')`, 'the third review');
  const draft = 'system-setups/' + await page.eval(`location.hash.split('/').pop()`);
  const said = `/The plan was changed/.test(document.querySelector('#secure-confirm-error')?.textContent)`;
  await page.clickText('Change', 'main');
  await seen(`document.querySelectorAll('[data-place]:checked').length === 1`, 'the place of the draft');
  const { connectionProfileId, plan, version } = await must('GET', draft);
  // The other person asks for a new certificate instead.
  const [ca] = (await must('GET', 'ca-profiles')).caProfiles;
  const [dns] = (await must('GET', 'dns-profiles')).dnsProfiles;
  await must('PUT', draft, { connectionProfileId, plan: { places: plan.places, names: ['fw.example.test'], caProfileId: ca.id, dnsProfileIds: [dns.id], unattended: false }, version });
  await page.clickText('Review', 'main');
  await seen(`${said} && /New, issued by/.test(document.querySelector('main').textContent)`, 'the draft of the other person');
  const theirs = (await must('GET', draft)).plan;
  // Going back shows that draft too, and saving it without a change changes nothing.
  await page.clickText('Change', 'main');
  await seen(`document.querySelectorAll('[data-place]:checked').length === 1 && document.querySelector('input[name=secure-certificate]:checked')?.value === ''`, 'the place of that draft and its new certificate');
  await page.clickText('Review', 'main');
  await seen(`document.querySelector('#secure-confirm') && !${said}`, 'the review without a refusal');
  assert.deepEqual((await must('GET', draft)).plan, theirs);
  await must('DELETE', draft);
  phase('two people');

  // ---- an address that is known opens its system and says which one it is ----
  await page.eval(`location.hash = '#secure/new'`);
  await seen(`document.querySelector('${f}-adapter')`, 'the form again');
  await choose(`${f}-adapter`, info.adapterType);
  await seen(`document.querySelector('${f}-host')`, 'the address again');
  await page.click(`${f} [name=environment][value=lab]`);
  await page.check(`${f}-allowLoopback`);
  await page.fill(`${f}-host`, `${info.device.host}:${info.device.port}`);
  await seen(`document.querySelector('[data-approve-key]')`, 'its certificate');
  await page.click('[data-approve-key]');
  await page.fill(`${f}-token`, info.device.token);
  await page.clickText('Add this system', 'main');
  await seen(`document.querySelectorAll('[data-place]').length === 2 && /has this address already, so it was opened/.test(document.body.textContent)`, 'the known system');
  assert.equal((await must('GET', 'connection-profiles')).connectionProfiles.length, 1, 'no second connection');

  // ---- a finished setup says first what was lost since ----
  const [{ id: consumer }] = (await must('GET', 'consumers')).consumers;
  const place = (await must('GET', 'system-setups/' + address.split('/').pop())).plan.places[0].bindingId;
  await must('DELETE', `consumers/${consumer}/bindings/${place}`);
  await page.goto(address);
  await seen(`/^A place on .* is gone$/.test(document.querySelector('main h1')?.textContent.trim())`, 'the loss');
  assert.match(await main(), /Finished on/);
  assert.doesNotMatch(await main(), /serves the new certificate/);
  await looks('secure-lost');
}));
