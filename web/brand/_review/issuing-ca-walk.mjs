// Drives the issuing CA workflow in the same loopback console as the rest of the review.
export async function issuingCaWalk({ page, get, check, hash, submitForm, selectLabel, confirmDialog, submitDialog, approve, dialogGone, wait, OVERFLOW }) {
  console.log('\n-- VERNIMP issuing CA --');
  await hash(page, 'settings/ca');
  await page.click('#main [popovertarget=ca-more]');
  await page.clickText('Create VERNIMP CA…', '#main');
  await page.wait("document.querySelector('#issuing-ca-form')", 'the issuing CA wizard');
  check('CA wizard: the default root environment is production', await page.eval("document.querySelector('#issuing-ca-form-environment').value === 'production'"));
  await page.check('#issuing-ca-form-useCustomUrls');
  await selectLabel(page, '#issuing-ca-form-environment', 'Lab');
  await page.fill('#issuing-ca-form-name', 'Console issuing root');
  await page.fill('#issuing-ca-form-crlUrl', 'http://pki.example.test/root-g1.crl');
  await page.fill('#issuing-ca-form-issuerUrl', 'http://pki.example.test/root-g1.crt');
  await submitForm(page, 'issuing-ca-form');
  const route = (await page.eval('location.hash')).slice(1);
  const id = route.split('/').at(-1);
  const path = '/api/v1/issuing-cas/' + id;
  check('CA detail: the current generation has both downloads and its exact custom URLs', await page.eval(`
    document.querySelectorAll('#main a[download]').length === 2 &&
    document.querySelector('#main').textContent.includes('http://pki.example.test/root-g1.crl') &&
    document.querySelector('#main').textContent.includes('http://pki.example.test/root-g1.crt')`));
  check('CA detail: empty revocations have a next step', /No revocations recorded/.test(await page.text('#main')));

  await hash(page, 'certificates/new');
  await selectLabel(page, '#certificate-form-caProfileId', 'Console issuing root');
  check('Certificate form: an issuing CA hides DNS providers and explains its issuance policy', !(await page.visible('[data-field=dnsProfileIds]'))
    && (await page.text('#plan-preview')).includes('issuance policy'));
  await page.fill('#certificate-form-name', 'Console issuing CA leaf');
  await page.fill('#certificate-form-names', 'ca-walk.example.test');
  await selectLabel(page, '#certificate-form-environment', 'Lab');
  await submitForm(page, 'certificate-form');
  const certificateRoute = (await page.eval('location.hash')).slice(1);
  const certificatePath = '/api/v1/' + certificateRoute;
  await page.wait(`document.querySelector('[data-action=issue]')`, 'the page of the new certificate');
  await page.click('[data-action=issue]');
  await confirmDialog(page);
  await submitDialog(page);
  await dialogGone(page);
  await wait(async () => (await get(certificatePath)).versions.length === 1, 'VERNIMP to sign the leaf');
  await hash(page, certificateRoute);
  await page.wait("document.querySelector('[data-action=revoke-issuing-version]')", 'the version revocation action');
  await page.click('[data-action=revoke-issuing-version]');
  await confirmDialog(page, 'Revoke version 1');
  check('Revocation: the dialog describes the effect and defaults to an unconfirmed action', /Revocation is permanent/.test(await page.text('#modal-body')) && await page.eval("document.querySelector('#action-submit').disabled"));
  await page.click('#action-cancel');
  check('Revocation: Cancel leaves the version untouched', (await get(path + '/revocations')).revocations.length === 0);
  await page.click('[data-action=revoke-issuing-version]');
  await confirmDialog(page);
  await selectLabel(page, '#ca-revocation-reason', 'Superseded');
  await page.check('#acknowledge');
  await approve(page);
  await dialogGone(page);
  await wait(async () => (await get(path + '/revocations')).revocations[0]?.crlStatus === 'published', 'the revocation to appear on the issuing generation’s CRL');
  check('Revocation: the server recorded the chosen reason on generation 1', (await get(path + '/revocations')).revocations.some((r) => r.reasonCode === 4 && r.generation === 1));

  await hash(page, route);
  await page.clickText('Renew CA certificate', '#main');
  await page.wait("document.querySelector('#issuing-renew-form')", 'the renewal form');
  await page.click('#issuing-renew-form-submit');
  await confirmDialog(page, 'Renew Console issuing root');
  await submitDialog(page);
  await dialogGone(page);
  await page.wait('Vernimp.current.name === "issuing-ca" && Vernimp.current.data?.ca.activeGeneration === 2', 'generation 2 to activate');
  check('Renewal: the prior generation and custom URL remain available', await page.eval(`
    document.querySelectorAll('#main a[download]').length === 4 && document.querySelector('#main').textContent.includes('http://pki.example.test/root-g1.crl')`));
  await page.size(390, 844);
  const overflow = await page.eval(OVERFLOW);
  check('CA detail: no horizontal overflow at 390px', overflow.scroll <= 1, JSON.stringify(overflow));
  await page.size(1280, 900);

  await hash(page, 'settings/ca/vernimp/new?for=certificate&consumer=server&kind=app&place=app%3Fid%3Ddemo');
  await page.fill('#issuing-ca-form-name', 'Console production root');
  await submitForm(page, 'issuing-ca-form');
  await page.click('[data-action=activate-issuing-root]');
  await confirmDialog(page, 'Activate Console production root');
  check('Activation approval shows the prepared fingerprint, key choice and publication URLs', await page.eval(`
    (document.querySelector('#approval-password') || /Confirmed with/.test(document.querySelector('#modal-body').textContent)) && /SHA-256 fingerprint/.test(document.querySelector('#modal-body').textContent) &&
    /Use a new key/.test(document.querySelector('#modal-body').textContent) && /CA certificate URL/.test(document.querySelector('#modal-body').textContent)
  `));
  await approve(page);
  await dialogGone(page);
  await page.wait('Vernimp.current.data?.ca.activeGeneration === 1', 'the reviewed production root to activate');
  check('Activation preserves the requested service on the way back to certificate setup',
    await page.exists('#main a[href="#certificates/new?consumer=server&kind=app&place=app%3Fid%3Ddemo"]'));
  const generated = (await get(await page.eval("'/api/v1/issuing-cas/' + Vernimp.current.data.ca.id"))).generations[0];
  const { publicationOrigin } = await get('/api/v1/ca-catalogue');
  check('CA wizard: the server assigns actual AIA and CDP URLs from the shown origin', generated.issuerUrl.startsWith(`${publicationOrigin}/pki/`)
    && generated.issuerUrl.endsWith('-g1.crt') && generated.crlUrl === generated.issuerUrl.replace(/\.crt$/, '.crl'));

  await hash(page, 'settings/ca/vernimp/new?for=console&name=console.example.test');
  await selectLabel(page, '#issuing-ca-form-kind', 'Another CA');
  check('Subordinate wizard: what the parent decides cannot be chosen', await page.eval("['environment', 'caValidityDays'].every((name) => document.querySelector('#issuing-ca-form-' + name).disabled)"));
  await page.fill('#issuing-ca-form-name', 'Console subordinate request');
  await submitForm(page, 'issuing-ca-form');
  check('Subordinate CA: waits for signature and offers the CSR', /Waiting for signed certificate/.test(await page.text('#main')) && await page.eval("!!document.querySelector('a[href$=\"/csr\"]')"));
  await page.clickText('Upload signed certificate', '#main');
  await page.wait("document.querySelector('#issuing-upload-form')", 'the signed certificate upload');
  check('Subordinate upload retains the console name on the way back',
    await page.exists('#main a[href*="?name=console.example.test&for=console"]'));
  await page.fill('#issuing-upload-form-certificatePem', 'Not a certificate');
  await page.click('#issuing-upload-form-submit');
  check('Subordinate upload: an invalid PEM value is explained next to the field', /PEM format/.test(await page.text('#issuing-upload-form-certificatePem-error')) && !(await page.eval("document.querySelector('#modal').open")));
}
