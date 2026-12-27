// Exercises template dialogs and the shared certificate editor on the loopback lab server.
import { SPACING } from './geometry-walk.mjs';
import { leafKeys } from './leaf-keys.mjs';

export async function templatesWalk({ page, get, check, hash, submitForm, selectLabel, dialogGone }) {
  await page.size(1280, 900);
  await hash(page, 'settings/ca');
  await page.click('#main [popovertarget=ca-more]');
  await page.clickText('Create VERNIMP CA…', '#main');
  await page.wait("document.querySelector('#issuing-ca-form')", 'the issuing CA form');
  await selectLabel(page, '#issuing-ca-form-environment', 'Lab');
  await page.fill('#issuing-ca-form-name', 'Lab issuing CA');
  await page.click('#issuing-ca-form-ekuTemplate-tls_both');
  await page.fill('#issuing-ca-form-crlUrl', 'http://pki.example.test/lab.crl');
  await page.fill('#issuing-ca-form-issuerUrl', 'http://pki.example.test/lab.crt');
  await submitForm(page, 'issuing-ca-form');
  const caRoute = (await page.eval('location.hash')).slice(1);
  const caId = caRoute.split('/').at(-1);
  const templatesPath = '/api/v1/ca-profiles/' + caId + '/templates';

  await page.clickText('Manage templates…', '#main');
  await page.wait("document.querySelector('[data-add-template]')", 'the template list');
  check('templates: Kerberos and smart card logon require a CA opt-in',
    !(await page.text('#modal-body')).includes('Domain controller'));
  await page.click('[data-enable-template-logon]');
  await page.wait("document.querySelector('#action-submit') && !document.querySelector('#action-submit').disabled", 'confirmation for enabling logon usages');
  await page.click('#action-submit');
  await page.wait("document.querySelector('[data-add-template]')", 'the updated template list');
  check('templates: the dialog shows all stock templates', /CA defaults.*Client authentication.*Domain controller.*RDP.*Web server/s.test(await page.text('#modal-body')));
  await page.shot('certificate-templates-1280x900', { viewport: true });

  await page.click('[data-add-template]');
  const sessionKeys = (await get('/api/v1/session')).leafKeys;
  const shownKeys = await page.eval(`[...document.querySelectorAll('input[name=keyPolicies]')].map((o) => ({ value: o.value, label: o.labels[0].textContent.trim() }))`);
  check('templates: the server, demo and template editor agree on key types, labels and order',
    JSON.stringify(sessionKeys) === JSON.stringify(leafKeys) && JSON.stringify(shownKeys) === JSON.stringify(leafKeys));
  const prefix = '#certificate-template-form-';
  await page.fill(prefix + 'name', 'Internal web server');
  await page.check(prefix + 'sanTypes-1');
  await selectLabel(page, prefix + 'O', 'Required');
  await selectLabel(page, prefix + 'C', 'Optional');
  await page.fill(prefix + 'validityDays', '45');
  await page.fill(prefix + 'allowedNamePatterns', '*.example.test\n192.0.2.0/24');
  await page.eval("document.querySelector('#modal').scrollTop = 0");
  await page.shot('certificate-template-editor-1280x900', { viewport: true });
  await page.click(prefix + 'submit');
  await page.wait("document.querySelector('[data-template-list]')?.textContent.includes('Internal web server')", 'the new template in the list');
  const { templates } = await get(templatesPath);
  const created = templates.find((t) => t.name === 'Internal web server');
  check('templates: saving persists the required subject and typed SAN policy',
    created?.validityDays === 45 && created.subjectFields.O === 'required' && created.sanTypes.includes('ip'));
  await page.click('[data-close-templates]');
  await dialogGone(page);

  await hash(page, 'certificates/new');
  if (!(await page.exists('#certificate-form'))) await page.clickText('New certificate', '#main');
  await page.wait("document.querySelector('#certificate-form')", 'the new certificate editor');
  const certificate = '#certificate-form-';
  await page.wait(`[...document.querySelector('${certificate}templateId').options].some(o => o.text === 'Internal web server')`, 'templates for the selected CA');
  await selectLabel(page, certificate + 'templateId', 'Internal web server');
  await page.fill(certificate + 'name', 'Lab web certificate');
  await page.fill(certificate + 'names', 'invalid_label.example.test');
  await page.eval(`document.querySelector('${certificate}names').blur()`);
  check('templates: an underscore in a DNS label is shown as a field error',
    (await page.text(certificate + 'names-error')).includes('DNS labels'));
  await page.fill(certificate + 'names', 'portal.example.test');
  await page.fill(certificate + 'ipSANs', '192.0.2.24');
  await selectLabel(page, certificate + 'commonName', 'portal.example.test');
  await page.fill(certificate + 'names', 'new.example.test');
  check('templates: removing the chosen SAN clears the common name and explains why',
    (await page.text('[data-common-name-change]')).includes('portal.example.test was removed') &&
    await page.eval(`document.querySelector('${certificate}commonName').value === '@none'`));
  await page.fill(certificate + 'names', 'portal.example.test');
  await selectLabel(page, certificate + 'commonName', 'portal.example.test');
  await page.fill(certificate + 'organization', 'Example Services');
  await page.fill(certificate + 'country', 'AT');
  await selectLabel(page, certificate + 'environment', 'Lab');
  check('templates: the certificate editor shows only the chosen subject fields',
    await page.visible(certificate + 'organization') && await page.visible(certificate + 'country') &&
    !(await page.visible(certificate + 'organizationalUnit')));
  await page.wait("document.querySelector('#toast').hidden", 'the template creation notice to clear', 10000);
  await page.eval(`(() => {
    const field = document.querySelector('[data-field=templateId]');
    field.scrollIntoView({ block: 'start' });
    (field.closest('dialog') || window).scrollBy(0, -32);
  })()`);
  await page.shot('certificate-template-subject-san-1280x900', { viewport: true });
  await submitForm(page, 'certificate-form');
  const certId = (await page.eval('location.hash')).split('/').at(-1);
  const cert = await get('/api/v1/certificates/' + certId);
  check('templates: the saved certificate has its selected CN, subject and both SAN types',
    cert.templateId === created.id && cert.commonName === 'portal.example.test' && cert.subject.organization === 'Example Services' &&
    cert.sans.some((san) => san.type === 'ip' && san.value === '192.0.2.24'));

  await hash(page, caRoute);
  await page.clickText('Manage templates…', '#main');
  await page.wait(`document.querySelector('[data-edit-template="${created.id}"]')`, 'the saved template edit action');
  await page.click(`[data-edit-template="${created.id}"]`);
  check('templates: editing shows how many certificates keep their current versions',
    (await page.text('#modal-body')).includes('Certificates using this template: 1'));
  await page.shot('certificate-template-edit-assigned-1280x900', { viewport: true });
  await page.check(prefix + 'disabled');
  await page.click(prefix + 'submit');
  await page.wait("document.querySelector('[data-template-list]')?.textContent.includes('Disabled')", 'the disabled template row');
  const updated = await get(templatesPath + '/' + created.id);
  check('templates: editing keeps the original key order despite the display order',
    created.keyPolicies[0] === 'ecdsa-p256' && JSON.stringify(updated.keyPolicies) === JSON.stringify(created.keyPolicies));
  check('templates: disabling creates a version and preserves the existing pin',
    updated.disabled && updated.versionId !== cert.templateVersionId &&
    (await get('/api/v1/certificates/' + certId)).templateVersionId === cert.templateVersionId);
  await page.click(`[data-apply-template="${created.id}"]`);
  await page.wait("document.querySelector('#action-submit') && !document.querySelector('#action-submit').disabled", 'confirmation for applying the version');
  await page.shot('certificate-template-apply-1280x900', { viewport: true });
  await page.click('#action-submit');
  await page.wait("document.querySelector('[data-close-templates]')", 'the template list after applying the version');
  check('templates: applying the version updates the existing pin',
    (await get('/api/v1/certificates/' + certId)).templateVersionId === updated.versionId);
  await page.click('[data-close-templates]');
  await dialogGone(page);
  await hash(page, 'certificates/' + certId);
  await page.wait("document.querySelector('[data-action=change-certificate-template]')", 'the certificate template action');
  await page.size(390, 844);
  const { tight } = await page.eval(SPACING);
  check('templates: certificate actions have room below the template at 390 px', tight.length === 0, tight.join(' | '));
  await page.size(1280, 900);
  await page.clickText('Change template…', '#main');
  await page.wait("document.querySelector('#change-template-form')", 'the Change template dialog');
  await page.shot('certificate-change-template-1280x900', { viewport: true });
  await selectLabel(page, '#change-template-form-templateId', 'Web server, version 1');
  await page.click('#change-template-form-submit');
  await page.wait("document.querySelector('#action-submit') && !document.querySelector('#action-submit').disabled", 'confirmation for moving to Web server');
  await page.click('#action-submit');
  await dialogGone(page);
  check('templates: changing the template moves the certificate to the reviewed version',
    (await get('/api/v1/certificates/' + certId)).templateId === templates.find((t) => t.name === 'Web server').id);
}

export async function templateApprovalWalk({ page, api, check, hash, confirmDialog, approve, dialogGone, approvalsNow }) {
  await page.size(1280, 900);
  const request = async (method, path, body) => {
    const result = await api.call(method, path, body);
    if (result.status >= 300) throw new Error(`${method} ${path} failed with status ${result.status}`);
    return result.body;
  };
  const ca = await request('POST', '/api/v1/issuing-cas', { name: 'Template approval lab CA', environment: 'lab' });
  const path = `/api/v1/ca-profiles/${ca.id}/templates`;
  const policy = { name: 'Approval web server', keyPolicies: ['ecdsa-p256'], sanTypes: ['dns'],
    keyUsages: ['digital_signature'], extendedKeyUsages: ['server_auth'] };
  const template = await request('POST', path, policy);
  const saved = await request('GET', `${path}/${template.id}`);
  const certificate = await request('POST', '/api/v1/certificates', {
    name: 'Template approval test certificate', names: ['approval.example.test'], caProfileId: ca.id,
    environment: 'production', keyPolicy: 'ecdsa-p256', templateId: template.id,
  });

  await hash(page, `settings/ca/vernimp/${ca.id}`);
  await page.clickText('Manage templates…', '#main');
  const edit = `[data-edit-template="${template.id}"]`;
  await page.wait(`document.querySelector(${JSON.stringify(edit)})`, 'the template for editing');
  await page.click(edit);
  const prefix = '#certificate-template-form-';
  await page.fill(prefix + 'name', 'Unsaved name');
  await request('PUT', `${path}/${template.id}`, { ...policy, expectedVersionId: saved.versionId });
  await page.click(prefix + 'submit');
  await page.wait(`document.querySelector('${prefix}error')?.textContent.includes('The template changed while you were editing.')`, 'the template save conflict');
  check('templates: a stale save explains how to continue and keeps the unsaved value',
    /Reopen it to review the current version/.test(await page.text(prefix + 'error')) &&
    await page.eval(`(() => {
      const error = document.querySelector('${prefix}error').getBoundingClientRect();
      const dialog = document.querySelector('#modal').getBoundingClientRect();
      return error.height > 0 && error.top >= dialog.top && error.bottom <= dialog.bottom &&
        document.querySelector('${prefix}name').value === 'Unsaved name';
    })()`));
  await page.shot('certificate-template-save-conflict-1280x900', { viewport: true });
  await page.key('Escape', 27);
  await dialogGone(page);

  const label = 'Approval web server, version 1';
  for (const action of ['issue', 'force_renew', 'renew']) {
    const need = await request('POST', '/api/v1/approvals/preview', { action, certificateId: certificate.id });
    check(`templates: ${action} approval preview labels the pinned version`, need.templateVersionLabels?.[saved.versionId] === label);
  }
  await hash(page, `certificates/${certificate.id}`);
  await page.click('#main [data-action=issue]');
  await confirmDialog(page, 'Approve: Issue this certificate');
  const named = await page.text('#modal .approval-objects');
  check('templates: the issue dialog names the pinned version after a later save', named.includes(label) && !named.includes(saved.versionId), named);
  await page.eval("document.querySelector('#modal').scrollTop = 24");
  await page.shot('certificate-template-version-approval-1280x900', { viewport: true });
  await approve(page);
  await dialogGone(page);
  const record = (await approvalsNow()).find((a) => a.action === 'issue' && a.objects.some((o) => o.id === certificate.id));
  check('templates: the saved approval names the same version ID', !!record?.objects.some((o) => o.id === saved.versionId));
  await hash(page, 'approvals');
  if (await page.eval("document.querySelector('#approval-scope-all').getAttribute('aria-pressed')") !== 'true') {
    await page.click('#approval-scope-all');
    await page.wait("document.querySelector('#approval-scope-all')?.getAttribute('aria-pressed') === 'true'", 'the unfiltered approval states');
  }
  if ((await page.eval("document.querySelector('#approval-kind').value")) !== 'single_use') {
    await page.fill('#approval-kind', 'single_use');
  }
  await page.wait(`document.querySelector('#main table')?.textContent.includes(${JSON.stringify(label)})`, 'the approval label in the list');
  check('templates: the approvals list names the original template version', !(await page.text('#main table')).includes(saved.versionId));
}
