// CA template dialogs and the identity fields shared by certificate creation views.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api } = V;
  const { html, put, button, table, chip, may, openModal, closeModal, toast, $ } = V.ui;
  const fields = [
    ['O', 'organization', 'Organization'],
    ['OU', 'organizationalUnit', 'Organizational unit'],
    ['C', 'country', 'Country code'],
    ['ST', 'state', 'State or province'],
    ['L', 'locality', 'Locality'],
  ];
  const options = (entries) => entries.map(([value, label]) => ({ value, label }));
  const sanOptions = options([['dns', 'DNS'], ['ip', 'IP address']]);
  const ekuOptions = options([
    ['server_auth', 'Server authentication'],
    ['client_auth', 'Client authentication'],
    ['kdc_auth', 'Kerberos KDC authentication'],
    ['smartcard_logon', 'Smart card logon'],
    ['rdp', 'Remote Desktop authentication'],
  ]);
  const keyUsages = options([['digital_signature', 'Digital signature'], ['key_encipherment', 'Key encipherment']]);
  const defaultTemplate = () => ({ id: 'default', name: 'CA defaults', keyPolicies: V.ui.keyChoices().map((o) => o.value), sanTypes: ['dns'], allowWildcard: true });
  const listTemplates = (id) => api.isSample() ? Promise.resolve([defaultTemplate()])
    : api.call('certificateTemplates', { params: { id } }).then(({ templates }) => templates);
  const adcsSource = 'adcs-agent';
  const supportsTemplates = (ca) => ['vernimp', 'acme', adcsSource].includes(ca.source);

  function templateButton(ca, label = 'Templates…') {
    return supportsTemplates(ca) && button(label, {
      action: 'certificate-templates', data: { id: ca.id, name: ca.name, source: ca.source },
    });
  }

  const useLabel = (t) => t.id === 'default' ? 'CA profile policy' : t.acmeProfile || t.adcsTemplate ||
    (t.extendedKeyUsages || []).map((usage) => ekuOptions.find((o) => o.value === usage)?.label || usage).join(', ');
  const usageCount = (n) => `${n} certificate${n === 1 ? '' : 's'}`;
  const templateLabel = (t) => t.version ? `${t.name}, version ${t.version}` : t.name;
  const canDelete = (t) => !!t?.id && t.id !== 'default' && t.assignedCount === 0 && may('manage') && !api.isSample();
  const templateNotice = (ca, fallback) => ca.source !== 'vernimp' ? '' : html`
    <p class="muted">CA defaults accepts ${fallback.sanTypes.includes('ip') ? 'DNS and IP SANs' : 'DNS SANs'} within the CA’s name policy.
      Manual CSR signing and ACME server enrollment follow their CA profile policy.</p>`;

  function focusHeading(root) {
    $('#modal-title', root).focus();
  }

  async function openTemplateList(ca) {
    const root = openModal(html`<h2 id="modal-title" tabindex="-1">Templates</h2><p>${ca.name}</p>
      <div data-template-list></div>`, { wide: true });
    const list = $('[data-template-list]', root);
    let templates = [];
    // One listener for the life of the dialog: a second read must not add another.
    list.addEventListener('click', (event) => {
      const target = event.target.closest('button');
      if (target?.matches('[data-close-templates]')) closeModal();
      if (target?.matches('[data-read-templates]')) {
        focusHeading(root);
        fill();
      }
      if (target?.matches('[data-add-template]')) openTemplateEditor(ca);
      if (target?.matches('[data-edit-template]')) openTemplateEditor(ca, templates.find((t) => t.id === target.dataset.editTemplate));
      if (target?.matches('[data-delete-template]')) deleteTemplate(ca, templates.find((t) => t.id === target.dataset.deleteTemplate));
      if (target?.matches('[data-apply-template]')) applyToAssigned(ca, templates.find((t) => t.id === target.dataset.applyTemplate), target);
      if (target?.matches('[data-enable-template-logon]')) enableLogon(ca);
    });
    const open = () => list.isConnected && list.closest('dialog')?.open;
    async function fill() {
      list.setAttribute('role', 'status');
      put(list, html`Loading templates…`);
      try {
        const [read, authority, profiles] = await Promise.all([listTemplates(ca.id),
          ca.source === 'vernimp' && !api.isSample() ? api.call('issuingCa', { params: { id: ca.id } }) : null,
          ca.source === adcsSource && !api.isSample() ? api.call('caProfiles') : null]);
        if (!open()) return;
        templates = read;
        ca = { ...ca, policy: authority?.policy, environment: authority?.environment, adcs: profiles?.caProfiles.find((p) => p.id === ca.id)?.adcs };
        const editable = may('manage') && !api.isSample();
        list.removeAttribute('role');
        put(list, html`${templateNotice(ca, templates[0])}${table(['Template', 'Certificate use', 'SAN types', 'State', ''],
          templates.map((t) => [
            html`<strong>${t.name}</strong>${t.version && html`<small>Version ${t.version} · ${usageCount(t.assignedCount)}</small>`}`,
            useLabel(t), t.sanTypes.map((type) => sanOptions.find((o) => o.value === type)?.label || type).join(', '),
            t.id === 'default' ? V.ui.label('Built in') : t.disabled ? chip('neutral', 'Disabled') : chip('success', 'Enabled'),
            editable && t.id !== 'default' && html`<div class="actions">
              <button type="button" data-edit-template="${t.id}" aria-label="Edit ${t.name}">Edit…</button>
              ${canDelete(t) && html`<button type="button" data-delete-template="${t.id}" aria-label="Delete ${t.name}">Delete…</button>`}
              ${t.outdatedCount > 0 && html`<button type="button" data-apply-template="${t.id}">Apply to ${t.outdatedCount > 100 ? '100 of ' : ''}${usageCount(t.outdatedCount)}…</button>`}
            </div>`,
          ]), 'Certificate templates')}
          <div class="actions template-list-actions">
            <button type="button" data-close-templates>Close</button>
            ${editable && ca.policy && !ca.policy.allowKerberosLogon && html`<button type="button" data-enable-template-logon>Allow Kerberos and smart card logon…</button>`}
            ${editable && html`<button type="button" class="primary" data-add-template>New template…</button>`}
          </div>`);
      } catch (error) {
        if (!open()) return;
        // The dialog stays put: the error is announced, nothing was changed, and reading again is safe.
        list.removeAttribute('role');
        put(list, html`<p class="error-text" role="alert" id="template-list-error">The templates could not be read. ${V.forms.explain(error, { write: false })} Nothing was changed.</p>
          <div class="actions template-list-actions">
            <button type="button" data-close-templates>Close</button>
            <button type="button" class="primary" data-read-templates>Read again</button>
          </div>`);
        $('[data-read-templates]', list)?.focus();
      }
    }
    focusHeading(root);
    await fill();
  }

  function deleteTemplate(ca, template) {
    if (!canDelete(template)) return;
    const root = openModal(html`<h2 id="modal-title">Delete this template?</h2>
      <p>Delete <strong class="break">${template.name}</strong> and all its versions from <strong class="break">${ca.name}</strong>? No certificate uses it. You can’t undo this.</p>
      <p role="alert" id="delete-template-error" tabindex="-1"></p>
      <div class="dialog-footer">
        <button type="button" id="delete-template-cancel">Cancel</button>
        <button type="button" class="danger" id="delete-template-submit">Delete template</button>
      </div>`);
    const back = $('#delete-template-cancel', root);
    const submit = $('#delete-template-submit', root);
    const error = $('#delete-template-error', root);
    back.onclick = () => openTemplateList(ca);
    back.focus();
    submit.onclick = async () => {
      if (submit.disabled) return;
      back.disabled = submit.disabled = true;
      try {
        await api.call('deleteCertificateTemplate', { params: { id: ca.id, templateId: template.id } });
      } catch (failure) {
        if (!error.isConnected) return;
        error.textContent = failure.outcomeUnknown
          ? 'The deletion could not be confirmed. Reload templates to see whether it was deleted.'
          : V.forms.explain(failure);
        submit.hidden = true;
        back.disabled = false;
        back.textContent = 'Reload templates';
        error.focus();
        return;
      }
      if (!error.isConnected) return;
      toast(`Deleted ${template.name} from ${ca.name}.`, { tone: 'success' });
      await openTemplateList(ca);
    };
  }

  function enableLogon(ca) {
    const caObject = { type: 'ca_profile', id: ca.id, name: ca.name, environment: ca.environment };
    return V.approvals.perform({
      heading: 'Allow Kerberos and smart card logon',
      body: html`<p>Templates on ${ca.name} can include Kerberos KDC authentication and smart card logon once enabled. An eligible CA also gets the Domain controller template.</p>`,
      confirm: 'Allow logon usages', done: 'Logon usages enabled.',
      question: { action: 'ca_template_logon', caProfileId: ca.id },
      subjects: [caObject], confirmObject: caObject,
      request: () => ['enableCATemplateLogon', { params: { id: ca.id } }],
      after: () => openTemplateList(ca),
    });
  }

  function confirmAssignment(caId, certificates, template, after, apply = false) {
    const body = { certificateIds: certificates.map(({ id }) => id), templateId: template.id,
      ...(template.versionId && { templateVersionId: template.versionId }) };
    const subjects = certificates.map(({ id, name, environment }) => ({ type: 'certificate', id, name, environment }));
    if (template.versionId) subjects.push({ type: 'certificate_template_version', id: template.versionId, name: templateLabel(template) });
    return V.approvals.perform({
      heading: apply ? `Apply to ${usageCount(certificates.length)}` : `Change template for ${certificates[0].name}`,
      body: html`<p>The next issuance will use <strong>${templateLabel(template)}</strong>. Certificates already issued stay valid until expiry or revocation.</p>
        ${apply && html`<ul class="plain">${certificates.map(({ name }) => html`<li>${name}</li>`)}</ul>`}
        ${certificates.some((c) => c.environment === 'production') && html`<p>Production certificates need a new standing approval for unattended renewal after this change.</p>`}`,
      confirm: apply ? 'Apply template version' : 'Change template', done: 'Certificate template selection updated.',
      question: { action: 'certificate_template_assign', caProfileId: caId, templateAssignment: body },
      subjects,
      request: () => ['assignCertificateTemplates', { params: { id: caId }, body }], after,
    });
  }

  async function applyToAssigned(ca, template, target) {
    target.disabled = true;
    try {
      const { certificates } = await api.call('certificates');
      if (!target.isConnected) return;
      const outdated = certificates.filter((c) => c.caProfileId === ca.id && c.templateId === template.id && c.templateVersionId !== template.versionId);
      if (!outdated.length) return openTemplateList(ca);
      await confirmAssignment(ca.id, outdated.slice(0, 100), template, () => openTemplateList(ca), true);
    } catch (error) {
      toast(V.forms.explain(error), { tone: 'error' });
    } finally {
      target.disabled = false;
    }
  }

  function certificateTemplateDetail(c) {
    if (!c.caProfileId || c.source || c.manual || !(c.issuingCa || c.dnsProfiles.length)) return '';
    return html`<div><dt>Template</dt><dd><span>${c.templateVersion ? `${c.templateName}, version ${c.templateVersion}` : 'CA defaults'}</span>
      ${may('manage') && !api.isSample() && html`<div class="actions">${button('Change template…', { action: 'change-certificate-template' })}</div>`}</dd></div>`;
  }

  V.actions.register('change-certificate-template', async (el) => {
    const cert = V.current.data;
    el.disabled = true;
    try {
      const templates = (await listTemplates(cert.caProfileId)).filter((t) =>
        (!t.disabled || t.id === cert.templateId) && (t.versionId || '') !== (cert.templateVersionId || ''));
      if (!el.isConnected) return;
      const root = openModal(html`<h2 id="modal-title" tabindex="-1">Change template</h2><p>${cert.name}</p><div data-template-picker></div>`);
      if (!templates.length) {
        put($('[data-template-picker]', root), html`<p>No other template version is available for this CA.</p>`);
        focusHeading(root);
        return;
      }
      V.forms.mount($('[data-template-picker]', root), {
        id: 'change-template-form', labelledBy: 'modal-title', submit: 'Review change…', onCancel: closeModal,
        fields: [{ name: 'templateId', type: 'select', label: 'Template', required: true,
          options: templates.map((t) => ({ value: t.id, label: templateLabel(t) })) }],
        onSubmit: ({ templateId }) => confirmAssignment(cert.caProfileId, [cert], templates.find((t) => t.id === templateId), () => V.app.reload()),
      });
    } catch (error) {
      toast(V.forms.explain(error), { tone: 'error' });
    } finally {
      el.disabled = false;
    }
  });

  function groupPolicyFields(root) {
    const form = $('form', root);
    const columns = document.createElement('div');
    columns.className = 'template-policy-columns';
    put(columns, html`<section aria-labelledby="template-use">
        <h3 class="subheading" id="template-use">Certificate use</h3>
      </section>
      <section aria-labelledby="template-identity">
        <h3 class="subheading" id="template-identity">Names and subject</h3>
        <div class="template-subject-rules"></div>
      </section>`);
    const [use, identity] = columns.children;
    const subject = $('.template-subject-rules', identity);
    const move = (key, destination) => {
      const field = $(`[data-field="${key}"]`, form);
      if (field) destination.append(field);
    };
    for (const key of ['acmeProfile', 'adcsTemplate', 'keyPolicies', 'extendedKeyUsages', 'keyUsages', 'validityDays']) move(key, use);
    const identityFields = document.createDocumentFragment();
    for (const key of ['sanTypes', 'allowWildcard', 'allowedNamePatterns']) move(key, identityFields);
    subject.before(identityFields);
    for (const [field] of fields) move(field, subject);
    $('[data-field="disabled"]', form).before(columns);
    $('.form-actions', form).prepend($('.form-error', form));
  }

  function openTemplateEditor(ca, existing) {
    const t = existing || {};
    const isACME = ca.source === 'acme';
    const allowedKeys = V.ui.keyChoices(isACME && t.keyPolicies?.includes('rsa-2048'));
    const isADCS = ca.source === adcsSource;
    const keyHint = 'Choose a Windows template to see the suggested key types.';
    function showTemplateKeys(keys) {
      $('#certificate-template-form-keyPolicies-hint', editor).textContent = keys
        ? V.ui.templateKeyHint({ keyPolicies: keys }) : keyHint;
    }
    const validity = ca.policy?.leafValidityDays;
    const allowedEKUs = ca.policy ? ekuOptions.filter(({ value }) => {
      if (value === 'kdc_auth' || value === 'smartcard_logon') return ca.policy.allowKerberosLogon;
      return value === 'client_auth' ? ca.policy.ekuTemplate !== 'tls_server' : ca.policy.ekuTemplate !== 'tls_client';
    }) : ekuOptions;
    const allowedKeyUsages = ca.policy ? keyUsages.filter(({ value }) => ca.policy.keyUsages.includes(value)) : keyUsages;
    const group = (name, label, options, value, required = true) => ({ name, label, type: 'choices', options, value, required });
    const formFields = [
      { name: 'name', label: 'Template name', type: 'text', required: true, value: t.name },
      ...(isACME ? [{ name: 'acmeProfile', label: 'ACME profile', type: 'text', required: true, value: t.acmeProfile,
        hint: 'Use the exact profile name advertised by the CA directory.' }] : []),
      ...(isADCS ? [{ name: 'adcsTemplate', label: 'AD CS template', type: 'custom', required: true, enhance: V.adcs.chooser({
        agents: () => ca.adcs?.agents || [], ca: ca.adcs?.caConfig, value: { template: t.adcsTemplate },
        onChoose: (_, template) => showTemplateKeys(template?.keyPolicies) }) }] : []),
      { ...group('keyPolicies', 'Allowed keys', allowedKeys, t.keyPolicies || allowedKeys.map((o) => o.value)),
        hint: isADCS ? keyHint : '' },
      ...(!isACME ? [
        group('extendedKeyUsages', 'Extended key usages', allowedEKUs, t.extendedKeyUsages || [allowedEKUs[0].value], !isADCS),
        group('keyUsages', 'Key usages', allowedKeyUsages, t.keyUsages || ['digital_signature'], !isADCS),
        { name: 'validityDays', label: 'Validity in days', type: 'number', min: 0, max: validity || 10950,
          value: t.validityDays || '', hint: validity ? `Leave empty to use the CA limit of ${validity} days.` : 'Leave empty to use the CA limit.' },
        group('sanTypes', 'Allowed SAN types', sanOptions, t.sanTypes || ['dns']),
      ] : []),
      { name: 'allowWildcard', label: 'Allow wildcard certificates', type: 'checkbox', value: !!t.allowWildcard,
        hint: 'Allows a wildcard SAN such as *.example.net. Name patterns still apply.' },
      { name: 'allowedNamePatterns', label: 'Allowed name patterns', type: 'list', rows: 3, value: t.allowedNamePatterns,
        hint: isACME ? 'One DNS name or wildcard per line. Leave empty to allow all DNS names.'
          : 'One DNS name, wildcard, IP address or CIDR range per line. Leave empty to allow all names of the chosen types.' },
      ...(!isACME ? fields.map(([field, , label]) => ({ name: field, label: `${label} (${field})`, type: 'select', noPlaceholder: true,
        options: options([['forbidden', 'Forbidden'], ['optional', 'Optional'], ['required', 'Required']]),
        value: t.subjectFields?.[field] || 'forbidden' })) : []),
      { name: 'disabled', label: 'Stop new assignments', type: 'checkbox', value: !!t.disabled,
        hint: 'Certificates already assigned to this template keep renewing on their saved version.' },
    ];
    const root = openModal(html`<h2 id="modal-title">${existing ? 'Edit template' : 'New template'}</h2><p>${ca.name}</p>
      ${existing?.assignedCount > 0 && html`<p class="notice">Certificates using this template: ${t.assignedCount}.
        They keep their saved versions until you apply a new version to them.</p>`}
      <div data-template-editor></div>`, { wide: true });
    const editor = $('[data-template-editor]', root);
    V.forms.mount(editor, {
      id: 'certificate-template-form', labelledBy: 'modal-title', fields: formFields,
      submit: existing ? 'Save template' : 'Create template', onCancel: () => openTemplateList(ca),
      onSubmit(v, { keyFor }) {
        const subjectFields = Object.fromEntries(fields.filter(([f]) => v[f] && v[f] !== 'forbidden').map(([f]) => [f, v[f]]));
        // Changing the display order must not change the first key in a saved template.
        const order = t.keyPolicies || ['ecdsa-p256'];
        const keyPolicies = [...order.filter((k) => v.keyPolicies.includes(k)), ...v.keyPolicies.filter((k) => !order.includes(k))];
        const body = { name: v.name, disabled: v.disabled, allowWildcard: v.allowWildcard, keyPolicies, allowedNamePatterns: v.allowedNamePatterns,
          sanTypes: v.sanTypes || ['dns'], subjectFields, extendedKeyUsages: v.extendedKeyUsages || [],
          keyUsages: v.keyUsages || [], validityDays: v.validityDays || 0,
          ...(existing && { expectedVersionId: t.versionId }), ...(isACME && { acmeProfile: v.acmeProfile }), ...(isADCS && { adcsTemplate: v.adcsTemplate.template }) };
        const params = { id: ca.id, templateId: t.id };
        return api.call(existing ? 'updateCertificateTemplate' : 'createCertificateTemplate', { params, body, idempotencyKey: keyFor(body) });
      },
      async onSuccess() {
        toast(existing ? 'New template version saved.' : 'Template created.');
        await openTemplateList(ca);
      },
    });
    groupPolicyFields(editor);
    if (isADCS) editor.addEventListener('input', (e) => {
      if (e.target.matches('[data-adcs-part="template"]')) showTemplateKeys();
    });
    $('#certificate-template-form-name', root).focus();
  }

  V.actions.register('certificate-templates', (el) => openTemplateList({
    id: el.dataset.id, name: el.dataset.name, source: el.dataset.source,
  }));

  function dnsProblem(names, policy) {
    const invalid = names.find((name) => !/^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.?$/i.test(name));
    if (invalid) {
      return `“${invalid}” is not a DNS name. DNS labels allow letters, digits and hyphens.`;
    }
    if (!policy.allowWildcard && names.some((name) => name.startsWith('*.'))) return 'This template requires specific DNS names.';
    return '';
  }
  const typed = (v) => [
    ...(v.names || []).map((value) => ({ type: 'dns', value })),
    ...(v.ipSANs || []).map((value) => ({ type: 'ip', value })),
  ];
  const commonNameOptions = (v, template) => [
    ...(template.id === 'default' ? [{ value: '@first', label: 'First DNS name' }] : []),
    { value: '@none', label: 'None' },
    ...[...new Set(typed(v).map(({ value }) => value.trim()))].filter((value) => value && value.length <= 64).map((value) => ({ value, label: value })),
  ];

  // The host can be a page, dialog, or the setup guide's embedded editor.
  function renderCertificateNameFields(choices, host, cached = new Map()) {
    const initialCA = choices.length === 1 ? choices[0].id : '';
    const caId = (v) => v.caProfileId ?? initialCA;
    const selectable = (v) => choices.some((ca) => ca.id === caId(v) && ['acme', 'vernimp'].includes(ca.source));
    const templatesFor = (v) => cached.get(caId(v)) || [defaultTemplate()];
    const selected = (v) => templatesFor(v).find((t) => t.id === v.templateId && !t.disabled) || templatesFor(v)[0];
    const allows = (v, type) => selected(v).sanTypes.includes(type);
    return {
      ready: (v) => !selectable(v) || cached.has(caId(v)),
      fields(v) {
        const policy = selected(v);
        return [
          { name: 'templateId', column: 'right', label: 'Template', type: 'select', required: true, noPlaceholder: true, value: 'default', showWhen: selectable,
            options: templatesFor(v).filter((t) => !t.disabled).map((t) => ({ value: t.id, label: t.name })) },
          { name: 'names', label: 'DNS SANs', type: 'dnsNames', required: !allows(v, 'ip'),
            hint: `Paste one name per line to add several at once.${policy.allowWildcard ? ' Use *.example.net for a wildcard.' : ''}${allows(v, 'ip') ? ' Enter at least one DNS or IP SAN.' : ''}`,
            showWhen: (values) => allows(values, 'dns'), validate: (names) => dnsProblem(names, policy) },
          { name: 'ipSANs', label: 'IP SANs', type: 'list', required: !allows(v, 'dns'), rows: 2,
            hint: 'One IPv4 or IPv6 address per line.', showWhen: (values) => allows(values, 'ip') },
          { name: 'commonName', label: 'Common name', type: 'select', noPlaceholder: true,
            value: '@first', showWhen: selectable, options: commonNameOptions(v, policy),
            hint: html`Choose a SAN or select None. <span data-common-name-change role="status"></span>` },
          ...fields.map(([field, name, label]) => ({
            name, label, type: 'text', required: policy.subjectFields?.[field] === 'required',
            showWhen: (values) => !!selected(values).subjectFields?.[field],
            hint: field === 'C' ? 'Two letters, for example AT.' : '',
            validate: field === 'C' ? (value) => /^[a-z]{2}$/i.test(value) ? '' : 'Enter a two-letter country code.' : undefined,
          })),
        ];
      },
      // current is the key a certificate has. RSA 2048 is only kept, never offered.
      key(v, current, places) {
        const ca = choices.find((ca) => ca.id === caId(v));
        const acme = ca?.source === 'acme';
        const refusals = { ...places };
        if (current) delete refusals[current]; // Keeping the existing type never blocks a change.
        return V.ui.keyField({ allowed: selected(v).keyPolicies, keep2048: acme && current === 'rsa-2048',
          preferred: current || 'ecdsa-p256', draft: current ? undefined : v.keyPolicy, refusals, keyHint: ca?.keyHint,
          hint: 'Check support on the CA and every receiving service. Some services require the same key type and size on renewal.' });
      },
      bind(form, afterRedraw) {
        const cn = () => $('[name="commonName"]', host);
        let picked = cn().value;
        let notice = '';
        const updateNames = () => {
          const v = form.values();
          const control = cn();
          const choices = commonNameOptions(v, selected(v));
          if (!choices.some(({ value }) => value === picked)) {
            if (picked && picked !== '@first') notice = `${picked} was removed from the SANs. Common name is now None.`;
            picked = '@none';
          }
          control.replaceChildren(...choices.map((o) => new Option(o.label, o.value, false, picked === o.value)));
          $('[data-common-name-change]', host).textContent = notice;
        };
        const pending = new Set();
        const load = async () => {
          const v = form.values();
          const id = caId(v);
          if (!selectable(v) || cached.has(id) || pending.has(id)) return;
          pending.add(id);
          try {
            cached.set(id, await listTemplates(id));
            if (host.isConnected && caId(form.values()) === id) {
              form.redraw();
              updateNames();
              afterRedraw?.();
            }
          } catch (error) {
            if (host.isConnected && caId(form.values()) === id) form.setError(V.forms.explain(error, { write: false }));
          } finally {
            pending.delete(id);
          }
        };
        host.addEventListener('input', (e) => {
          if (e.target.closest('[data-field="names"], [data-field="ipSANs"]')) updateNames();
        });
        host.addEventListener('change', (e) => {
          if (e.target === cn()) {
            picked = e.target.value;
            notice = '';
            updateNames();
          }
          if (e.target.closest('[data-field="caProfileId"]')) load();
          if (e.target.closest('[data-field="caProfileId"], [data-field="templateId"]')) updateNames();
        });
        updateNames();
        load();
      },
      body(v) {
        const policy = selected(v);
        if (policy.id === 'default' && !v.ipSANs?.length && (v.commonName === '@first' || !v.commonName)) return { names: v.names };
        const sans = typed(v);
        if (!sans.length) {
          const error = new api.ApiError('Enter at least one DNS or IP SAN.');
          error.field = allows(v, 'dns') ? 'names' : 'ipSANs';
          throw error;
        }
        const commonName = v.commonName === '@first' ? v.names?.[0] : v.commonName === '@none' ? '' : v.commonName;
        return { templateId: policy.id, ...(policy.versionId && { templateVersionId: policy.versionId }), sans, commonName,
          subject: Object.fromEntries(fields.filter(([, name]) => v[name]).map(([, name]) => [name, v[name]])) };
      },
      errorField(error, v) {
        const field = error.cause?.evidence?.field;
        if (field === 'sans') return allows(v, 'dns') ? 'names' : 'ipSANs';
        return fields.find(([value]) => value === field)?.[1] || field;
      },
    };
  }

  V.templates = { templateButton, renderCertificateNameFields, certificateTemplateDetail, dnsProblem };
})();
