// A change of address, destination or certificate identity never edits a
// device credential, pairing or issued version in place.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, $, put, button, linkButton, environment, toast } = ui;
  const admin = () => ui.may('manage') && !api.isSample();
  const device = (a) => a && !a.connection && !a.capabilities.async_external_actor && !a.capabilities.in_process;
  const nameFor = (name) => `${name.slice(0, 52).trimEnd()} replacement`;

  function connectionActions(p, adapter, consumer) {
    if (!admin() || !adapter || adapter.capabilities.in_process) return '';
    return html`${consumer && button('Move consumer…', { action: 'move-consumer', data: { id: consumer.id } })}
      ${device(adapter) && p.deviceIdentity && button('Change port…', { action: 'replace-connection', data: { id: p.id, name: p.name, format: 'token', port: p.port, host: p.host } })}
      ${device(adapter) && button(p.deviceIdentity ? 'Connect another device…' : 'Change address…', { action: 'change-management-address', data: { id: p.id } })}`;
  }
  const managed = (c) => !c.archived && !c.source && c.renewalSource !== 'manual' && !c.manual;
  function namesAction(c) {
    if (!admin() || !managed(c)) return '';
    return button('Revise certificate…', { action: 'change-certificate-names', data: { id: c.id } });
  }
  function showResult(href, text) {
    ui.closeModal();
    toast(text, { tone: 'success', carry: href !== location.hash });
    if (location.hash === href) return V.app.reload();
    location.hash = href;
  }
  function edit(root, spec) {
    const host = $('#form-host', root);
    if (!host.querySelector('form')) V.forms.mount(host, {
      labelledBy: 'modal-title', onCancel: () => ui.requestModalClose(), ...spec,
    });
    ui.focusEditor(root);
  }
  const post = (action, id, body, keyFor) => api.call(action, { params: { id }, body, idempotencyKey: keyFor(body) });

  // The standard trust control invalidates an inspected key on edits. Also
  // invalidate manual trust and the newly typed token if the address changes.
  function bindDestination(form) {
    const { host, port, allowLoopback, token, pins, trustedRootsPem } = form.elements;
    const destination = () => JSON.stringify([host.value.trim(), port.value, !!allowLoopback?.checked]);
    let last = destination();
    function check() {
      if (last === destination()) return;
      last = destination();
      if (!token.value && !pins.value && !trustedRootsPem.value) return;
      token.value = pins.value = trustedRootsPem.value = '';
      $('[data-certificate-status]', form).textContent = 'The address changed. Confirm trust and enter the token for this address.';
    }
    form.addEventListener('input', check);
    form.addEventListener('change', check);
    return { problem: () => {
      if (last === destination()) return '';
      check();
      return 'Review trust and the token for the new address.';
    } };
  }

  V.actions.register('change-management-address', (el) => {
    const data = V.current.data;
    const p = data?.profile;
    const adapter = data?.manifest || data?.adapter;
    if (!admin() || !p || p.id !== el.dataset.id || !device(adapter)) return;
    const root = ui.openEditor(`Change address for ${p.name}`, {
      wide: true, owner: null,
      description: `${V.model.addressOf(p)} stays available. Save a separate connection with its own trust and token, then choose which consumer to move.`,
    });
    const fields = V.connections.fields(adapter, { environment: p.environment }).map((f) => {
      if (f.name === 'environment') return { ...f, options: f.options.filter((o) => o.value === p.environment), hint: 'The new connection stays in this environment.' };
      if (f.name === 'host') return { ...f, value: p.deviceIdentity ? '' : p.host,
        validate: (v, all) => p.deviceIdentity && v?.toLowerCase().replace(/\.$/, '') === p.host
          ? 'To keep this device and its bindings, close this form and choose Change port.' : f.validate?.(v, all) || '' };
      if (f.name === 'port') return { ...f, value: p.port, validate: (port, all) =>
        port === p.port && all.host?.toLowerCase().replace(/\.$/, '') === p.host ? 'Change the host or port first.' : '' };
      if (f.name === 'token') return { ...f, label: 'New API token', enhance: (_wrap, form) => bindDestination(form) };
      return f;
    });
    edit(root, {
      id: 'change-address', submit: 'Save new connection', columns: true, clearSecrets: true,
      fields: [
        { ...V.connections.nameField('name', 'New connection name'), value: nameFor(p.name) },
        { name: 'adapter', label: 'System type', type: 'text', hidden: true, readOnly: true, value: adapter.type },
        ...fields,
      ],
      onSubmit: (v, { keyFor }) => V.connections.create(adapter, v.name, { ...v, environment: p.environment }, keyFor),
      async onSuccess(result) {
        const href = `#consumers/connections/${encodeURIComponent(result.id)}`;
        if (data.connectionProfileId === p.id) return move(data, adapter, result.id);
        if (!p.inUse) return showResult(href, 'New connection saved. The original is unchanged.');
        let linked;
        try {
          linked = (await api.call('consumers')).consumers.filter((c) => c.connectionProfileId === p.id);
        } catch {
          return showResult(href, 'Connection saved. Open Consumers to choose which system to move.');
        }
        if (!root.isConnected) return;
        if (!linked.length) return showResult(href, 'New connection saved. The original is unchanged.');
        const picker = ui.openEditor('New connection saved', { description: `${result.name} is ready. These consumers still use ${p.name}. Move each one separately.` });
        put($('#form-host', picker), html`<ul class="plain spaced">${linked.map(c => html`<li>${button(`Move ${c.name}…`, {
          action: 'move-consumer', data: { id: c.id, target: result.id, from: p.id },
        })}</li>`)}</ul><div class="actions">${linkButton('Open new connection', href)}</div>`);
        ui.focusEditor(picker);
      },
    });
  });

  function choices(c, adapter, profiles, hosts) {
    const items = [];
    for (const p of profiles) {
      if (p.id === c.connectionProfileId || p.adapter !== c.adapterType || p.environment !== c.environment ||
          p.status !== 'ok' || p.notContactedSinceRestore) continue;
      const teams = p.availableTeamIds || [];
      if (c.ownerTeamId ? !teams.includes(c.ownerTeamId) : teams.length) continue;
      let address = V.connections.address(p, adapter);
      if (adapter.capabilities.async_external_actor) {
        const h = hosts.find((host) => host.connection_profile_id === p.id);
        const platform = h?.linux ? 'linux' : h?.agent_version ? 'windows' : '';
        if (!platform || platform !== c.agentPlatform || h.state !== 'active') continue;
        address = h.hostname;
      }
      items.push({ value: p.id, label: `${p.name} · ${address}` });
    }
    return items;
  }

  V.actions.register('move-consumer', (el) => {
    const data = V.current.data;
    const { id, target, from } = el.dataset;
    if (!admin() || !data?.profile) return;
    if (from && from === data.profile.id && target) return move({ id, connectionProfileId: from }, data.adapter, target);
    if (id === data.id) return move(data, data.manifest);
  });

  async function move(source, adapter, target) {
    if (!adapter || adapter.capabilities.in_process) return;
    const worker = adapter.capabilities.async_external_actor;
    const root = ui.openEditor(source.name ? `Move ${source.name}` : 'Move consumer', { owner: null });
    const host = $('#form-host', root);
    put(host, html`<p role="status">Checking available connections…</p>`);
    ui.focusEditor(root);
    let c, profiles, agents;
    try {
      [c, profiles, agents] = await Promise.all([
        api.call('consumer', { params: { id: source.id } }), api.call('connectionProfiles'), worker ? api.call('hosts') : null,
      ]);
    } catch (error) {
      if (root.isConnected) put(host, html`<p role="alert">${target && 'The new connection was saved.'} Open the consumer and try again. ${V.forms.explain(error, { write: false })}</p>`);
      return;
    }
    if (!root.isConnected) return;
    if (c.connectionProfileId !== source.connectionProfileId || c.adapterType !== adapter.type) {
      put(host, html`<p role="alert">The connection changed. Open the consumer to review its current destination.</p>${linkButton('Open consumer', `#consumers/${c.id}`)}`);
      return;
    }
    const options = choices(c, adapter, profiles.connectionProfiles, agents?.hosts || []);
    const saved = target && profiles.connectionProfiles.find(p => p.id === target);
    const original = profiles.connectionProfiles.find(p => p.id === c.connectionProfileId);
    const scope = html`<p>${saved && html`<strong>${saved.name} saved.</strong> `}${c.name} uses <strong>${original?.name || c.connection}</strong> · ${environment(c.environment)}</p>`;
    if (!options.length || (target && !options.some(o => o.value === target))) {
      put(host, html`${scope}<p role="status">${worker
        ? 'Choose an active host on the same platform in this environment. Check enrollment and inventory in Hosts.'
        : 'No matching destination is ready. Check the system type, environment and connection status.'}</p>
        <p>${c.ownerTeamId ? 'The owner team needs access to the destination.' : 'For a consumer without an owner team, choose a connection without team grants.'}</p>
        <div class="actions">${c.ownerTeamId && linkButton('Review team access', '#settings/teams')}
        ${worker ? linkButton('Open Hosts', '#hosts') : linkButton('Open connections', '#consumers/connections')}
        ${!worker && !target && linkButton('Add connection', '#consumers/connections/new')}</div>`);
      return;
    }
    const separate = c.bindings.length > 0 || !c.actions?.move?.allowed;
    const copy = { ...V.connections.nameField('replacementName', 'Replacement consumer name'), value: nameFor(c.name) };
    edit(root, {
      id: 'move-consumer', submit: separate ? 'Create replacement' : 'Move consumer',
      intro: html`${scope}${separate ? html`<p>This consumer is still in use. Its bindings, approvals, schedule and history stay here. The replacement starts paused. Add and approve its bindings separately.</p>`
        : html`<p>This consumer has no active links. Its name, owner and scheduling settings stay the same. Nothing changes on either system.</p>`}`,
      fields: [
        { name: 'connectionProfileId', label: 'New connection', type: 'select', required: true,
          options, value: target || (options.length === 1 ? options[0].value : '') },
        ...(separate ? [copy] : []),
      ],
      onSubmit: (v, { keyFor }) => post('moveConsumer', c.id, {
        currentConnectionProfileId: c.connectionProfileId, connectionProfileId: v.connectionProfileId,
        environment: c.environment, ownerTeamId: c.ownerTeamId || '', ...(separate && { replacementName: v.replacementName }),
      }, keyFor),
      onSuccess: (result) => showResult(`#consumers/${encodeURIComponent(result.id)}`, separate
        ? 'Replacement created paused. Add bindings and review scheduling.' : 'Consumer moved. The original connection is still available.'),
    });
  }

  const rank = (env) => ['lab', 'staging', 'production'].indexOf(env);
  const renewal = (days) => days ? `${days} ${days === 1 ? 'day' : 'days'} before expiry` : 'Automatic';

  function reviewRevision(root, c, definition, plan, dnsProfiles, template) {
    const host = $('#form-host', root);
    const draft = $('form', host);
    const dns = dnsProfiles.filter((p) => definition.dnsProfileIds?.includes(p.id)).map((p) => p.name);
    const compare = (label, before, after) => html`<p class="break"><strong>${label}</strong><br>${before !== after && html`${before} → `}${after}</p>`;
    V.forms.mount(host, {
      id: 'revision-review', labelledBy: 'modal-title', submit: 'Save paused revision', fields: [],
      intro: html`<h3 tabindex="-1" id="revision-heading">Review ${definition.name}</h3>
        ${compare('Issuer', `${c.caProfile} (${plan.previousIssuerEnvironment})`, `${plan.issuer} (${plan.issuerEnvironment})`)}
        ${compare('Certificate environment', c.environment, plan.environment)}
        ${plan.previousIssuerEnvironment === 'staging' && plan.issuerEnvironment === 'production' && html`<p class="notice"><strong>Moving from staging to production</strong><br>Check the production issuer and DNS choices. The staging certificate keeps its existing settings. Production issuance and delivery need separate approval.</p>`}
        ${plan.environment === 'production' && plan.issuerEnvironment !== 'production' && html`<p class="notice">The issuer is still in ${plan.issuerEnvironment}. Choose a production issuer to obtain a production certificate.</p>`}
        ${compare('Names', c.names.join(', '), plan.names.join(', '))}
        ${compare('Common name', (c.commonName ?? 'First DNS name') || 'None', (definition.commonName ?? 'First DNS name') || 'None')}
        ${compare('Template', c.templateName ? `${c.templateName}, version ${c.templateVersion}` : 'CA defaults', template)}
        ${compare('DNS providers', c.dnsProfiles.map((p) => p.name).join(', ') || 'None', dns.join(', ') || 'None')}
        ${compare('Key', c.keyPolicy, definition.keyPolicy)}
        ${compare('Renewal', renewal(c.renewBeforeDays), renewal(definition.renewBeforeDays))}
        <h3>Bindings and approvals</h3>
        <p>${c.name} keeps its schedule, versions, bindings and approvals. No order or delivery starts.</p>
        ${plan.standing && html`<p>The original standing approval lists ${plan.standing.bindingIds.length} bindings. Switching a binding can invalidate it. Review the remaining scope after each switch.</p>
          ${(plan.standing.scopeChanged || plan.standing.approverDisabled) && html`<p>Review the original approval now. Its scope or administrator access has changed.</p>`}`}
        ${plan.bindings.length ? html`<ul>${plan.bindings.map((b) => html`<li class="break">
          <strong>${b.consumer}</strong> · ${b.kind} · ${b.environment} · ${b.id}
          ${plan.standing?.bindingIds.includes(b.id) && html`<br>Listed in the original standing approval.`}
          ${b.nameProblem && html`<br>The adapter rejected these names. Review the binding before switching.`}
          ${b.uncovered?.length && html`<br>Names missing from the revision · ${b.uncovered.join(', ')}`}
          ${!b.nameProblem && !b.uncovered?.length && html`<br>No stored name conflict found. Check the service before switching.`}
          ${(b.production || b.receivesKey) && html`<br>A new pairing needs approval${b.receivesKey && ' for private key delivery'}.`}
        </li>`)}</ul>` : html`<p>No bindings to switch.</p>`}
        ${c.keyPolicy !== definition.keyPolicy && html`<p>Check that each service supports the new key type and size.</p>`}
        <h3>After saving</h3>
        <p>${plan.environment === 'production' ? 'Approve issuance for the new definition. ' : ''}Choose Issue, check the issued certificate and review each switch separately. No grants transfer. Review renewal approvals before resuming the schedule.</p>`,
      onCancel() {
        host.replaceChildren(draft);
        $('#change-names-submit', host).focus();
      },
      onSubmit: (_, { keyFor }) => post('createCertificateRevision', c.id, { definition, review: plan.review }, keyFor),
      onSuccess: (result) => showResult(`#certificates/${encodeURIComponent(result.id)}`, 'Revision saved paused. Review the settings before issuing.'),
    });
    $('#revision-review-cancel', host).textContent = 'Back to editing';
    $('#revision-heading', host).focus();
  }

  V.actions.register('change-certificate-names', async (el) => {
    const c = V.current.data;
    if (!admin() || !c || c.id !== el.dataset.id || !managed(c)) return;
    const root = ui.openEditor(`Revise ${c.name}`, { wide: true });
    const host = $('#form-host', root);
    if ($('form', host)) return ui.focusEditor(root);
    if (c.acmePreauthorizedOnly) {
      put(host, html`<p>This certificate relies on existing CA authorizations. Choose validation for the new names on a new certificate.</p>
        ${linkButton('New certificate', '#certificates/new', 'primary')}`);
      return ui.focusEditor(root);
    }
    put(host, html`<p role="status">Loading issuer and DNS settings…</p>`);
    let caProfiles, dnsProfiles;
    const cache = new Map();
    try {
      [{ caProfiles }, { dnsProfiles }] = await Promise.all([api.call('caProfiles'), api.call('dnsProfiles')]);
      const current = caProfiles.find((p) => p.id === c.caProfileId);
      if (['acme', 'vernimp'].includes(current.source)) {
        const { templates } = await api.call('certificateTemplates', { params: { id: current.id } });
        cache.set(current.id, templates);
      }
    } catch (error) {
      if (root.isConnected) put(host, html`<p role="alert">${V.forms.explain(error, { write: false })}</p>`);
      return;
    }
    if (!root.isConnected) return;
    const current = caProfiles.find((p) => p.id === c.caProfileId);
    const choices = caProfiles.filter((p) => p.source !== 'manual' && rank(p.environment) >= rank(current.environment));
    const identity = V.templates.renderCertificateNameFields(choices, host, cache);
    const issuer = (v) => choices.find((p) => p.id === (v.caProfileId || c.caProfileId));
    const acme = (v) => issuer(v)?.source === 'acme';
    const initial = {
      names: c.sans?.filter((s) => s.type === 'dns').map((s) => s.value) ?? c.names,
      ipSANs: c.sans?.filter((s) => s.type === 'ip').map((s) => s.value) || [],
      commonName: c.commonName === undefined ? '@first' : c.commonName || '@none',
      templateId: c.templateId || 'default',
    };
    const form = V.forms.mount(host, {
      id: 'change-names', labelledBy: 'modal-title', columns: true, previewOnly: true,
      submit: 'Review revision', onCancel: () => ui.requestModalClose(),
      intro: html`<p>${c.name} stays in use. Save a separate paused revision with the same owner and subject.</p>
        ${current.environment === 'staging' && html`<p>Moving to production? ${choices.some((p) => p.environment === 'production')
          ? 'Choose a production issuer and check which DNS providers will answer its challenges. Changing only the certificate environment keeps the staging issuer.'
          : html`Add a production issuer in <a href="#settings/ca">Certificate authorities</a> first.`}</p>`}`,
      redrawOn: ['caProfileId', 'dnsProfileIds', 'templateId'],
      fields(v) {
        const profiles = acme(v) ? dnsProfiles.filter((p) => v.dnsProfileIds?.includes(p.id)) : [];
        const minimum = Math.max(rank(c.environment), rank(issuer(v)?.environment), ...profiles.map((p) => rank(p.environment)));
        const env = V.settingsFields.environment(rank(v.environment) >= minimum ? v.environment : ['lab', 'staging', 'production'][minimum]);
        const [template, ...names] = identity.fields(v);
        return [
          { ...V.connections.nameField('name', 'Revision name'), value: nameFor(c.name) },
          ...names.filter((f) => f.name in initial).map((f) => ({ ...f, value: initial[f.name] })),
          { name: 'caProfileId', label: 'Certificate authority', type: 'select', column: 'right', required: true,
            options: choices.map((p) => ({ value: p.id, label: `${p.name} (${p.environment})` })), value: c.caProfileId },
          { ...template, value: initial.templateId, hint: 'Check the destination template and its current version before saving.' },
          { name: 'dnsProfileIds', label: 'DNS providers', type: 'choices', column: 'right', required: true,
            requiredText: 'Choose a DNS provider with a matching zone.', showWhen: acme,
            options: dnsProfiles.map((p) => ({ value: p.id, label: p.name, hint: `${p.environment} · ${p.zones.join(', ')}` })),
            value: c.dnsProfiles.map((p) => p.id) },
          { ...env, derivedValue: true, column: 'right', options: env.options.filter((o) => rank(o.value) >= minimum),
            hint: 'Use the current environment or higher. Production requires new approvals.' },
          { ...identity.key(v), column: 'right', value: c.keyPolicy },
          { name: 'renewBeforeDays', label: 'Renewal days before expiry', column: 'right', type: 'number', min: 1, max: 60,
            value: c.renewBeforeDays || '', hint: 'Leave blank for automatic renewal or enter 1 to 60 days.' },
        ];
      },
      async onSubmit(v) {
        if (!identity.ready(v)) throw new api.ApiError('Wait for templates to load. If loading failed, reopen this editor.');
        const body = identity.body(v);
        delete body.subject;
        if (c.commonName !== undefined && !body.sans) {
          body.sans = body.names.map((value) => ({ type: 'dns', value }));
          body.commonName = body.names[0];
          delete body.names;
        }
        const definition = { ...body, name: v.name, ownerTeamId: c.ownerTeamId || '', caProfileId: v.caProfileId,
          dnsProfileIds: v.dnsProfileIds || [], environment: v.environment, keyPolicy: v.keyPolicy, renewBeforeDays: v.renewBeforeDays ?? 0 };
        const selected = cache.get(v.caProfileId)?.find((t) => t.id === v.templateId);
        const template = selected?.version ? `${selected.name}, version ${selected.version}` : 'CA defaults';
        const plan = await api.call('previewCertificateRevision', { params: { id: c.id }, body: definition });
        if (JSON.stringify(form.values()) !== JSON.stringify(v)) throw new api.ApiError('The draft changed. Review it again.');
        return { definition, plan, template };
      },
      onSuccess: ({ definition, plan, template }) => reviewRevision(root, c, definition, plan, dnsProfiles, template),
    });
    identity.bind(form);
    ui.focusEditor(root);
  });

  V.replacements = { connectionActions, namesAction };
})();
