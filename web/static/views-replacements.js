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
    return button('Change names…', { action: 'change-certificate-names', data: { id: c.id } });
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

  V.actions.register('change-certificate-names', (el) => {
    const c = V.current.data;
    if (!admin() || !c || c.id !== el.dataset.id || !managed(c)) return;
    const root = ui.openEditor(`Change names for ${c.name}`);
    if (c.acmePreauthorizedOnly) {
      put($('#form-host', root), html`<p>This certificate relies on existing CA authorizations. Choose how to validate the corrected names on a new certificate.</p>
        ${linkButton('New certificate', '#certificates/new', 'primary')}`);
      return ui.focusEditor(root);
    }
    const typed = c.commonName !== undefined;
    const names = typed ? c.sans.filter(s => s.type === 'dns').map(s => s.value) : c.names;
    const ips = (c.sans || []).filter(s => s.type === 'ip').map(s => s.value);
    edit(root, {
      id: 'change-names', submit: 'Create paused replacement',
      intro: html`<p>${c.caProfile} · ${environment(c.environment)}${c.templateName && ` · ${c.templateName}`}</p>
        <p>Keep the original certificate, its schedule, versions, bindings and approvals. The new certificate uses the same issuer, owner and renewal settings. Review it before choosing Issue.</p>
        ${ips.length > 0 && html`<p class="break">IP addresses stay the same · ${ips.join(', ')}</p>`}`,
      fields: [
        { name: 'names', label: 'DNS names', type: 'dnsNames', required: true, value: names,
          validate: (values) => V.templates.dnsProblem(values, { allowWildcard: true }),
          hint: 'Include every name the replacement should cover.' },
        ...(typed ? [{ name: 'commonName', label: 'Common name', type: 'text', value: c.commonName,
          hint: 'Use a name or IP address on the replacement, or leave this empty.' }] : []),
        { ...V.connections.nameField('name', 'Replacement certificate name'), value: nameFor(c.name) },
      ],
      onSubmit: (v, { keyFor }) => post('replaceCertificateNames', c.id,
        { ownerTeamId: c.ownerTeamId || '', name: v.name, names: v.names, ...(typed && { commonName: v.commonName }) }, keyFor),
      onSuccess: (result) => showResult(`#certificates/${encodeURIComponent(result.id)}`, 'Replacement saved. No order was placed. Review the names before issuing.'),
    });
  });

  V.replacements = { connectionActions, namesAction };
})();
