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

  const managed = (c) => !c.archived && !c.source && c.renewalSource !== 'manual' && !c.manual;
  const CHANGE = 'Change certificate…';
  /** Changes names, CA, DNS providers or key of a certificate where it is. */
  function changeAction(c, tone = '') {
    if (!admin() || !managed(c)) return '';
    const renew = c.actions?.forceRenew;
    const reason = c.paused ? 'Resume renewal first.' : c.keyComputer ? 'Its private key is made on the computer that uses it. Add a new certificate with the names it needs.'
      : c.requesterKey ? 'The requester holds the key. Submit a new CSR with the names it needs.'
      : c.acmePreauthorizedOnly ? 'This certificate relies on authorizations its CA already has. Create a new certificate for other names.'
        : renew && !renew.allowed ? renew.reason : '';
    return button(CHANGE, { action: 'change-certificate', data: { id: c.id }, tone, allowed: !reason, reason });
  }
  /** A change that was ordered: what it brings, or that it stopped. The certificate is the old one until then. */
  function pendingChange(c) {
    const p = c.pendingChange;
    if (!p) return '';
    const names = p.names.join() === c.names.join() ? '' : p.names.join(', ');
    const open = ['queued', 'running'].includes(p.state);
    const job = c.issueJob?.id === p.jobId && c.issueJob;
    const stays = c.currentVersion > 0 && (open ? 'The present certificate stays in use until the new one is delivered.'
      : `The present certificate stays in use${c.next?.kind === 'renew' ? ' and renews as before' : ''}.`);
    if (!open && !names && !stays) return '';
    return html`<div class="notice" role="status" id="pending-change"><p>${open && html`<strong>A change of this certificate is being issued.</strong>`}
      ${names && html`${open ? 'New names' : 'Names of the stopped change'}: <span class="break">${names}</span>.`} ${stays}</p>
      ${!open && admin() && job?.canClose && html`<div class="actions">${V.orderClose.control(job, { allowed: true })}</div>`}</div>`;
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

  /** The connection of the page, or the one a cause elsewhere names. */
  async function subject(id) {
    const page = V.current.data;
    if (page?.profile?.id === id) return page;
    const [{ connectionProfiles }, { adapters }] = await Promise.all([api.call('connectionProfiles'), api.call('adapters')]);
    const profile = connectionProfiles.find((p) => p.id === id);
    return { profile, adapter: adapters.find((a) => a.type === profile?.adapter) };
  }
  /**
   * A connection whose device was exchanged or moved. The device that answers is read and shown beside the recorded
   * one. Only that device, with the key it showed, is then connected: the systems, places and history stay.
   */
  function changeDevice(p, adapter) {
    const heading = `${p.anotherDeviceAnswers ? 'Replace the device' : 'Change the address or device'} of ${p.name}`;
    const root = ui.openEditor(heading, { owner: null,
      description: 'The system keeps its places, certificates and history. VERNIMP first shows which device answers and changes nothing until you confirm it.' });
    const source = V.stores.choice(p.fromStore), parts = V.stores.connectionParts(adapter);
    const fields = V.connections.fields(adapter, { environment: p.environment }).map((f) => {
      if (f.name === 'environment') return { ...f, type: 'text', hidden: true };
      if (f.name === 'host') return { ...f, value: p.host };
      if (f.name === 'port') return { ...f, value: p.port, fold: `Change port (${p.port})`, folded: true };
      if (f.name === 'token') return { ...f, enhance: (_wrap, form) => bindDestination(form) };
      // The stored setting counts. It is not part of this change.
      if (f.name === 'allowLoopback') return { ...f, value: p.allowLoopback, showWhen: null, hidden: true, advanced: false };
      return f;
    });
    const read = async () => (await api.call('connectionProfiles')).connectionProfiles.find((x) => x.id === p.id);
    const uses = (now, identity, address) => now?.deviceIdentity === `${adapter.type}:${identity}` && V.model.addressOf(now) === address;
    edit(root, {
      id: 'change-device', submit: 'Check the device', clearSecrets: true,
      fields: [{ name: 'adapter', label: 'System type', type: 'text', showWhen: () => false, readOnly: true, value: adapter.type }, ...V.connections.withStore(source, adapter, fields)],
      async onSubmit(v) {
        const target = { host: v.host, port: v.port, pins: (v.pins || []).map((x) => x.toLowerCase()), trustedRootsPem: v.trustedRootsPem || '' };
        let token = v.token;
        const fromStore = source.read(v, parts);
        const call = (more) => ['replaceDevice', { params: { id: p.id }, body: { ...target, ...(fromStore ? { fromStore } : { token }), ...more } }];
        let found;
        try {
          found = await api.call(...call());
        } catch (error) {
          const at = error.cause?.evidence?.retryAt;
          throw at ? new api.ApiError(`${V.forms.explain(error)} Check it again after ${ui.dateTime(at)}.`, { status: error.status }) : error;
        }
        if (!ui.stillOpen(root)) return V.forms.CANCELLED;
        const same = found.device === found.recorded;
        const done = same ? `${p.name} is now reached at ${V.model.addressOf(target)}.` : `${p.name} now uses ${found.device}.`;
        const NO_ANSWER = {};
        const result = await V.approvals.perform({
          heading: `${same ? 'Change the address' : 'Replace the device'} of ${p.name}`,
          question: { action: 'device_replace', connectionProfileId: p.id, device: found.device, deviceKey: found.key, deviceRoots: found.roots },
          subjects: [{ type: 'connection_profile', id: p.id, name: p.name }, ...found.places.map((x) => ({ type: 'binding', id: x.bindingId, name: placeWords(adapter, x) }))],
          body: comparison(p, adapter, target, found, same),
          confirm: same ? 'Change address' : `Replace with ${found.device}`,
          done, unknown: NO_ANSWER,
          again: { label: 'Check the device again…', run: async () => changeDevice(await read() || p, adapter) },
          async revalidate() {
            if (!uses(await read(), found.recorded, found.recordedAddress)) throw new api.ApiError(`${p.name} was changed after this check.`);
          },
          request: () => call({ device: found.device, key: found.key, recorded: found.recorded, recordedAddress: found.recordedAddress }),
          discard: () => { token = ''; }, hasKey: false, readFirst: true,
          after: () => V.app.reload(),
        });
        if (result === NO_ANSWER) {
          const now = await read().catch(() => null);
          if (uses(now, found.device, V.model.addressOf(target))) toast(done, { carry: true });
          else toast(now ? `No answer from the server. ${p.name} still uses ${found.recorded}. Check the device again.`
            : `No answer from the server. Reload the page to see which device ${p.name} uses.`, { tone: 'error', carry: true });
          V.app.reload();
        }
        return V.forms.CANCELLED;
      },
    });
    // The address is known, so its certificate is read at once.
    $('#change-device-host', root).dispatchEvent(new Event('change', { bubbles: true }));
  }

  const placeWords = (adapter, { kind, params }) => [V.parts.placeName({ label: V.model.placeLabel(adapter.binding_kinds?.find((k) => k.kind === kind) || { kind }) }),
    ...Object.entries(params || {}).filter(([k, v]) => v && k !== V.model.CREDENTIAL_PARAM).map(([, v]) => v)].join(' · ');

  function comparison(p, adapter, target, found, same) {
    const side = (title, address, identity, key) => html`<li><p class="cause-place">${title}</p><dl>
      <div><dt>Identity</dt><dd><code class="break">${identity}</code></dd></div>
      <div><dt>Address</dt><dd class="break">${address}</dd></div>
      <div><dt>Key</dt><dd><code class="break">${key}</code></dd></div></dl></li>`;
    const known = same && p.pins.includes(found.key);
    const missing = found.places.filter((x) => x.problem), held = found.places.filter((x) => x.held && !x.problem);
    const waits = missing.length + held.length, n = found.places.length;
    const list = (title, places, then) => places.length > 0 && html`<h3>${title}</h3><ul>${places.map((x) => html`<li class="break">${placeWords(adapter, x)}</li>`)}</ul><p>${then}</p>`;
    return html`${same && html`<p><strong>This is the same device at a new address.</strong> Its deliveries, approvals and rollbacks stay as they are.</p>`}
      ${!same && waits > 0 && html`<p><strong>${n === 1 ? 'The only place here waits for you.' : waits === n ? `All ${n} places wait for you.` : `${waits} of ${n} places ${waits === 1 ? 'waits' : 'wait'} for you.`}</strong> The reason is below.</p>`}
      ${!known && html`<p>Continue only if the ${!same && 'new '}device itself shows this certificate fingerprint:<br>${V.parts.copy(found.certificate, 'fingerprint')}</p>
        <p>Its identity, such as a serial number, proves nothing. A unit in between can repeat it.</p>
        <details><summary>Where do I find it?</summary><p>On the certificate page or the local console of the device, or in your browser at https://${V.model.addressOf(target)} from a network you trust.</p></details>`}
      <ul class="cause-compare">${side('Recorded device', found.recordedAddress, found.recorded, p.pins.join(', ') || 'Trusted through its CA certificate')}
        ${side(same ? 'Now' : 'New device', V.model.addressOf(target), found.device, found.key)}</ul>
      ${found.roots.length > 0 && html`<p>The device is trusted through ${found.roots.length === 1 ? 'this CA certificate' : 'these CA certificates'}, also with another key later:</p>
        <ul>${found.roots.map((r) => html`<li><code class="break">${r}</code></li>`)}</ul>`}
      ${!same && html`${list('Not on the new device', missing, 'Set it up on the device, then choose Deliver on the page of the system. Or remove the place.')}
        ${list('Saved without delivery', held, 'Choose Deliver on the page of the system when ready.')}
        ${waits < n && html`<p>${waits ? n - waits === 1 ? 'The other place gets' : 'The other places get' : n === 1 ? 'Its place gets' : 'Every place gets'} the newest certificate, also a renewal whose delivery you postponed. VERNIMP delivers it by itself when no pause or delivery window holds it back. Standing approvals stay valid for this system. Without one, this confirmation covers the first delivery.</p>`}
        <p>Open deliveries and unused single-use approvals for ${found.recorded} end. What was stored from it for a rollback is never written to ${found.device}.</p>`}`;
  }

  V.actions.register('change-management-address', async (el) => {
    const data = await subject(el.dataset.id);
    const p = data?.profile;
    const adapter = data?.manifest || data?.adapter;
    if (!admin() || !p || p.id !== el.dataset.id || !device(adapter)) return;
    if (p.deviceIdentity) return changeDevice(p, adapter);
    const root = ui.openEditor(`Change address for ${p.name}`, {
      owner: null,
      description: `${V.model.addressOf(p)} stays available. Save a separate ${V.ui.ENVIRONMENTS[p.environment]} connection with its own credential, then choose which system to move.`,
    });
    const source = V.stores.choice(p.fromStore), parts = V.stores.connectionParts(adapter);
    const fields = V.connections.fields(adapter, { environment: p.environment }).map((f) => {
      if (f.name === 'environment') return { ...f, type: 'text', hidden: true };
      if (f.name === 'host') return { ...f, value: p.host };
      if (f.name === 'port') return { ...f, value: p.port, validate: (port, all) =>
        port === p.port && all.host?.toLowerCase().replace(/\.$/, '') === p.host ? 'Change the host or port first.' : '' };
      if (f.name === 'token') return { ...f, label: 'New API token', enhance: (_wrap, form) => bindDestination(form) };
      return f;
    });
    edit(root, {
      id: 'change-address', submit: 'Save new connection', clearSecrets: true,
      fields: [
        { ...V.connections.nameField('name', 'New connection name'), value: nameFor(p.name), advanced: true },
        { name: 'adapter', label: 'System type', type: 'text', showWhen: () => false, readOnly: true, value: adapter.type },
        ...V.connections.withStore(source, adapter, fields),
      ],
      onSubmit: (v, { keyFor }) => V.connections.create(adapter, v.name, { ...v, environment: p.environment, fromStore: source.read(v, parts) }, keyFor),
      async onSuccess(result) {
        const href = `#consumers/connections/${encodeURIComponent(result.id)}`;
        if (data.connectionProfileId === p.id) return move(data, adapter, result.id);
        if (!p.inUse) return showResult(href, 'New connection saved. The original is unchanged.');
        let linked;
        try {
          linked = (await api.call('consumers')).consumers.filter((c) => c.connectionProfileId === p.id);
        } catch {
          return showResult(href, 'Connection saved. Open Systems to choose which system to move.');
        }
        if (!root.isConnected) return;
        if (!linked.length) return showResult(href, 'New connection saved. The original is unchanged.');
        const picker = ui.openEditor('New connection saved', { description: `${result.name} is ready. These systems still use ${p.name}. Move each one separately.` });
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
    const root = ui.openEditor(source.name ? `Move ${source.name}` : 'Move system', { owner: null });
    const host = $('#form-host', root);
    put(host, html`<p role="status">Checking available connections…</p>`);
    ui.focusEditor(root);
    let c, profiles, agents;
    try {
      [c, profiles, agents] = await Promise.all([
        api.call('consumer', { params: { id: source.id } }), api.call('connectionProfiles'), worker ? api.call('hosts') : null,
      ]);
    } catch (error) {
      if (root.isConnected) put(host, html`<p role="alert">${target && 'The new connection was saved.'} Open the system and try again. ${V.forms.explain(error, { write: false })}</p>`);
      return;
    }
    if (!root.isConnected) return;
    if (c.connectionProfileId !== source.connectionProfileId || c.adapterType !== adapter.type) {
      put(host, html`<p role="alert">The connection changed. Open the system to review its current destination.</p>${linkButton('Open system', `#consumers/${c.id}`)}`);
      return;
    }
    const options = choices(c, adapter, profiles.connectionProfiles, agents?.hosts || []);
    const saved = target && profiles.connectionProfiles.find(p => p.id === target);
    const original = profiles.connectionProfiles.find(p => p.id === c.connectionProfileId);
    const scope = html`<p>${saved && html`<strong>${saved.name} saved.</strong> `}${c.name} uses <strong>${original?.name || c.connection}</strong> · ${environment(c.environment)}</p>`;
    if (!options.length || (target && !options.some(o => o.value === target))) {
      put(host, html`${scope}<p role="status">${worker
        ? 'Choose an active computer on the same platform in this environment. Check enrollment and inventory under Agents.'
        : 'No matching destination is ready. Check the system type, environment and connection status.'}</p>
        <p>${c.ownerTeamId ? 'The owner team needs access to the destination.' : 'For a system without an owner team, choose a connection without team grants.'}</p>
        <div class="actions">${c.ownerTeamId && linkButton('Review team access', '#settings/teams')}
        ${worker ? linkButton('Open Agents', '#agents') : linkButton('Open connections', '#consumers/connections')}
        ${!worker && !target && linkButton('Add connection', '#consumers/connections/new')}</div>`);
      return;
    }
    const separate = c.bindings.length > 0 || !c.actions?.move?.allowed;
    const copy = { ...V.connections.nameField('replacementName', 'Replacement system name'), value: nameFor(c.name) };
    edit(root, {
      id: 'move-consumer', submit: separate ? 'Create replacement' : 'Move system',
      intro: html`${scope}${separate ? html`<p>This system is still in use. Its places, approvals, schedule and history stay here. The replacement starts paused. Add and approve its places separately.</p>`
        : html`<p>This system has no active links. Its name, owner and scheduling settings stay the same. Nothing changes on either system.</p>`}`,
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
        ? 'Replacement created paused. Add places and review scheduling.' : 'System moved. The original connection is still available.'),
    });
  }

  const rank = (env) => ['lab', 'staging', 'production'].indexOf(env);
  const systems = (n) => (n === 1 ? 'the same system' : `the same ${n} systems`);

  /** What the change does, and the one confirmation for the order and its delivery. */
  function reviewChange(root, c, { change, plan, shown, confirmed }) {
    const host = $('#form-host', root);
    const draft = $('form', host);
    const back = () => {
      host.replaceChildren(draft);
      $('#change-certificate-submit', host).focus();
    };
    const row = (label, before, after) => before !== after && html`<div><dt>${label}</dt><dd class="break">${after || 'None'}<small>Now ${before || 'none'}</small></dd></div>`;
    const added = plan.names.filter((n) => !c.names.includes(n)), removed = c.names.filter((n) => !plan.names.includes(n));
    const list = (names) => html`<ul class="plain">${names.map((n) => html`<li><code>${n}</code></li>`)}</ul>`;
    const needs = (p) => (p.problem ? 0 : p.uncovered ? 1 : 2);
    const places = [...plan.places].sort((a, b) => needs(a) - needs(b) || a.consumer.localeCompare(b.consumer));
    const blocked = places.some((p) => p.problem);
    const served = new Set(places.filter((p) => !p.later).map((p) => p.consumerId)).size;
    const label = (p) => {
      const binding = c.rows?.find((r) => r.binding.id === p.bindingId)?.binding;
      return binding ? V.certificateActions.bindingIdentity(binding).title : p.kind;
    };
    const system = (p) => { const r = c.rows?.find((x) => x.consumer.id === p.consumerId); return r && V.model.ruleOf(r.consumer, r.binding); };
    const and = (parts) => parts.filter(Boolean).join(', ').replace(/, ([^,]*)$/, ' and $1');
    // The approval that goes on: what it allows, where and until when.
    const grant = plan.approval;
    const covered = grant?.actions.includes('deliver') ? places.filter((p) => grant.bindingIds.includes(p.bindingId)) : [];
    const where = covered.length < places.length ? and(covered.map((p) => `${p.consumer} (${label(p)})`)) : places.length === 1 ? 'this system' : 'all these systems';
    const renewals = grant && ` You also approve ${and(['later renewals', grant.actions.includes('retry') && 'retries', covered.length && `their delivery to ${where}`])}, ${grant.expiresAt ? `until ${V.ui.dateTime(grant.expiresAt)}` : 'without an end date'}.`;
    const confirm = served ? `Issue and deliver to ${systems(served)}` : 'Issue certificate';
    V.forms.mount(host, {
      id: 'change-review', labelledBy: 'modal-title', submit: confirm, clearAfterAttempt: ['ownPassword'],
      fields: plan.production && !blocked && !confirmed ? V.confirm.passwordFields() : [],
      intro: html`<h3 tabindex="-1" id="change-heading">What changes</h3>
        <dl class="definition">
          ${added.length > 0 && html`<div><dt>New names</dt><dd>${list(added)}</dd></div>`}
          ${removed.length > 0 && html`<div><dt>Removed names</dt><dd>${list(removed)}</dd></div>`}
          ${shown.map(([name, before, after]) => row(name, before, after))}
          ${row('CA', c.caProfile, plan.issuer)}
          ${row('Environment', V.ui.ENVIRONMENTS[c.environment], V.ui.ENVIRONMENTS[plan.environment])}
          ${V.approvals.agentsRow(grant?.enrollmentAgents)}
        </dl>
        <h3>Where it is used</h3>
        ${places.length ? html`<ul class="plain spaced" id="change-places">${places.map((p) => html`<li class="break"><strong>${p.consumer}</strong> · ${label(p)}
          ${p.problem ? html`<p class="error-text">It cannot use the changed certificate: ${p.problem}</p>`
            : p.later ? html`<small>Gets it once deliveries to it are resumed.</small>` : html`${system(p)?.deliveriesHeld ? html`<small>${V.model.heldText(system(p))}</small>` : system(p)?.deliveryWindow && html`<small>Gets it in its maintenance window.</small>`}`}
          ${p.uncovered?.length && html`<p class="notice"><strong>Still checked as ${p.uncovered.join(', ')}.</strong> The new certificate does not cover ${p.uncovered.length === 1 ? 'that name' : 'those names'}. If clients use a new name there, change the endpoint of this place afterwards.</p>`}</li>`)}</ul>`
          : html`<p>It is not used on any system yet.</p>`}
        ${plan.deliveryNotices?.length && V.approvals.deliveryNotices(plan.deliveryNotices)}
        ${blocked ? html`<p role="alert">Go back and choose something that every system can use, or remove the certificate from that system first.</p>`
          : html`${c.currentVersion > 0 && html`<p>Every system keeps the present certificate until the new one is delivered there. If the CA refuses the order, nothing changes.</p>`}
          <p>${plan.renews ? 'Later renewals use the new settings.'
            : plan.approvalDue ? 'The renewal approval is still being carried over from the last change. To keep it, go back and review again in a minute.'
              : 'It does not renew by itself until an administrator approves that.'}${plan.production && ` With your confirmation you approve this order${served ? ' and its delivery' : ''}.${renewals || ''}`}</p>
          ${plan.production && (confirmed ? V.confirm.recentNote(confirmed) : V.confirm.note())}`}`,
      onCancel: back,
      onSubmit(values, { keyFor }) {
        const body = { change, review: plan.review };
        const send = (proof) => post('changeCertificate', c.id, { ...body, ...proof }, () => keyFor(body));
        return plan.production ? V.confirm.guarded({ covered: !!confirmed, values, route: 'reauthCertificateChange', params: { id: c.id }, body, host }, send) : send({});
      },
      onSuccess() {
        ui.closeModal();
        toast('The changed certificate is being issued.', { tone: 'success' });
        return V.app.reload();
      },
    });
    $('#change-review-cancel', host).textContent = 'Back';
    if (blocked) $('#change-review-submit', host).remove();
    $('#change-heading', host).focus();
  }

  V.actions.register('change-certificate', async (el) => {
    const c = V.current.data;
    if (!admin() || !c || c.id !== el.dataset.id || !managed(c)) return;
    const root = ui.openEditor(`Change ${c.name}`, { wide: true });
    const host = $('#form-host', root);
    if ($('form', host)) return ui.focusEditor(root);
    put(host, html`<p role="status">Loading CAs and DNS providers…</p>`);
    // An order that stopped is corrected, not typed again.
    const from = c.pendingChange || c;
    let caProfiles, dnsProfiles;
    const cache = new Map();
    try {
      [{ caProfiles }, { dnsProfiles }] = await Promise.all([api.call('caProfiles'), api.call('dnsProfiles')]);
      const selected = caProfiles.find((p) => p.id === from.caProfileId);
      if (['acme', 'vernimp'].includes(selected?.source)) {
        const { templates } = await api.call('certificateTemplates', { params: { id: selected.id } });
        cache.set(selected.id, templates);
      }
    } catch (error) {
      if (root.isConnected) put(host, html`<p role="alert">${V.forms.explain(error, { write: false })}</p>`);
      return;
    }
    if (!root.isConnected) return;
    const present = caProfiles.find((p) => p.id === c.caProfileId);
    const choices = caProfiles.filter((p) => p.source !== 'manual' && rank(p.environment) >= rank(present?.environment));
    const identity = V.templates.renderCertificateNameFields(choices, host, cache);
    const keyRefusals = Object.assign({}, ...(c.destinations || []).flatMap((d) => d.bindings.map((b) => b.keyRefusals)));
    const acme = (v) => choices.find((p) => p.id === (v.caProfileId || from.caProfileId))?.source === 'acme';
    const isIP = (name) => name.includes(':') || /^\d+(\.\d+){3}$/.test(name);
    const initial = {
      names: from.names.filter((n) => !isIP(n)), ipSANs: from.names.filter(isIP),
      commonName: c.commonName === undefined ? '@first' : c.commonName || '@none',
      templateId: c.templateId || 'default',
    };
    const providers = from.dnsProfileIds || c.dnsProfiles.map((p) => p.id);
    const form = V.forms.mount(host, {
      id: 'change-certificate', labelledBy: 'modal-title', columns: true, previewOnly: true,
      submit: 'Review change', onCancel: () => ui.requestModalClose(),
      redrawOn: ['caProfileId', 'templateId'],
      fields(v) {
        const [template, ...names] = identity.fields(v);
        return [
          ...names.filter((f) => f.name in initial).map((f) => ({ ...f, value: initial[f.name] })),
          { name: 'caProfileId', label: 'Certificate authority', type: 'select', column: 'right', required: true,
            options: choices.map((p) => ({ value: p.id, label: `${p.name} (${p.environment})` })), value: from.caProfileId },
          { ...template, value: initial.templateId },
          { name: 'dnsProfileIds', label: 'DNS providers', type: 'choices', column: 'right', required: true,
            requiredText: 'Choose a DNS provider with a matching zone.', showWhen: acme,
            options: dnsProfiles.map((p) => ({ value: p.id, label: p.name, hint: `${p.environment} · ${p.zones.join(', ')}` })), value: providers },
          { ...identity.key({ caProfileId: from.caProfileId, ...v }, c.keyPolicy, keyRefusals), column: 'right',
            value: keyRefusals[from.keyPolicy] ? c.keyPolicy : from.keyPolicy },
        ];
      },
      async onSubmit(v) {
        if (!identity.ready(v)) throw new api.ApiError('Wait for templates to load. If loading failed, reopen this editor.');
        const change = { ...identity.body(v), caProfileId: v.caProfileId, dnsProfileIds: acme(v) ? v.dnsProfileIds || [] : [], keyPolicy: v.keyPolicy };
        delete change.subject; // it stays
        if (c.commonName !== undefined && !change.sans) {
          change.sans = change.names.map((value) => ({ type: 'dns', value }));
          change.commonName = change.names[0];
          delete change.names;
        }
        const chosen = cache.get(v.caProfileId)?.find((t) => t.id === v.templateId);
        const template = (name, version) => (version ? `${name}, version ${version}` : 'CA defaults');
        const provider = (ids) => dnsProfiles.filter((p) => ids.includes(p.id)).map((p) => p.name).join(', ');
        const plan = await api.call('reviewCertificateChange', { params: { id: c.id }, body: change });
        if (JSON.stringify(form.values()) !== JSON.stringify(v)) throw new api.ApiError('The draft changed. Review it again.');
        return { change, plan, shown: [
          ...(c.commonName === undefined && !change.sans ? [] : [['Common name', c.commonName ?? c.names[0], change.commonName ?? change.names[0]]]),
          ['Template', template(c.templateName, c.templateVersion), template(chosen?.name, chosen?.version)],
          ['DNS providers', provider(c.dnsProfiles.map((p) => p.id)), provider(change.dnsProfileIds)],
          ['Key', V.ui.keyName(c.keyPolicy), V.ui.keyName(change.keyPolicy)],
        ] };
      },
      async onSuccess(result) {
        const opening = root.firstElementChild;
        const confirmed = result.plan.production ? await V.confirm.covering('certificate.change') : null;
        if (root.closest('dialog')?.open && root.firstElementChild === opening) reviewChange(root, c, { ...result, confirmed });
      },
    });
    identity.bind(form);
    ui.focusEditor(root);
  });

  V.replacements = { changeAction, pendingChange };
})();
