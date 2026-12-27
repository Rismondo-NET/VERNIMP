// HTTPS for the console, API and MCP. The server supplies both the possible
// names and the direct listener. Neither the browser's URL nor a forwarded
// address is a probe target.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, model, views, certificateActions } = V;
  const { html, title, panel, table, linkButton, button, chip, date, when, environment, $, toast } = V.ui;
  // Installations with tenants have no page for the console address. The page of the consumer takes its place.
  const shared = () => V.ui.inTenant();
  const home = (consumer) => shared() ? '#consumers' + (consumer ? '/' + encodeURIComponent(consumer) : '') : '#settings/address';
  const choose = (name, certificate, consumer) => (shared() && consumer ? home(consumer) + '/bind?' : '#settings/address/certificate?') + new URLSearchParams({ name, ...(certificate && { certificate }), ...(consumer && { consumer }) });
  const certificateLink = (id) => '#certificates/' + encodeURIComponent(id);
  const admin = () => V.ui.may('manage') && !api.isSample();
  const sources = { internal_ca: 'Internal CA', managed: 'Managed certificate', configured: 'Server certificate', none: 'No certificate' };

  function covers(names, name) {
    const dot = name.indexOf('.');
    return names?.some(value => value.toLowerCase() === name || (dot > 0 && value.toLowerCase() === '*' + name.slice(dot)));
  }

  // Suggestions only. Never use spelling similarity to authorize a binding.
  function similarHost(value, name) {
    const host = value.toLowerCase();
    const dot = name.indexOf('.');
    if (dot < 1 || host.includes('*') || host === name || host.slice(host.indexOf('.')) !== name.slice(dot)) return false;
    const a = host.split('.')[0], b = name.slice(0, dot);
    if (!a || Math.abs(a.length - b.length) > 1) return false;
    let i = 0;
    while (i < a.length && a[i] === b[i]) i++;
    if (a.length !== b.length) return a.slice(i + Number(a.length > b.length)) === b.slice(i + Number(b.length > a.length));
    return a.slice(i + 1) === b.slice(i + 1) ||
      (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2));
  }

  const dnsNames = names => names.filter(n => !n.name.includes(':') && !/^[0-9.]+$/.test(n.name))
    .map(n => ({ ...n, name: n.name.toLowerCase() }));

  // Suggestions are optional in general certificate inventory. The setup
  // screen itself always reloads the allowed names and the actual listener.
  async function suggestions() {
    if (!admin() || V.ui.inTenant()) return [];
    try { return dnsNames((await api.call('consoleNames')).names).map(n => n.name); }
    catch (error) {
      if (error.status === 401 || error.updateHold) throw error;
      return [];
    }
  }

  function inventoryLink(c, names) {
    if (!names?.length || c.totalBindings !== 0 || !c.names?.length || !admin()) return '';
    const exact = names.find(n => exactName(c, n));
    if (exact && matching(c, exact))
      return html`<small><a href="${choose(exact, c.id)}">Set up console HTTPS for ${exact}</a></small>`;
    const near = names.find(n => !covers(c.names, n) && c.names.some(san => similarHost(san, n)));
    return near ? html`<small class="break">Does not cover <a href="${choose(near)}">${near}</a>. Check the spelling before ordering again.</small>` : '';
  }

  async function inventory(consoleNames) {
    const [{ names }, { adapters }, { connectionProfiles }, { consumers }] = await Promise.all([
      consoleNames, api.call('adapters'), api.call('connectionProfiles'), api.call('consumers'),
    ]);
    const local = adapters.filter(a => a.capabilities.in_process);
    const adapter = local.length === 1 && local[0];
    const kind = adapter && adapter.binding_kinds.length === 1 && adapter.binding_kinds[0];
    if (!kind || kind.params?.length !== 1) throw new api.ApiError('Console adapter unavailable.');
    const profile = connectionProfiles.find(p => p.adapter === adapter.type);
    const destinations = await Promise.all(consumers.filter(c => c.adapterType === adapter.type).map(async c => {
      const current = await api.call('consumer', { params: { id: c.id } });
      if (!profile || current.connectionProfileId !== profile.id || current.adapterType !== adapter.type)
        throw new api.ApiError('The console connection changed. Refresh to try again.');
      return { ...current, manifest: adapter, profile };
    }));
    const rows = destinations.flatMap(consumer => consumer.bindings.map(binding => ({
      consumer, binding, name: binding.params[kind.params[0]], next: model.nextStep(binding),
    })));
    // No issue shortcut for an expired, failed, manual or already submitted order.
    const pending = new Map();
    for (const row of rows) {
      if (row.binding.versions.length || row.binding.deployment) continue;
      const id = row.binding.certificateId;
      if (!pending.has(id)) pending.set(id, api.call('certificateWithDestinations', { params: { id } }));
    }
    if (pending.size) {
      const [{ caProfiles }] = await Promise.all([api.call('caProfiles'), ...pending.values()]);
      for (const row of rows) {
        const c = await pending.get(row.binding.certificateId);
        if (!c) continue;
        const provider = caProfiles.find(p => p.id === c.caProfileId);
        row.order = { ...c, issuerSource: provider?.source };
      }
    }
    const dns = dnsNames(names);
    return { dns, adapter, kind, profile, destinations, rows };
  }

  async function load() {
    if (!admin()) throw new api.ApiError('Administrator access is required.');
    if (shared() && !V.ui.canManageTenants()) throw new api.ApiError('Only a platform administrator can choose the certificate of the console.');
    const both = shared() && api.call('sharedNames');
    const [address, tls] = await Promise.all([both ? both.then(({ tlsEndpoint }) => ({ options: [], tlsEndpoint })) : api.call('consoleAddress'),
      inventory(both ? both.then(({ consoleNames }) => ({ names: consoleNames })) : api.call('consoleNames')).catch(error => {
      if (error.status === 401 || error.updateHold) throw error;
      return { rows: [], unavailable: true };
    })]);
    return { ...address, ...tls };
  }

  function policyProblem(profile, endpoint) {
    if (!endpoint) return 'The console needs a specific private IP and port for its live check. Review the HTTPS listener on the server.';
    if (profile && (profile.environment !== endpoint.environment || (endpoint.allowLoopback && !profile.allowLoopback)))
      return 'The saved console connection does not match the listener’s network policy. Review it in Connections.';
    return '';
  }

  function blocked(data, name) {
    const { tlsEndpoint, dns, profile, rows } = data;
    if (data.unavailable) return 'Certificate status is unavailable. Refresh before changing HTTPS.';
    if (!dns.length) return 'Add a DNS name to the server’s allowed hosts. An IP address cannot select a managed certificate.';
    if (!dns.some(n => n.name === name)) return 'This name is no longer available on the console.';
    if (rows.some(r => r.name === name)) return 'This name already has a place. Review it on the console address page.';
    return policyProblem(profile, tlsEndpoint);
  }

  function bindingStatus({ consumer, binding, next, order }, selected, endpoint) {
    const target = binding.endpoints?.[0];
    const detail = certificateActions.bindingHref(consumer, binding);
    const matchingEndpoint = endpoint && binding.endpoints?.length === 1 && target.host === endpoint.host &&
      target.port === endpoint.port && target.sni === selected.name;
    const ids = { consumer: consumer.id, binding: binding.id };
    let action, note;
    const problem = policyProblem(consumer.profile, endpoint);
    if (problem) {
      note = problem;
    } else if (!matchingEndpoint) {
      note = 'Review the saved check address and the current listener.';
    } else if (consumer.paused) {
      note = 'The console system is paused.';
    } else if (order && order.currentVersion === 0) {
      if (['queued', 'running'].includes(order.latestIssueJob?.state)) note = 'Issuance in progress';
      else if (!order.latestIssueJob && order.actions?.issue?.allowed && !order.source && !order.paused &&
               order.renewalSource !== 'manual' && order.issuerSource && order.issuerSource !== 'manual') {
        action = button('Issue…', { action: 'issue', data: { id: order.id }, tone: 'primary' });
      } else action = linkButton('Review issuance', certificateLink(order.id));
    } else if (!binding.versions.length && !['retry', 'wait', 'recover'].includes(next.kind)) {
      note = 'No valid version is available for this place.';
      action = linkButton('Review renewal', certificateLink(binding.certificateId));
    } else if (next.kind === 'deliver' && !binding.unresolvedImport) {
      if (binding.firstDelivery) note = next.note;
      action = button(next.label.replace(/…?$/, '…'), { action: 'deliver', data: { ...ids, version: next.version }, tone: 'primary' });
    } else if (next.kind === 'retry') {
      action = button(next.label.replace(/…?$/, '…'), { action: 'retry-delivery', data: ids });
    } else {
      action = certificateActions.checkButton(consumer, binding);
      if (next.kind !== 'none') note = next.note;
    }
    const observed = !problem && matchingEndpoint && target?.checkedAt;
    const fresh = observed && model.afterReadBack(target);
    return html`<a href="${certificateLink(binding.certificateId)}">${binding.certificateName}</a>
      ${note && html`<small>${note}</small>`}
      ${observed && !fresh && html`<small>Last check ${when(target.checkedAt)} predates the current configuration.</small>`}
      ${fresh && html`<small>Last check ${when(target.checkedAt)} · ${target.servedFingerprint
        ? target.servedFingerprint === selected.fingerprint && target.fingerprintMatch === true ? 'Fingerprint matches' : 'Review fingerprint'
        : 'No certificate observed'} · ${target.chainResult === 'trusted' ? 'Chain trusted by server' : 'Trust unconfirmed'}
        · ${target.nameMatch === true ? 'Name matches' : 'Name unconfirmed'}
        ${target.servedNotAfter && html` · Served certificate expires ${date(target.servedNotAfter)}`}</small>`}
      <div class="actions">${action}<a href="${detail}">Review place</a></div>`;
  }

  function tlsPanel(data, certificate, consumer) {
    const { dns, rows, tlsEndpoint } = data;
    if (data.unavailable || !dns.length) return panel('Console certificate', html`<p class="notice">${blocked(data)}</p>
      ${data.unavailable && button('Refresh', { action: 'reload-view' })}`);
    return panel('Console certificate', html`<p>Choose an issuer your browsers and MCP clients trust. Connect by DNS name. IP connections and agent certificates stay unchanged.</p>
      ${table(['DNS name', 'Selected for HTTPS', 'Delivery'], dns.map(n => {
        const row = rows.find(r => r.name === n.name);
        const reason = !row && blocked(data, n.name);
        const origin = data.options.find(option => new URL(option).hostname === n.name);
        return [
          html`<strong class="break">${n.name}</strong>
            ${origin && html`<small>MCP <code class="break">${origin}/mcp</code></small>`}`,
          html`${chip(n.certificate === 'none' ? 'warning' : 'neutral', sources[n.certificate] || 'Unknown')}
            ${n.notAfter && html`<small>Expires ${date(n.notAfter)}</small>`}
            ${n.reason && html`<small>${n.reason}</small>`}`,
          row ? bindingStatus(row, n, tlsEndpoint) : reason || html`
            ${n.certificate === 'managed' && html`<small>No direct place. Another selection may cover this name.</small>`}
            ${linkButton('Set up certificate…', choose(n.name, certificate, consumer))}`,
        ];
      }), 'Console certificates by DNS name')}`);
  }

  // Consumers → Add a binding uses the same server-selected listener as Settings.
  // Never substitute a different consumer or turn a browser-supplied host into a probe.
  function selection(data, name, certificates, consumerId) {
    const reason = blocked(data, name);
    if (reason) return { reason };
    const destinations = data.destinations.filter(c => !consumerId || c.id === consumerId);
    if (consumerId && !destinations.length) return { reason: 'The selected console system is unavailable. Review the console address.' };
    return { ...data, name, destinations, consumerId, ...candidates(certificates, name) };
  }

  async function forConsumer(consumer, certificates, certificate, name) {
    const data = await load();
    if (data.unavailable || !data.dns.length) return { reason: blocked(data) };
    const selected = certificates.find(c => c.id === certificate);
    const available = data.dns.filter(n => !data.rows.some(r => r.name === n.name));
    const exact = available.filter(n => name ? n.name === name : selected && exactName(selected, n.name));
    const single = exact.length === 1 ? exact[0] : available.length === 1 ? available[0] : null;
    if (!single) return { panel: tlsPanel(data, certificate, consumer.id) };
    return selection(data, single.name, certificates, consumer.id);
  }

  const manualLink = (name, consumer) => '#certificates/manual/new?' + new URLSearchParams({ for: 'console', name, ...(consumer && { consumer }) });
  V.consoleTLS = { load, choose, manualLink, panel: tlsPanel, covers, similarHost, suggestions, inventoryLink, forConsumer };

  function restriction(c) {
    if (c.archived) return 'This certificate is archived.';
    if (c.registrationOnly) return 'Reserved for SCEP registration. Its private key stays in VERNIMP.';
    if (c.registrationFor?.length) return 'Devices enroll with it, so its private key goes to no system.';
    if (c.source || c.keyDeliveryRestricted) return 'VERNIMP cannot use this private key for console HTTPS.';
    if (c.paused || c.state === 'paused') return 'This certificate is paused.';
    if (c.state === 'revoked') return 'The certificate has been revoked.';
    if (c.state === 'expired') return 'The certificate has expired.';
    return ['valid', 'renewal_due', 'not_issued'].includes(c.state) ? '' : 'Certificate status is unavailable.';
  }
  const exactName = (c, name) => c.names.some(san => san.toLowerCase() === name);
  const matching = (c, name) => covers(c.names, name) && !restriction(c);
  function candidates(certificates, name) {
    const choices = [], excluded = [], similar = [];
    for (const c of certificates) {
      if (covers(c.names, name)) {
        const why = restriction(c);
        if (why) excluded.push({ c, why });
        else choices.push(c);
      } else {
        const san = c.names?.find(value => similarHost(value, name));
        if (san) similar.push({ c, san });
      }
    }
    const rank = c => (exactName(c, name) ? 0 : 2) + (c.currentVersion ? 0 : 1);
    choices.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
    return { choices, excluded, similar };
  }
  const createLink = (name, consumer) => shared() ? '#certificates/new' : '#settings/address/certificate/new?' + new URLSearchParams({ name, ...(consumer && { consumer }) });
  const conflict = () => new api.ApiError('Setup changed. Return to Console address and review the current place before continuing.');

  // A cancelled pairing can leave an empty destination. Reuse it on the next
  // visit. An unanswered write must be reconciled before another is attempted.
  async function prepare(data, name, values, keyFor, active) {
    const { tlsEndpoint, adapter, kind } = data;
    const { environment, allowLoopback, host, port } = tlsEndpoint;
    const selected = data.choices.find(c => c.id === values.certificateId);
    if (!selected || !active()) throw conflict();
    const [fresh, certificate] = await Promise.all([load(), api.call('certificate', { params: { id: selected.id } })]);
    if (blocked(fresh, name) || fresh.adapter.type !== adapter.type || fresh.kind.kind !== kind.kind ||
        JSON.stringify(fresh.tlsEndpoint) !== JSON.stringify(tlsEndpoint) || !matching(certificate, name) ||
        certificate.id !== selected.id || certificate.environment !== selected.environment ||
        certificate.currentVersion !== selected.currentVersion || certificate.caProfileId !== selected.caProfileId ||
        JSON.stringify(certificate.names) !== JSON.stringify(selected.names) ||
        certificate.versions.some(v => v.number === certificate.currentVersion && v.importRestriction)) throw conflict();

    let profile = fresh.profile;
    let consumer = fresh.destinations.find(c => c.id === (values.consumerId || data.createdId));
    if (profile?.id !== data.profile?.id || (!consumer && (values.consumerId || data.createdId || fresh.destinations.length)) ||
        consumer?.paused || !active()) throw conflict();
    if (!profile) {
      const body = { name: adapter.display_name, adapter: adapter.type, environment, allowLoopback };
      profile = await api.call('createConnectionProfile', { body, idempotencyKey: keyFor(body, 'connection') });
      data.profile = profile;
    }
    if (!profile?.id || !active()) throw conflict();
    if (!consumer) {
      const body = { name: adapter.display_name, adapter: adapter.type, connectionProfileId: profile.id, environment };
      const saved = await api.call('createConsumer', { body, idempotencyKey: keyFor(body, 'consumer') });
      if (!saved?.id || !active()) throw conflict();
      consumer = await api.call('consumer', { params: { id: saved.id } });
      if (consumer.connectionProfileId !== profile.id || consumer.adapterType !== adapter.type ||
          consumer.paused || consumer.bindings.length) throw conflict();
      data.createdId = consumer.id;
    }
    if (!active()) throw conflict();
    // With tenants, whoever puts a certificate on the console sees who else has its keys.
    const { destinations } = shared() ? await api.call('certificateWithDestinations', { params: { id: certificate.id } }) : { destinations: [] };
    const others = destinations.filter(d => d.adapterType !== consumer.adapterType).flatMap(d => d.bindings.filter(b => b.certificateId === certificate.id).map(b => ({ id: b.id, name: d.name })));
    if (!active()) throw conflict();
    return certificateActions.pairBinding(certificate, consumer, `HTTPS for ${name} on port ${port}`, {
      certificateId: certificate.id, kind: kind.kind, firstDelivery: values.firstDelivery, params: { [kind.params[0]]: name }, endpoints: [{ host, port, sni: name }],
      ...(others.length && { otherPlaces: others.map(o => o.id) }),
    }, { review: true, elsewhere: [...new Set(others.map(o => o.name))] });
  }

  views['console-certificate'] = {
    section: 'settings', title: 'Console certificate', parent: ['settings/address', 'Console address'], form: true,
    async load({ name, consumer }) {
      const data = await load();
      const reason = blocked(data, name);
      if (reason) return { reason };
      const { certificates } = await api.call('certificates');
      return selection(data, name, certificates, consumer);
    },
    render(data, { name, certificate }) {
      const back = shared() ? html`<a href="${home(data.consumerId)}">Back to the system</a>` : html`<a href="#settings/address">Back to console address</a>`;
      if (data.reason) return html`${back}${title('Console certificate')}<p class="notice">${data.reason}</p>`;
      const { choices, excluded, similar, destinations, tlsEndpoint } = data;
      const exact = choices.some(c => exactName(c, name));
      const missing = certificate && !choices.some(c => c.id === certificate);
      const add = linkButton(exact ? 'New certificate…' : `Create for ${name}…`, createLink(name, data.consumerId), exact ? '' : 'primary');
      const refresh = button('Refresh certificates', { action: 'reload-view' });
      return html`${back}${title(`HTTPS for ${name}`, 'The console, API and MCP share this certificate.', refresh)}
        ${panel('Choose a certificate', html`
          ${missing && html`<p role="alert" class="notice">The requested certificate is unavailable. No replacement has been selected.</p>`}
          ${!exact && similar.length > 0 && html`<div class="notice break" role="status"><strong>Check the DNS name</strong>
            ${similar.map(({ c, san }) => html`<p><a href="${certificateLink(c.id)}"><code>${san}</code></a> does not cover <strong><code>${name}</code></strong>.</p>`)}
            Renaming or renewing the existing certificate keeps its DNS names.</div>`}
          ${excluded.length > 0 && html`<details class="destination" ${!exact && 'open'}><summary>Unavailable certificates covering this name (${excluded.length})</summary>
            ${excluded.map(({ c, why }) => html`<p><a href="${certificateLink(c.id)}">${c.name}</a> · ${why}</p>`)}</details>`}
          ${!exact && html`<p>${choices.length ? 'Only wildcard certificates are available. Choose one below or create a certificate for this name.' :
            'No eligible certificate covers this name. The new certificate form will use the console DNS name.'}</p>`}
          <div class="actions">${add}${!choices.length && html`<a href="#settings/ca">Manage certificate authorities</a>`}</div>
          ${!choices.length ? ''
            : destinations.length && destinations.every(c => c.paused) ? html`<p class="notice">The system of the console is paused. Resume it under <a href="#consumers">Systems</a> first.</p>`
              : html`<div id="console-tls-form"></div>`}
          <p class="hint break">VERNIMP checks ${name} on ${tlsEndpoint.host.includes(':') ? '[' + tlsEndpoint.host + ']' : tlsEndpoint.host}:${tlsEndpoint.port} after delivery. Clients must trust the issuer.</p>
          ${!shared() && html`<details><summary>Does your issuer need a manual request?</summary>
            <p><a href="${manualLink(name, data.consumerId)}">Create a manual CSR</a> for <strong class="break">${name}</strong>. Return here after uploading the signed certificate and its chain. You’ll need to repeat the signing step for each renewal.</p>
          </details>`}`,
          { actions: environment(tlsEndpoint.environment) })}`;
    },
    bind(root, data, { name, certificate }) {
      const host = $('#console-tls-form', root);
      if (!host) return;
      const token = V.current.token;
      const active = () => token === V.current.token && !V.app.expired && admin();
      const { choices, destinations, tlsEndpoint } = data;
      const available = destinations.filter(c => !c.paused);
      const exact = choices.filter(c => exactName(c, name) && c.environment === tlsEndpoint.environment);
      const initial = certificate ? choices.find(c => c.id === certificate) : exact.length === 1 ? exact[0] : null;
      V.forms.mount(host, {
        id: 'console-tls', labelledBy: 'console-tls-label', submit: available.length ? 'Review place…' : 'Set up and review place…',
        cancel: { href: home(data.consumerId) },
        intro: html`<p id="console-tls-label">${available.length ? 'Review the certificate and destination.' :
          `This saves the console ${data.profile ? 'system' : 'connection and system'}. If you cancel the place review, you can reuse them later.`}</p>`,
        fields: [
          { name: 'certificateId', label: 'Certificate', type: 'select', required: true, value: initial?.id || '',
            options: choices.map(c => ({ value: c.id,
              label: [c.name, exactName(c, name) ? 'Exact name' : 'Wildcard', c.environment, !c.currentVersion && 'Not issued'].filter(Boolean).join(' · ') })) },
          ...(available.length > 1 ? [{ name: 'consumerId', label: 'Console system', type: 'select', required: true,
            value: '', options: available.map(c => ({ value: c.id, label: c.name })) }] : []),
          certificateActions.firstDeliveryField(),
        ],
        redrawOn: ['certificateId'],
        summary(v) {
          const c = choices.find(c => c.id === v.certificateId);
          const others = data.dns.filter(n => n.name !== name && covers(c?.names, n.name));
          return html`<p role="status" id="console-destination"></p>${c && html`<p class="break"><strong>${c.caProfile}</strong> · ${environment(c.environment)} · ${c.currentVersion ? `Version ${c.currentVersion}` : 'Not issued'}
            <br>${c.names.join(', ')}${c.notAfter && html` · Expires ${date(c.notAfter)}`}</p>
            ${!exactName(c, name) && html`<p>This wildcard covers ${name} and other hosts in the same domain.</p>`}
            ${others.length > 0 && html`<p class="notice break">Other console names can use this certificate as a fallback. Check ${others.map(n => n.name).join(', ')}.</p>`}
            ${tlsEndpoint.environment === 'production' && c.environment !== 'production' && html`<p class="notice">This certificate comes from ${c.environment}. Check client trust before using it on a production console.</p>`}
            <p>${c.currentVersion ? 'Delivery reuses this certificate without ordering another one.' :
              'After pairing, complete issuance before the console can serve this certificate.'}
              HTTPS changes only on delivery. The key stays on this server.</p>`}`;
        },
        async onSubmit(values, { keyFor }) {
          try {
            return await prepare(data, name, available.length === 1 ? { ...values, consumerId: available[0].id } : values, keyFor, active);
          } finally {
            if (!available.length && active() && data.profile)
              $('#console-destination', host).textContent = data.createdId ? 'Console system saved. You can review this place again.' : 'Connection saved. Return to Console address to check for other saved changes.';
          }
        },
        onSuccess() {
          if (!active()) return;
          toast('Place saved. Review issuance or delivery for this name.');
          location.hash = home(data.consumerId);
        },
      });
    },
  };

  // Reuse every issuer's normal form, validation and DNS plan. Only names
  // returned by this server can prefill it. Creating a definition never issues.
  const create = views['certificate-new'];
  views['console-certificate-new'] = {
    ...create, title: 'New console certificate', base: ({ name, consumer }) => choose(name, '', consumer), opener: ({ name, consumer }) => createLink(name, consumer),
    description: 'Choose a certificate authority. You will review the place before issuance.',
    load: (route, data) => data.reason ? { reason: data.reason } : create.load(route),
    unavailable: (data, route) => data.reason || create.unavailable(data, route),
    bind: (root, data, route, options) => create.bind(root, data, route, { ...options, consoleName: route.name }),
    destination: (result, route) => choose(route.name, result.id, route.consumer),
  };
})();
