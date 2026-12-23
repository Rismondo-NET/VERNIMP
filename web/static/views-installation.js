// A tenant installation as a whole: who receives its alerts, what was sent, how old the last backup copy may become,
// and what the first tenant shares with it: names that a CA checks on this server, and the certificates of the console. Only platform administrators open this page; their role in
// the current tenant does not matter.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, button, chip, empty, panel, table, fit, title, when, date, toast, closeModal } = ui;
  const days = (n) => `${n} ${n === 1 ? 'day' : 'days'}`;
  // Dialogs name the tenant in their title. These change nothing in it.
  const about = (heading) => html`${heading} <span data-installation>· Installation</span>`;
  const act = (label, action, id, tone) => button(label, { action, data: { id }, tone });

  /** One sentence about the last copy, for the overview card. */
  const copyText = ({ lastCopyAt, convertedAt }) => lastCopyAt ? html`Last backup copy ${when(lastCopyAt)}.`
    : convertedAt ? html`No backup copy since the conversion on ${date(convertedAt)}.` : 'No backup copy is recorded.';
  V.installation = { copyText };

  // Names that a CA checks on this server. A domain covers every name below it.
  const NAME_STATES = { waiting: ['warning', 'Waiting'], allowed: ['success', 'Allowed'], refused: ['neutral', 'Refused'] };
  const nameOrder = (n) => n.state === 'waiting' ? 0 : n.subdomains ? 1 : n.state === 'allowed' ? 2 : 3;
  const inOrder = (a, b) => nameOrder(a) - nameOrder(b) || a.name.localeCompare(b.name);
  const below = (name, domain) => name === domain || name.endsWith(`.${domain}`);
  const listed = (names) => new Intl.ListFormat('en-GB').format(names);
  const tenantOf = (names, id) => names.tenants.find((t) => t.id === id)?.name || id;
  const entryName = (n) => n.subdomains ? `${n.name} and all names below it` : n.name;
  /** Who else has the name, as far as the server knows. */
  const claimText = (n) => {
    const others = n.claims.filter((c) => c.id !== 'console').map((c) => c.tenant);
    return [n.claims.some((c) => c.id === 'console') && 'This is a name of the console.',
      others.length > 0 && `${listed(others)} ${others.length > 1 ? 'have' : 'has'} a permission for ${n.subdomains ? 'a part of it' : 'it'}.`].filter(Boolean).join(' ');
  };
  const nameAction = (label, n, decision) => button(html`${label}<span class="visually-hidden"> ${entryName(n)}</span>`,
    { action: 'decide-shared-name', data: { tenant: n.tenant, name: n.name, subdomains: String(n.subdomains), decision } });
  const nameActions = (n) => V.ui.rowActions(`name-actions-${n.tenant}-${n.name.replaceAll('.', '-')}-${n.subdomains ? 'all' : 'one'}`, entryName(n), n.state !== 'allowed' && nameAction('Allow…', n, 'allow'),
    [n.state === 'waiting' && nameAction('Refuse…', n, 'refuse'), n.state === 'allowed' && nameAction('Remove…', n, 'remove')]);
  const nameTable = (names, rows, caption) => table(['Name', fit('State'), fit('Decided'), ''], [...rows].sort(inOrder).map((n) => [
    html`<span class="break">${n.name}</span>${n.subdomains && html`<small>and all names below it</small>`}${n.tenant !== names.tenant && html`<small>Kept for ${tenantOf(names, n.tenant)}</small>`}${claimText(n) && html`<small>${claimText(n)}</small>`}`,
    chip(...NAME_STATES[n.state]), n.state === 'waiting' ? html`Asked ${when(n.changedAt)}` : html`${n.decidedBy}<small>${when(n.changedAt)}</small>`, nameActions(n)]), caption);
  function namesPanel(names) {
    const old = names.listenerNames.filter((n) => n.takenOver && n.state === 'allowed');
    const rows = names.listenerNames.filter((n) => !old.includes(n));
    if (!names.listenerNames.length) return '';
    return panel('Names checked on this server', html`<p class="panel-note">With HTTP-01 and TLS-ALPN-01 a CA checks a name on this server, which all tenants share. Allow each name, or a domain once for all names below it. A DNS provider needs no permission.</p>
      ${rows.length > 0 && nameTable(names, rows, 'Names and domains, waiting names first')}
      ${old.length > 0 && html`<details class="form-advanced panel-fold"><summary>In use before the update (${old.length})</summary>${nameTable(names, old, 'Names that were in use before the update')}</details>`}`,
    { flush: true, actions: act('Allow a domain…', 'allow-shared-domain', '') });
  }

  const placeAction = (label, p, action) => button(html`${label}<span class="visually-hidden"> ${p.name}</span>`, { action, data: { id: p.bindingId } });
  const places = (c) => c.places.length ? html`<ul class="place-list">${c.places.map((p) => html`<li><span class="break">${p.name}</span>${p.takenOver && chip('warning', 'Check')}
      <span class="row-actions">${p.takenOver && placeAction('Keep', p, 'keep-console-place')}${placeAction('Remove permit…', p, 'remove-console-place')}</span></li>`)}</ul>` : 'No other system';
  const certificatesPanel = (names) => names.consoleCertificates.length > 0 && panel('Console certificates', html`<p class="panel-note">These certificates belong to ${tenantOf(names, names.tenant)}. Only a platform administrator can change or deliver them. They renew automatically, also after the account that permitted them is removed.${names.consoleCertificates.some((c) => c.places.some((p) => p.takenOver)) && ' Systems marked Check received the certificate before the update. Keep or remove each permit.'}</p>
      ${table(['Console name', 'Certificate', 'Also delivered to', fit('Permitted by')], names.consoleCertificates.map((c) => [
        html`<span class="break">${c.name}</span>`, c.certificate, places(c), html`${c.permittedBy}<small>${when(c.permittedAt)}</small>`]), 'Certificates that the console uses')}`, { flush: true });

  V.views['settings-installation'] = {
    section: 'settings', title: 'Installation alerts',
    async load() {
      const [{ kinds }, { channels }, { messages }, backup, names] = await Promise.all(
        ['installationChannelKinds', 'installationChannels', 'installationMessages', 'installationBackup', 'sharedNames'].map((name) => api.call(name)));
      return { kinds, channels, messages, backup, names };
    },
    render({ kinds, channels, messages, backup, names }) {
      if (!ui.canManageTenants()) return '';
      const { state, failed } = V.notificationPieces;
      const description = 'Disk space, sign-in and console certificates, closed tenants, refused devices, names that wait for permission, systems with the certificate of the console and the age of the backup. Only platform administrators see this page, in every tenant.';
      const heading = ['scoped', 'requester'].includes(ui.role()) ? title('Installation alerts', description) : V.settingsTitle('installation', description);
      const ordered = [...messages].sort((a, b) => Number(failed(b)) - Number(failed(a)) || Date.parse(b.created_at) - Date.parse(a.created_at));
      const events = { failure: 'Failure', warning: 'Warning', resolved: 'Resolved', test: 'Test' };
      return html`${heading}
        ${panel('Channels', channels.length ? html`<ul class="worklist">${channels.map((c) => {
          const latest = messages.find((m) => m.channel_id === c.id && (m.state === 'sent' || failed(m)));
          return html`<li class="worklist-row" id="channel-${c.id}">${c.private_addresses_unusable ? chip('warning', 'Edit needed') : latest ? state(latest.state, latest.result) : chip('neutral', 'Not tested')}
            <div class="worklist-body"><div class="worklist-title">${c.name}</div>
              <p>${kinds.find((k) => k.id === c.kind)?.name || c.kind}. Receives every installation alert when it opens and when it closes.</p>
              ${latest?.result?.cause && html`<p>${latest.result.cause.summary}</p>`}</div>
            <div class="worklist-wait" aria-hidden="true"></div>
            <div class="worklist-buttons">${act('Send a test message', 'test-installation-channel', c.id)} ${act('Edit…', 'edit-installation-channel', c.id)} ${act('Delete…', 'delete-installation-channel', c.id)}</div></li>`;
        })}</ul>` : empty('No channels yet', 'Alerts about the installation appear only in this console. Add a channel so that they reach someone. Channels of a tenant do not receive them.'),
        { flush: true, actions: act('Add a channel…', 'edit-installation-channel', '', 'primary') })}
        ${namesPanel(names)}
        ${certificatesPanel(names)}
        ${panel('Backup copies', html`<dl class="definition">
            <div><dt>Last copy</dt><dd>${backup.lastCopyAt ? when(backup.lastCopyAt) : backup.convertedAt ? html`None since the conversion on ${date(backup.convertedAt)}` : 'None recorded'}</dd></div>
            <div><dt>Alert</dt><dd>${backup.maxAgeDays ? `After ${days(backup.maxAgeDays)} without a copy` : 'Off'}</dd></div>
          </dl>
          <p class="panel-note">A backup counts when it is complete and checked. The alert does not see whether it still exists, or snapshots of the server. <a href="#settings/backup">Back up now</a></p>`,
        { actions: act('Change alert limit…', 'edit-installation-backup', '') })}
        ${panel('Recent messages', ordered.length ? table([fit('Time'), fit('Channel'), 'Event', 'Outcome', fit('Attempts')],
          ordered.map((m) => [when(m.created_at), m.channel_name, events[m.event] || m.event, html`${state(m.state, m.result)}${m.result?.cause && html`<small>${m.result.cause.summary}</small>`}`, m.attempts]),
          'Recent messages about the installation, failures first') : empty('No messages sent yet', 'Alerts that were already open when you added the first channel are not sent afterwards.'))}`;
    },
  };

  const shown = () => V.current?.name === 'settings-installation' ? V.current.data : null;
  const channelOf = (el) => shown()?.channels.find((c) => c.id === el.dataset.id);
  /** The page, and the bell: a changed limit can open or close an alert at once. */
  const reload = () => { V.app.reload(); V.app.refreshAlerts?.(); };
  const calls = { create: 'createInstallationChannel', update: 'updateInstallationChannel' };

  V.actions.register('edit-installation-channel', (el) => {
    const data = shown();
    const current = channelOf(el);
    if (!data || !ui.canManageTenants() || (el.dataset.id && !current)) return;
    const { channelForm, editForm } = V.notificationPieces;
    const spec = channelForm(data.kinds, current, { calls, onSaved: () => { closeModal(); toast('Channel saved. Send a test message to check it.'); reload(); } });
    if (spec) editForm(about(current ? `Edit ${current.name}` : 'Add a channel'), spec);
  });
  V.actions.register('test-installation-channel', (el) => {
    const channel = channelOf(el);
    if (channel) V.notificationPieces.testDialog(channel, 'testInstallationChannel', reload, about('Send a test message'));
  });
  V.actions.register('delete-installation-channel', (el) => {
    const channel = channelOf(el);
    if (!channel) return;
    const last = shown().channels.length === 1;
    V.approvals.perform({
      heading: about(`Delete ${channel.name}`), body: html`<p>Queued messages for this channel stop. A message already in flight may still arrive.${last && ' Without a channel, alerts about the installation appear only in this console.'}</p>`,
      confirm: 'Delete', tone: 'danger', hasKey: false, request: () => ['deleteInstallationChannel', { params: { id: channel.id } }],
      done: 'Deleted.', after: reload,
    });
  });
  const decide = (body) => ['decideSharedName', { body }];
  /** What everybody with a permission learns in the dialog that gives it. */
  const allowNote = (names, tenant) => tenant === names.tenant
    ? `${tenantOf(names, tenant)} can then get certificates from a public CA for names that this permission covers.`
    : `Only ${tenantOf(names, names.tenant)} uses this check. The permission keeps the domain for ${tenantOf(names, tenant)}: names below it wait for everybody else.`;
  /** Allows a domain. Another tenant with a permission for a part of it is named before anything is sent. */
  function allowDomain(names, tenant, typed) {
    const domain = typed.trim().toLowerCase().replace(/\.$/, '');
    const claims = [...new Set(names.listenerNames.filter((n) => n.tenant !== tenant && n.state === 'allowed'
      && (n.name === domain || (n.subdomains && below(domain, n.name)) || below(n.name, domain))).map((n) => n.tenant))];
    const state = names.listenerNames.find((n) => n.tenant === tenant && n.subdomains && n.name === domain)?.state || '';
    const body = { tenant, name: domain, subdomains: true, state, claims: claims.map((id) => `tenant:${id}`), decision: 'allow' };
    if (!claims.length) return api.call(...decide(body));
    const others = listed(claims.map((id) => tenantOf(names, id)));
    V.approvals.perform({
      heading: about(`Allow ${domain}`),
      body: html`<p class="notice"><strong>${others} ${claims.length > 1 ? 'have' : 'has'} a permission for this domain or a part of it.</strong> Names that belong to both wait until you decide about each one.</p><p>${allowNote(names, tenant)}</p>`,
      confirm: 'Allow anyway', hasKey: false, request: () => decide(body), done: 'Domain allowed.', after: reload,
    });
    return V.forms.CANCELLED;
  }
  const domainField = (extra) => ({ name: 'domain', label: 'Domain', type: 'text', required: true, ...extra,
    hint: 'All names below it are allowed too. Names of the console, and names that another tenant has a permission for, still wait.' });
  const saved = (message) => { closeModal(); toast(message); reload(); };

  V.actions.register('allow-shared-domain', () => {
    const names = shown()?.names;
    if (!names || !ui.canManageTenants()) return;
    V.notificationPieces.editForm(about('Allow a domain'), {
      id: 'shared-domain-form', submit: 'Allow', redrawOn: ['tenant'],
      fields: (v) => [
        { name: 'tenant', label: 'Tenant', type: 'select', required: true, value: names.tenant, options: names.tenants.map((t) => ({ value: t.id, label: t.name })), hint: allowNote(names, v.tenant || names.tenant) },
        domainField({ placeholder: 'example.com' })],
      onSubmit: (v) => allowDomain(names, v.tenant, v.domain),
      onSuccess: () => saved('Domain allowed.'),
    });
  });
  V.actions.register('decide-shared-name', (el) => {
    const names = shown()?.names;
    const { decision } = el.dataset;
    const row = names?.listenerNames.find((n) => n.tenant === el.dataset.tenant && n.name === el.dataset.name && String(n.subdomains) === el.dataset.subdomains);
    if (!row || !ui.canManageTenants()) return;
    const body = { tenant: row.tenant, name: row.name, subdomains: row.subdomains, state: row.state, claims: row.claims.map((c) => c.id), decision };
    const verb = { allow: 'Allow', refuse: 'Refuse', remove: 'Remove' }[decision];
    const done = decision === 'allow' ? 'Allowed. Waiting certificates continue within a minute.' : decision === 'refuse' ? 'Refused.' : 'Permission removed.';
    if (decision === 'allow' && row.domain && !row.claims.length) {
      V.notificationPieces.editForm(about(`Allow ${row.name}`), {
        id: 'shared-name-form', submit: 'Allow', redrawOn: ['scope'], intro: html`<p>${allowNote(names, row.tenant)}</p>`,
        fields: (v) => [
          { name: 'scope', label: 'Applies to', type: 'radio', required: true, flag: false, value: 'domain', options: [{ value: 'domain', label: 'A domain and all names below it' }, { value: 'name', label: `Only ${row.name}` }] },
          ...(v.scope === 'name' ? [] : [domainField({ value: row.domain, validate: (d) => below(row.name, d.trim().toLowerCase().replace(/\.$/, '')) ? '' : `${row.name} is not below this domain.` })])],
        onSubmit: (v) => v.scope === 'name' ? api.call(...decide(body)) : allowDomain(names, row.tenant, v.domain),
        onSuccess: () => saved(done),
      });
      return;
    }
    const tenant = tenantOf(names, row.tenant);
    const text = {
      allow: html`${row.claims.some((c) => c.id === 'console') && html`<p>With a certificate for it, ${tenant} could pose as this console to the people of every tenant.</p>`}<p>${allowNote(names, row.tenant)}</p>`,
      refuse: html`<p>Certificates that wait for this name fail. ${tenant} can use a DNS provider instead.</p>`,
      remove: html`<p>${row.subdomains ? 'Names below it wait' : 'The name waits'} for a new decision at the next renewal. Installed certificates stay valid until they expire.</p>`,
    }[decision];
    V.approvals.perform({
      heading: about(`${verb} ${row.name}`),
      body: html`${claimText(row) && html`<p class="notice"><strong>${claimText(row)}</strong></p>`}${row.subdomains && html`<p>This is the permission for ${row.name} and all names below it.</p>`}${text}`,
      confirm: verb, tone: decision === 'allow' ? undefined : 'danger', hasKey: false,
      request: () => decide(body), done, after: reload,
    });
  });
  const placeOf = (el) => shown()?.names.consoleCertificates.flatMap((c) => c.places).find((p) => p.bindingId === el.dataset.id);
  V.actions.register('keep-console-place', async (el) => {
    const place = placeOf(el);
    if (!place || !ui.canManageTenants()) return;
    await api.call('decideConsolePlace', { params: { id: place.bindingId }, body: { keep: true } });
    toast(`${place.name} keeps its permit.`);
    reload();
  });
  V.actions.register('remove-console-place', (el) => {
    const place = placeOf(el);
    if (!place || !ui.canManageTenants()) return;
    V.approvals.perform({
      heading: about(`Remove the permit of ${place.name}`),
      body: html`<p>${place.name} receives no new certificate or key of the console. It keeps the current one until that expires.</p><p>To deliver to it again, remove its binding and pair it again.</p>`,
      confirm: 'Remove permit', tone: 'danger', hasKey: false,
      request: () => ['decideConsolePlace', { params: { id: place.bindingId }, body: { keep: false } }], done: 'Permit removed.', after: reload,
    });
  });
  V.actions.register('edit-installation-backup', () => {
    const data = shown();
    if (!data || !ui.canManageTenants()) return;
    V.notificationPieces.editForm(about('Change alert limit'), {
      id: 'installation-backup-form', submit: 'Save limit',
      fields: () => [{ name: 'maxAgeDays', label: 'Days without a copy', type: 'number', required: true, min: 0, max: 3650, value: data.backup.maxAgeDays,
        hint: 'Enter 0 to turn the alert off, for example when the whole server is backed up another way.' }],
      onSubmit: (v) => api.call('setInstallationBackup', { body: { maxAgeDays: Number(v.maxAgeDays) } }),
      onSuccess: ({ maxAgeDays }) => { closeModal(); toast(maxAgeDays ? `The alert opens after ${days(maxAgeDays)} without a copy.` : 'The alert is off.'); reload(); },
    });
  });
})();
