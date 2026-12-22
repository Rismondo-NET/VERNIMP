// The alerts of a tenant installation as a whole: who receives them, what was sent, and how old the last backup copy
// may become. Only platform administrators open this page; their role in the current tenant does not matter.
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
  V.installation = {
    copyText,
    /** What the overview shows. An unreadable part is null, so the card can say so. */
    async summary() {
      const read = (name) => api.call(name).catch(() => null);
      const [channels, backup] = await Promise.all([read('installationChannels'), read('installationBackup')]);
      return { channels: channels?.channels, backup };
    },
  };

  V.views['settings-installation'] = {
    section: 'settings', title: 'Installation alerts',
    async load() {
      const [{ kinds }, { channels }, { messages }, backup] = await Promise.all(
        ['installationChannelKinds', 'installationChannels', 'installationMessages', 'installationBackup'].map((name) => api.call(name)));
      return { kinds, channels, messages, backup };
    },
    render({ kinds, channels, messages, backup }) {
      if (!ui.canManageTenants()) return '';
      const { state, failed } = V.notificationPieces;
      const description = 'Disk space, sign-in and console certificates, closed tenants, refused devices and the age of the backup. Only platform administrators see these alerts, in every tenant.';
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
        ${panel('Backup copies', html`<dl class="definition">
            <div><dt>Last copy</dt><dd>${backup.lastCopyAt ? when(backup.lastCopyAt) : backup.convertedAt ? html`None since the conversion on ${date(backup.convertedAt)}` : 'None recorded'}</dd></div>
            <div><dt>Alert</dt><dd>${backup.maxAgeDays ? `After ${days(backup.maxAgeDays)} without a copy` : 'Off'}</dd></div>
          </dl>
          <p class="panel-note">A copy counts when <code>vernimpd tenant-export-stop</code> has written and checked it. The service reads its date at the next start. It does not check whether the copy still exists, and it does not see snapshots of the server.</p>`,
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
