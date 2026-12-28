// Notifications: settings are catalogue-driven; neither secrets nor message bodies are read back.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, $, button, chip, empty, panel, table, fit, when, may, roleReason, openModal, closeModal, toast } = ui;
  const read = (name) => api.call(name);
  const events = { failure: 'Failures', warning: 'Warnings', approval_due: 'Approvals needed', resolved: 'Resolved alerts', success: 'Successes', summary: 'Summary', request_submitted: 'New certificate requests', request_updated: 'Certificate request updates' };
  // A message can also be one of these. The server searches by the same words (internal/notify/listing.go).
  const messageEvents = { ...events, test: 'Test', expiry_digest: 'Expiry digest', customer_report: 'Customer report' };
  const messageEvent = (m) => m.event_id?.startsWith('reminder:') ? 'Open error reminder' : messageEvents[m.event] || m.event;
  const states = { pending: ['neutral', 'Queued'], sending: ['info', 'Sending'], retrying: ['warning', 'Will retry'], unknown: ['warning', 'Outcome unknown'], sent: ['success', 'Accepted'], parked: ['error', 'Stopped'], cancelled: ['neutral', 'Cancelled'] };
  const state = (s, result) => chip(...(s === 'sent' && result?.steps?.some((step) => step.name === 'written')
    ? ['success', 'Written'] : states[s] || ['neutral', s]));
  const failed = (m) => ['retrying', 'unknown', 'parked'].includes(m.state);
  const ask = (label, action, id, tone) => button(label, { action, data: { id }, tone, allowed: may('manage'), reason: roleReason('manage') });
  const weekdays = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  const schedule = (s) => s ? `${s.frequency === 'daily' ? 'daily' : s.frequency === 'weekly' ? `each ${weekdays[s.weekday ?? 0]}` : `on day ${s.day} of each month`} at ${String(s.hour).padStart(2, '0')}:00 ${s.time_zone}` : '';
  // "Summary" is how the rule is delivered, not something to list next to the events it collects.
  const ruleLine = (r, teams) => {
    const scope = [r.team_id && (teams.find((team) => team.id === r.team_id)?.name || 'Selected team'),
      ui.ENVIRONMENTS[r.environment], r.certificate_ids?.length && 'Selected certificates', r.installation_wide && 'VERNIMP and shared systems',
      r.reminder_hours && `Open errors every ${r.reminder_hours} ${r.reminder_hours === 1 ? 'hour' : 'hours'}`].filter(Boolean);
    const suffix = scope.length ? ` · ${scope.join(' · ')}` : '';
    if (r.events.includes('expiry_digest')) return `${r.expiry_days || 30}-day expiry digest ${schedule(r.schedule)}${suffix}`;
    const listed = (r.events || []).filter((e) => !(e === 'summary' && r.delivery !== 'immediately')).map((e) => events[e] || e);
    const what = listed.length ? `${listed.join(', ')} in the summary` : 'The summary';
    return `${r.delivery === 'immediately' ? `${listed.join(', ')} at once` : `${what} ${schedule(r.schedule)}`}${suffix}`;
  };
  // A backup or sign-in failure has no team, environment or certificate. Only these rules send it.
  const sendsInstallation = (r) => r.channel_ids.length && r.events.includes('failure') && (r.installation_wide || !(r.team_id || r.environment || r.certificate_ids?.length));
  // What a test message went through, in the order the sender does it.
  const STEP_WORDS = { resolved: 'Found the address', connected: 'Connected', tls: 'Transport security', authenticated: 'Sign-in or signature', accepted: 'Receiver accepted the message', written: 'Wrote the syslog frame' };
  const STEP_STATES = { ok: 'worked', failed: 'failed', signed: 'signed with the shared secret', supplied: 'credentials supplied', unknown: 'outcome unknown', not_required: 'not needed', not_encrypted: 'plain TCP' };
  const choiceLabels = { tls: 'TLS (encrypted)', tcp: 'TCP (not encrypted)', rfc5424: 'RFC 5424', cef: 'CEF (ArcSight)', starttls: 'STARTTLS', implicit: 'TLS from the start' };

  const steps = (r) => html`<ul class="plain spaced">${r.steps.map((s) => html`<li>${STEP_WORDS[s.name] || s.name.replace(/_/g, ' ')}: ${STEP_STATES[s.state] || s.state.replace(/_/g, ' ')}</li>`)}</ul>`;
  V.notificationResult = { state, steps };

  async function channelActivity() {
    try {
      return await api.call('notificationOutbox', { query: { activity: true } });
    } catch {
      return null;
    }
  }
  async function load() {
    const reads = ['notificationKinds', 'notificationChannels', 'notificationRules', 'certificates'];
    if (may('manage') && !api.isSample()) reads.push('teams');
    // History and the controls for a channel remain useful if the activity read fails.
    const [activity, history, ...data] = await Promise.all([
      api.isSample() ? read('notificationOutbox') : channelActivity(),
      api.isSample() ? null : V.tables.readPages('message', messageSpec(), (query) => api.call('notificationOutbox', { query }), 'messages'),
      ...reads.map(read),
    ]);
    return Object.assign({}, ...data, { history, messages: activity?.messages || [], unavailable: !activity });
  }
  const attention = (m) => ['sent', 'cancelled', 'pending', 'sending', 'retrying', 'unknown', 'parked'].indexOf(m.state);
  function messageSpec({ history, channels = [] } = {}) {
    return {
      caption: 'Notification messages', noun: 'messages', placeholder: 'Search channel, event or cause', sort: '-state',
      search: (m) => [m.channel_name, messageEvent(m), states[m.state]?.[1], m.result?.cause?.summary], ids: (m) => [m.id],
      filters: [
        { id: 'state', label: 'Filter by outcome', all: 'All outcomes', value: (m) => m.state, options: Object.entries(states).map(([key, [, label]]) => [key, label]) },
        { id: 'channel', label: 'Filter by channel', all: 'All channels', value: (m) => m.channel_id, options: channels.map((c) => [c.id, c.name]), words: () => 'Deleted channel' },
      ],
      period: { label: 'Created', value: (m) => m.created_at },
      columns: [
        { id: 'created', label: 'Time', fit: true, type: 'date', value: (m) => m.created_at, cell: (m) => when(m.created_at) },
        { id: 'channel', label: 'Channel', fit: true, value: (m) => m.channel_name, cell: (m) => m.channel_name },
        { id: 'event', label: 'Event', value: messageEvent, cell: messageEvent },
        { id: 'state', label: 'Outcome', locked: true, type: 'severity', value: attention, cell: (m) => html`${state(m.state, m.result)}${m.result?.cause && html`<small>${m.result.cause.summary}</small>`}` },
        { id: 'attempts', label: 'Attempts', fit: true, type: 'number', first: 'desc', value: (m) => m.attempts, cell: (m) => m.attempts },
        V.tables.time('updated', 'Last change', (m) => m.updated_at),
      ],
      remote: history ? { total: history.total, all: history.all, load, spec: (next) => [next.history.messages, messageSpec(next)] } : undefined,
    };
  }
  V.views['settings-notifications'] = {
    section: 'settings', title: 'Notifications', load,
    render({ kinds, channels, rules, messages, history, unavailable, teams = [] }, { id, embedded, rest } = {}) {
      const linked = !embedded && channels.some((c) => c.id === id);
      const recorded = history ? history.messages : messages;
      const names = new Map(channels.map((c) => [c.id, c.name]));
      const byChannel = new Map();
      for (const m of messages) {
        if (m.state === 'cancelled' || (embedded && m.event !== 'test')) continue;
        const activity = byChannel.get(m.channel_id) || {};
        if (m.state === 'pending' || m.state === 'sending') activity.queue ||= m;
        else activity.latest ||= m;
        if (m.next_at && failed(m) && (!activity.retry || Date.parse(m.next_at) < Date.parse(activity.retry))) activity.retry = m.next_at;
        byChannel.set(m.channel_id, activity);
      }
      return html`${!embedded && V.settingsTitle('notifications', 'Tell VERNIMP who to reach when work stops or needs approval.')}
        ${!embedded && html`<p class="notice">For full links in messages, ${may('manage') && !api.isSample() && V.ui.settingOpen('server') ? html`<a href="#settings/server/console?setting=public_url">set the server address</a>` : `ask ${V.ui.inTenant() ? 'the server administrator' : 'an administrator'} to set the server address`}. Without it, messages contain relative links.</p>`}
        ${rules.length > 0 && !rules.some(sendsInstallation) && html`<p class="notice">${V.ui.inTenant() ? 'No rule sends failures that belong to no certificate, such as a failed discovery scan or notification channel.' : 'No rule sends failures of VERNIMP itself, such as a failed backup, update or audit check.'} Edit a rule, select “Failures” and turn on “Also send alerts about VERNIMP and shared systems”, or add a rule for failures without filters.</p>`}
        ${panel('Channels', channels.length ? html`<ul class="worklist">${[...channels].sort((a, b) => Number(b.id === id) - Number(a.id === id)).map((c) => {
          const { latest, queue, retry } = byChannel.get(c.id) || {};
          const routes = rules.filter((r) => r.channel_ids.includes(c.id));
          const status = latest ? state(latest.state, latest.result) : chip('neutral', unavailable ? 'Result unavailable' : embedded ? 'Not tested' : 'No recent result');
          const testFirst = embedded ? c === channels[0] && latest?.state !== 'sent' : linked && c.id === id;
          return html`<li class="worklist-row" id="channel-${c.id}">${status}
            <div class="worklist-body"><div class="worklist-title">${c.name}</div><p>${kinds.find((k) => k.id === c.kind)?.name || `Channel type “${c.kind}”, which this server does not list`}.</p>
              <p>${routes.length ? `${routes.map((r) => ruleLine(r, teams)).join('; ')}.` : 'No rules send to this channel.'}</p>
              ${latest?.result?.cause && V.causes.block(latest.result.cause, { step: false, key: latest.id })}
              ${queue && html`<p>${state(queue.state)} ${messageEvent(queue)}</p>`}
              ${retry && html`<p>Next attempt: ${when(retry)}.</p>`}
              ${testFirst && !may('manage') && html`<p>Ask an administrator to check this channel and send a test message.</p>`}</div>
            <div class="worklist-buttons">${ask('Send a test message', 'test-notification', c.id, testFirst ? 'primary' : '')}${V.ui.rowMore(`channel-actions-${c.id}`, c.name, html`${ask('Edit…', 'edit-notification', c.id)}${ask('Delete…', 'delete-notification', c.id)}`)}</div></li>`;
        })}</ul>${rest}` : empty('No channels yet', 'Add a channel and send it a test before relying on it.'), { actions: !embedded && html`${may('manage') && kinds.some((kind) => kind.id === 'teams') &&
            html`<button type="button" data-action="edit-notification" data-channel-kind="teams">Connect Microsoft Teams…</button>`}
            ${ask('Add a channel…', 'edit-notification', '', linked ? '' : 'primary')}` })}
        ${panel('Rules', rules.length ? table(['Rule', 'When and what', 'Channels', ''], rules.map((r) => [r.name, ruleLine(r, teams), r.channel_ids.map((id) => names.get(id) || id).join(', ') || 'None', V.ui.rowActions(`rule-actions-${r.id}`, r.name, '', [ask('Edit…', 'edit-notification-rule', r.id), ask('Delete…', 'delete-notification-rule', r.id)])]), 'Notification rules') : empty('No rules yet', 'The first channel gets rules for failures, approval reminders and a weekly summary.'), { actions: channels.length ? ask('Add a rule…', 'edit-notification-rule', '', embedded || linked ? '' : 'primary') : '' })}
        ${!embedded && panel('Recent messages', (history ? history.all : messages.length) ? V.tables.list('message', recorded, messageSpec({ history, channels })) : empty('No messages sent yet', html`Test messages and messages sent by rules appear here. Certificate deliveries to systems are listed under <a href="#deployments">Deliveries</a>.`))}`;
    },
    bindChannel(host, { kinds }, { labelledBy, onSaved, brief, taken }) {
      const spec = channelForm(kinds, null, { labelledBy, onSaved });
      if (!spec || !brief) return spec && V.forms.mount(host, spec);
      // The kind already names a first channel. Roots are for private servers only.
      const nameOf = (id) => (kinds.find((k) => k.id === id) || kinds[0]).name;
      V.forms.mount(host, {
        ...spec,
        fields: (v) => spec.fields(v).map((f) => f.name === 'name' ? { ...f, value: nameOf(v.kind) } : f),
        brief: ['kind', ...kinds.flatMap((k) => k.fields.filter((f) => f.type !== 'pem').map((f) => `${k.id}_${f.id}`))],
        propose: { name: (v) => nameOf(v.kind) },
        taken,
      });
    },
  };

  const data = (el) => V.actions.context(el)?.data || V.current.data;
  const reload = (el) => V.actions.context(el)?.reload || (() => V.app.reload());
  const finished = (message, refresh) => { closeModal(); toast(message); refresh(); };
  function editForm(heading, spec) {
    const root = openModal(html`<h2 id="modal-title">${heading}</h2><div id="notification-form-host"></div>`);
    V.forms.mount($('#notification-form-host', root), { ...spec, labelledBy: 'modal-title', onCancel: closeModal });
  }

  // What most mail servers ask for. A person changes it only where theirs differs.
  const proposed = { smtp_port: { value: 587 }, smtp_tls_mode: { value: 'starttls' }, smtp_to: { rows: 2, hint: 'One address per line.' } };
  const tenantCalls = { create: 'createNotificationChannel', update: 'updateNotificationChannel' };
  function channelForm(kinds, current, { labelledBy, onSaved, id = 'notification-channel-form', selected, calls = tenantCalls }) {
    const initial = current?.kind || kinds.find((k) => k.id === selected)?.id || kinds[0]?.id;
    if (!initial) return;
    const fieldsFor = (kind) => kinds.find((k) => k.id === kind)?.fields || [];
    const save = V.forms.editRevision(current, async () => {
      const list = await api.call(calls === tenantCalls ? 'notificationChannels' : 'installationChannels');
      return list.channels.find((c) => c.id === current.id);
    }, [{ name: 'name', label: 'Name' }, ...fieldsFor(initial).filter((f) => !f.secret)
      .map((f) => ({ label: f.label, show: (channel) => channel.settings[f.id] }))]);
    const canKeepSecret = (f) => f.secret && current?.secret_set[f.id];
    return {
      id, labelledBy, submit: 'Save channel', redrawOn: ['kind'],
      clearAfterAttempt: kinds.flatMap((k) => k.fields.filter((f) => f.secret).map((f) => `${k.id}_${f.id}`)),
      fields(v) {
        const kind = current?.kind || v.kind || initial;
        return [
          { name: 'name', label: 'Name', type: 'text', required: true, value: current?.name },
          ...(!current ? [{ name: 'kind', label: 'Kind', type: 'select', value: initial, required: true, options: kinds.map((k) => ({ value: k.id, label: k.name })) }] : []),
          ...fieldsFor(kind).flatMap((f) => [{ name: `${kind}_${f.id}`, label: f.label,
            type: f.secret ? (f.type === 'pem' ? 'secretText' : 'secret') : ({ strings: 'list', integer: 'number', select: 'select', pem: 'textarea', boolean: 'checkbox' }[f.type] || 'text'),
            options: f.choices?.map((c) => ({ value: c, label: choiceLabels[c] || c })),
            noPlaceholder: !f.required && f.type === 'select',
            value: f.secret ? undefined : (current?.settings[f.id] ?? (!f.required && f.type === 'select' ? f.choices?.[0] : undefined)),
            required: f.required && !canKeepSecret(f),
            showWhen: f.show_when ? (values) => Object.entries(f.show_when).every(([key, value]) => values[`${kind}_${key}`] === value) : undefined,
            validate: f.type === 'boolean' && f.show_when ? (value) => value ? '' : 'Acknowledge this setting before saving.' : undefined,
            hint: [f.hint, canKeepSecret(f) ? 'Leave blank to keep the stored value.' : ''].filter(Boolean).join(' '),
            state: canKeepSecret(f) ? { stored: true, text: 'Cannot be read back.' } : undefined,
            ...(!current && proposed[`${kind}_${f.id}`]) },
            ...(f.secret && !f.required && current?.secret_set[f.id] ? [{ name: `clear_${f.id}`, label: `Remove stored ${f.label.toLowerCase()}`, type: 'checkbox' }] : [])]),
        ];
      },
      onSubmit(v) {
        const kind = current?.kind || v.kind;
        const body = { name: v.name, kind, settings: {}, secrets: {} };
        for (const f of fieldsFor(kind)) {
          const value = v[`${kind}_${f.id}`];
          if (f.secret && (value || v[`clear_${f.id}`])) body.secrets[f.id] = v[`clear_${f.id}`] ? '' : value;
          else if (!f.secret && value !== '' && value !== null && value !== undefined && (!Array.isArray(value) || value.length)) body.settings[f.id] = value;
        }
        return save((revision) => api.call(current ? calls.update : calls.create, { params: { id: current?.id }, body: { ...body, revision } }));
      },
      onSuccess: (result, _values, submitter) => onSaved(result, submitter),
    };
  }
  V.actions.register('edit-notification', (el) => {
    const { kinds, channels } = data(el);
    const current = channels.find((c) => c.id === el.dataset.id);
    const refresh = reload(el);
    const id = V.actions.context(el) ? 'notification-edit-form' : undefined;
    const spec = channelForm(kinds, current, { id, selected: el.dataset.channelKind,
      onSaved: () => finished('Channel saved. Test it, then choose which alerts to send under Rules.', refresh) });
    if (spec) editForm(current ? `Edit ${current.name}` : 'Add a channel', spec);
  });

  const testDialog = (channel, call, after, heading = 'Send a test message') => V.approvals.perform({
    heading, body: html`<p>Send one labelled test to ${channel?.name}. VERNIMP does not retry it.</p>`,
    confirm: 'Send test', hasKey: false, request: () => [call, { params: { id: channel.id } }],
    showResult: (r) => html`<p>${state(r.state, r)} ${r.state === 'sent'
      ? r.steps.some((s) => s.name === 'written') ? 'The frame was written to the connection. Check the collector for the test.'
        : channel?.kind === 'teams'
          ? 'Workflows accepted the test. Confirm the card appeared in the Teams channel. If it is missing, check the flow run history.'
          : 'The receiver accepted the test. Check the destination for the message.'
      : r.state === 'unknown' ? 'The receiver may have accepted the test. Check there before sending another.' : 'The test was not accepted.'}</p>
      ${r.cause && V.causes.block(r.cause, { step: false })}${steps(r)}`,
    after: () => { $('#modal').addEventListener('close', after, { once: true }); },
  });
  V.actions.register('test-notification', (el) => testDialog(data(el).channels.find((c) => c.id === el.dataset.id), 'testNotificationChannel', reload(el)));
  // The page for the channels of the installation offers the same form and test.
  V.notificationPieces = { channelForm, editForm, testDialog, state, failed };

  V.actions.register('edit-notification-rule', (el) => {
    const { channels, rules, certificates, teams = [], event_options: eventOptions } = data(el);
    const refresh = reload(el);
    const current = rules.find((r) => r.id === el.dataset.id);
    const s = current?.schedule;
    const expiry = current?.events.includes('expiry_digest');
    const daily = { value: 'daily', label: 'Daily' };
    const frequencies = [{ value: 'weekly', label: 'Weekly' }, daily, { value: 'monthly', label: 'Monthly' }];
    const scheduled = (v) => v.delivery === 'summary' || v.delivery === 'expiry_digest';
    const frequency = (v) => v.delivery === 'expiry_digest' ? v.expiry_frequency : v.frequency;
    const teamOptions = teams.map((team) => ({ value: team.id, label: team.name }));
    if (current?.team_id && !teams.some((team) => team.id === current.team_id))
      teamOptions.push({ value: current.team_id, label: 'Team unavailable' });
    const certificateOptions = certificates.map((c) => ({ value: c.id, label: c.name }));
    for (const id of current?.certificate_ids || []) if (!certificates.some((c) => c.id === id))
      certificateOptions.push({ value: id, label: `Unavailable certificate (${id})` });
    const filtered = (v) => v.delivery !== 'expiry_digest' && Boolean(v.team_id || v.environment || v.certificate_ids?.length);
    const reminders = (v) => v.delivery === 'immediately' && v.events?.includes('failure');
    editForm(current ? `Edit ${current.name}` : 'Add a notification rule', {
      id: 'notification-rule-form', submit: 'Save rule', redrawOn: ['delivery'],
      fields: (values) => [
        { name: 'name', label: 'Name', type: 'text', required: true, value: current?.name },
        { name: 'delivery', label: 'When to send', type: 'select', required: true, value: expiry ? 'expiry_digest' : current?.delivery || 'immediately', options: [{ value: 'immediately', label: 'At once' }, { value: 'summary', label: 'In a summary' }, { value: 'expiry_digest', label: 'Expiry digest' }],
          hint: 'Without a filter below, the summary is the weekly mail: what needs you, what was done and what comes next. See it under Reports.' },
        { name: 'events', label: 'Events', type: 'choices', required: true, value: expiry ? ['summary'] : current?.events || ['failure', 'warning', 'approval_due'],
          options: (eventOptions?.[values.delivery] || Object.keys(events).filter((key) => key !== 'summary' || values.delivery === 'summary'))
            .map((value) => ({ value, label: events[value] || value })), showWhen: (v) => v.delivery !== 'expiry_digest' },
        { name: 'reminder_hours', label: 'Repeat open errors (hours)', type: 'number', min: 1, max: 168, value: current?.reminder_hours,
          hint: 'Leave blank for no reminders. Choose 1 to 168 hours between messages while an error stays open.', showWhen: reminders },
        { name: 'channel_ids', label: 'Send to', type: 'choices', required: true, value: current?.channel_ids ?? channels.map((c) => c.id), options: channels.map((c) => ({ value: c.id, label: c.name })) },
        { name: 'team_id', label: 'Owner team', type: 'select', placeholder: 'All teams', value: current?.team_id, options: teamOptions,
          hint: 'Agents and connections match when every system on them belongs to this team. Certificates and systems without a team are not sent. Other rules can still send to these channels. Check each rule before sharing a channel with a team.' },
        { name: 'environment', label: 'Environment', type: 'select', placeholder: 'All environments', value: current?.environment,
          options: Object.entries(ui.ENVIRONMENTS).map(([value, label]) => ({ value, label })), hint: 'Matches certificates, consumers, connections, agents, CAs, DNS providers and ACME profiles by their environment. Events must match every filter.' },
        { name: 'certificate_ids', label: 'Only these certificates', type: 'choices', value: current?.certificate_ids || [], options: certificateOptions,
          hint: 'Leave all unchecked to use just the filters above. Selecting certificates excludes requests without a certificate, and alerts about agents and CAs.' },
        { name: 'installation_wide', label: 'Also send alerts about VERNIMP and shared systems', type: 'checkbox', value: current?.installation_wide ?? false, showWhen: filtered,
          hint: `Without this, the rule never sends alerts about ${V.ui.inTenant() ? '' : 'backups, restores, the audit log, updates, sign-in, the server address, '}notification channels, discovery scans, domain watches and watched services without a certificate. With an owner team, this also applies to CAs, DNS providers, ACME profiles, and agents or connections that no single team uses. A shared connection is named without its certificates. A rule with selected certificates needs an owner team or environment before it sends alerts about agents, connections, CAs, DNS providers or ACME profiles.` },
        { name: 'frequency', label: 'Frequency', type: 'select', required: true, value: !expiry && s?.frequency || 'weekly', options: frequencies, showWhen: (v) => v.delivery === 'summary' },
        { name: 'expiry_frequency', label: 'Frequency', type: 'select', required: true, value: expiry ? s.frequency : 'daily', options: [daily, frequencies[0]], showWhen: (v) => v.delivery === 'expiry_digest' },
        { name: 'expiry_days', label: 'Look ahead (days)', type: 'number', required: true, min: 1, max: 365, value: current?.expiry_days ?? 30,
          hint: 'Include renewal alerts, inventory and watched services. If a service still serves a different certificate, its observed expiry appears separately.', showWhen: (v) => v.delivery === 'expiry_digest' },
        { name: 'send_empty', label: 'Send even when no certificates match', type: 'checkbox', value: current?.send_empty ?? false, showWhen: (v) => v.delivery === 'expiry_digest' },
        { name: 'weekday', label: 'Day of week', type: 'select', required: true, value: String(s?.weekday ?? 1), options: weekdays.map((label, i) => ({ value: String(i), label })), showWhen: (v) => scheduled(v) && frequency(v) === 'weekly' },
        { name: 'day', label: 'Day of month', type: 'number', required: true, min: 1, max: 28, value: s?.day ?? 1, showWhen: (v) => v.delivery === 'summary' && v.frequency === 'monthly' },
        { name: 'hour', label: 'Hour (0 to 23)', type: 'number', required: true, min: 0, max: 23, value: s?.hour ?? 9, showWhen: scheduled },
        { name: 'time_zone', label: 'Time zone', type: 'text', required: true, value: s?.time_zone || 'UTC', hint: 'UTC or an IANA name, for example Europe/Vienna.', showWhen: scheduled },
      ],
      onSubmit(v) {
        const { name, delivery, events, channel_ids, certificate_ids } = v;
        const digest = delivery === 'expiry_digest';
        const body = { name, delivery: digest ? 'summary' : delivery, events: digest ? ['expiry_digest'] : events, channel_ids, certificate_ids };
        if (v.team_id) body.team_id = v.team_id;
        if (v.environment) body.environment = v.environment;
        if (filtered(v) && v.installation_wide) body.installation_wide = true;
        if (reminders(v) && v.reminder_hours) body.reminder_hours = v.reminder_hours;
        if (scheduled(v)) {
          const f = frequency(v);
          body.schedule = { frequency: f, hour: v.hour, time_zone: v.time_zone, ...(f === 'weekly' ? { weekday: Number(v.weekday) } : f === 'monthly' ? { day: v.day } : {}) };
        }
        if (digest) Object.assign(body, { expiry_days: v.expiry_days, send_empty: v.send_empty });
        return api.call(current ? 'updateNotificationRule' : 'createNotificationRule', { params: { id: current?.id }, body });
      },
      onSuccess: () => finished('Notification rule saved.', refresh),
    });
  });

  for (const [action, endpoint, list, message] of [
    ['delete-notification', 'deleteNotificationChannel', 'channels', 'Queued sends for this channel stop. A message already in flight may still arrive, and the list of sent messages stays.'],
    ['delete-notification-rule', 'deleteNotificationRule', 'rules', 'This rule stops sending reminders. Other messages already queued may still arrive.'],
  ]) V.actions.register(action, (el) => V.approvals.perform({
    heading: `Delete ${data(el)[list].find((r) => r.id === el.dataset.id)?.name}`, body: html`<p>${message}</p>`,
    confirm: 'Delete', tone: 'danger', hasKey: false, request: () => [endpoint, { params: { id: el.dataset.id } }],
    done: 'Deleted.', after: reload(el),
  }));
})();
