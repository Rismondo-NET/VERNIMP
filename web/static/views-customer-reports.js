// Customer reports: the documents a provider sends out. The server writes the whole
// document; this file selects it, shows it for printing and edits what it covers.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, $, button, chip, clock, when, empty, panel, table, fit, may, roleReason, openModal, closeModal, toast } = ui;
  const languages = { en: 'English', de: 'German' };
  const count = (n, one) => `${n.toLocaleString()} ${one}${n === 1 ? '' : 's'}`;

  // ---- the document in its own tab ------------------------------------------------------------
  // The response stays in an inert template. Only known elements and attributes are built again.
  const SVG = 'http://www.w3.org/2000/svg';
  const htmlTags = new Set('main header section footer div h1 h2 h3 p dl dt dd ul li strong small span table thead tbody tr th td figure figcaption'.split(' '));
  const svgTags = new Set('svg g path rect circle ellipse line polyline polygon text title desc defs linearGradient radialGradient stop clipPath'.split(' '));
  const plainAttributes = new Set('id class lang role scope aria-label aria-labelledby data-label'.split(' '));
  const svgAttributes = new Set(`id role aria-label class viewBox preserveAspectRatio transform d x y dx dy x1 y1 x2 y2 cx cy r rx ry fx fy width height points offset
    text-anchor gradientUnits gradientTransform spreadMethod clipPathUnits fill fill-opacity fill-rule stroke stroke-width stroke-linecap stroke-linejoin
    stroke-miterlimit stroke-dasharray stroke-dashoffset stroke-opacity opacity stop-color stop-opacity clip-path clip-rule`.split(/\s+/));
  const reference = /^url\(#logo-[\w.-]+\)$/;

  // The console allows no data: images, so the picture is drawn from its decoded bytes.
  async function raster(doc, base64, name) {
    const bitmap = await createImageBitmap(new Blob([Uint8Array.from(atob(base64), (c) => c.charCodeAt(0))], { type: 'image/png' }));
    const canvas = doc.createElement('canvas');
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    canvas.getContext('2d').drawImage(bitmap, 0, 0);
    canvas.className = 'logo';
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', name);
    return canvas;
  }

  async function rebuild(node, doc, depth = 0) {
    if (node.nodeType === 3) return doc.createTextNode(node.textContent);
    if (node.nodeType === 8) return doc.createTextNode('');
    const vector = node.namespaceURI === SVG;
    if (depth > 24 || node.nodeType !== 1) throw new Error('Unexpected report structure');
    if (!vector && node.localName === 'img') {
      const [, data] = /^data:image\/png;base64,([\w+/=]+)$/.exec(node.getAttribute('src')) || [];
      if (!data) throw new Error('Unexpected report structure');
      return raster(doc, data, node.getAttribute('alt') || '');
    }
    if (!(vector ? svgTags : htmlTags).has(node.localName)) throw new Error('Unexpected report structure');
    const copy = vector ? doc.createElementNS(SVG, node.localName) : doc.createElement(node.localName);
    for (const { name, value } of node.attributes) {
      if (!(vector ? svgAttributes : plainAttributes).has(name) || (/url\s*\(/i.test(value) && !reference.test(value))) continue;
      copy.setAttribute(name, value);
    }
    for (const child of node.childNodes) copy.append(await rebuild(child, doc, depth + 1));
    return copy;
  }

  const cssText = (value) => `"${value.replace(/["\\\n\r\f]/g, (c) => '\\' + c.charCodeAt(0).toString(16) + ' ')}"`;

  function preview() {
    const tab = window.open('', '_blank');
    if (!tab) return null;
    tab.opener = null;
    const doc = tab.document;
    const active = () => {
      try { return !tab.closed && tab.document === doc; } catch { return false; }
    };
    doc.title = 'Customer report';
    doc.body.textContent = 'Creating the report…';
    return {
      close() { if (active()) tab.close(); },
      async show(source) {
        const parsed = document.createElement('template');
        parsed.innerHTML = source;
        const main = parsed.content.querySelector('main');
        const heading = parsed.content.querySelector('title')?.textContent;
        if (!heading || !main?.lastElementChild?.matches('footer#report-end')) throw new Error('Incomplete report');
        const report = await rebuild(main, doc);
        if (!active()) return;
        const css = doc.createElement('link');
        css.rel = 'stylesheet';
        css.href = '/customer-report.css';
        const ready = new Promise((resolve, reject) => { css.onload = resolve; css.onerror = () => reject(new Error('Incomplete report')); });
        doc.head.append(css);
        await ready;
        if (!active()) return;
        // The downloaded file has this rule inline, which the console's own policy refuses here.
        const sheet = new tab.CSSStyleSheet();
        sheet.insertRule(`@page { @bottom-left { content: ${cssText(heading)}; } }`);
        doc.adoptedStyleSheets = [sheet];
        const bar = doc.createElement('div');
        bar.className = 'report-toolbar';
        const print = doc.createElement('button');
        print.type = 'button';
        print.textContent = 'Print or save PDF…';
        print.addEventListener('click', () => { if (active()) tab.print(); });
        const note = doc.createElement('span');
        note.textContent = 'Fits A4 and Letter in portrait. Turn off headers and footers in the print dialog.';
        bar.append(print, note);
        // The report states its own language on main. This bar is English.
        doc.documentElement.lang = 'en';
        doc.title = heading;
        doc.body.className = 'customer-report';
        doc.body.replaceChildren(bar, report);
        print.focus();
      },
    };
  }

  // ---- period ---------------------------------------------------------------------------------
  const monthName = new Intl.DateTimeFormat('en-GB', { month: 'long', year: 'numeric', timeZone: 'UTC' });
  /** Months and quarters up to today in the report's time zone, the last complete month first. */
  function periods(timeZone, now) {
    const parts = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone, year: 'numeric', month: '2-digit' })
      .formatToParts(now).map((p) => [p.type, p.value]));
    const year = Number(parts.year), month = Number(parts.month) - 1;
    const months = Array.from({ length: 13 }, (_, i) => {
      const d = new Date(Date.UTC(year, month - i, 1));
      return { value: d.toISOString().slice(0, 7), label: monthName.format(d) + (i ? '' : ' (so far)') };
    });
    const quarters = Array.from({ length: 5 }, (_, i) => {
      const d = new Date(Date.UTC(year, month - month % 3 - 3 * i, 1));
      const n = d.getUTCMonth() / 3 + 1;
      return { value: `${d.getUTCFullYear()}-Q${n}`, label: `Quarter ${n}, ${d.getUTCFullYear()}` + (i ? '' : ' (so far)') };
    });
    return [months[1], months[0], quarters[1], quarters[0], ...months.slice(2), ...quarters.slice(2), { value: 'custom', label: 'Choose dates' }];
  }

  function save({ filename, blob }) {
    const link = document.createElement('a');
    const url = URL.createObjectURL(blob);
    link.download = filename;
    link.href = url;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const current = () => V.current.data.customerReports;
  const byId = (id) => current().reports.find((r) => r.id === id);

  V.actions.register('create-customer-report', (el) => {
    const report = byId(el.dataset.id);
    const root = openModal(html`<h2 id="modal-title">Report for ${report.customer}</h2>
      ${!current().provider.name && html`<p class="notice">No sender is set, so the report carries no company name, contact or logo.
        ${may('manage') && html`<a href="#settings/reports">Set the sender</a>`}</p>`}
      <div id="customer-report-host"></div>`);
    V.forms.mount($('#customer-report-host', root), {
      id: 'customer-report-create', labelledBy: 'modal-title', submit: 'Create report', onCancel: closeModal, previewOnly: true,
      fields: [
        { name: 'period', label: 'Period', type: 'select', required: true, value: periods(report.timeZone, clock.now())[0].value,
          options: periods(report.timeZone, clock.now()), hint: `Days start at midnight in ${report.timeZone}.` },
        { name: 'from', label: 'First day', type: 'text', inputType: 'date', required: true, showWhen: (v) => v.period === 'custom' },
        { name: 'to', label: 'Last day', type: 'text', inputType: 'date', required: true, showWhen: (v) => v.period === 'custom',
          validate: (value, all) => all.from && value < all.from ? 'The last day must not be before the first day.' : '' },
        { name: 'format', label: 'Open as', type: 'radio', flag: false, value: 'view', options: [
          { value: 'view', label: 'Page to review, print or save as PDF' },
          { value: 'html', label: 'HTML file' },
          { value: 'csv', label: 'CSV file with all entries' },
        ] },
      ],
      async onSubmit(v) {
        const params = { id: report.id, kind: { view: 'customerReportView', html: 'customerReportHTML', csv: 'customerReportCSV' }[v.format],
          ...(v.period === 'custom' ? { from: v.from, to: v.to } : { period: v.period }) };
        // Opened before the first wait, while the browser still sees the click.
        const tab = v.format === 'view' && preview();
        if (tab === null) throw new api.ApiError('The browser blocked the new tab. Allow pop-ups for this console, then try again.', { status: 400 });
        try {
          const result = await api.call('tenantFile', { params });
          if (tab) await tab.show(result.report);
          else save(result);
        } catch (error) {
          tab?.close?.();
          if (error instanceof api.ApiError) throw error;
          throw new api.ApiError('The report could not be opened completely. Download the HTML file instead.', { status: 400 });
        }
      },
      onSuccess: closeModal,
    });
  });

  // ---- what a report covers -------------------------------------------------------------------
  const splitMode = () => !!V.app?.session?.activeTenantId;
  V.actions.register('edit-customer-report', async (el) => {
    const report = el.dataset.id ? byId(el.dataset.id) : null;
    const { teams } = await api.call('teams');
    const everything = splitMode() ? 'All certificates of this tenant' : 'All certificates on this server';
    const root = openModal(html`<h2 id="modal-title">${report ? `Edit report for ${report.customer}` : 'Add a customer report'}</h2><div id="customer-report-host"></div>`);
    V.forms.mount($('#customer-report-host', root), {
      id: 'customer-report-form', labelledBy: 'modal-title', submit: 'Save report', onCancel: closeModal,
      fields: [
        { name: 'customer', label: 'Customer name', type: 'text', required: true, value: report?.customer, hint: 'Printed in the title of the report.' },
        { name: 'scope', label: 'Certificates', type: 'select', required: true, value: report?.scope || (splitMode() ? 'all' : ''), options: [
          { value: 'team', label: 'Certificates of a team' },
          { value: 'names', label: 'Certificates for certain domains' },
          { value: 'all', label: everything },
        ] },
        { name: 'teamId', label: 'Team', type: 'select', required: true, value: report?.teamMissing ? '' : report?.teamId,
          options: teams.map((t) => ({ value: t.id, label: t.name })), showWhen: (v) => v.scope === 'team' },
        { name: 'domains', label: 'Domains', type: 'list', required: true, value: report?.domains, placeholder: 'example.com', showWhen: (v) => v.scope === 'names',
          hint: 'One per line, including everything below it. A certificate that also carries names outside these domains is left out, because those names could belong to someone else.' },
        { name: 'language', label: 'Language', type: 'select', required: true, value: report?.language || 'en', options: Object.entries(languages).map(([value, label]) => ({ value, label })) },
        { name: 'timeZone', label: 'Time zone', type: 'text', required: true, value: report?.timeZone || Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
          list: Intl.supportedValuesOf?.('timeZone'), hint: 'UTC or an IANA name, for example Europe/Vienna.' },
        { name: 'remarks', label: 'Message to the customer', type: 'textarea', rows: 4, value: report?.remarks, hint: 'Printed in every report under “What we need from you” until you change it.' },
        { name: 'showTargets', label: 'Name the systems certificates were delivered to', type: 'checkbox', value: report?.showTargets,
          hint: 'Prints the names from Consumers. A report for a team names only systems of that team. Leave this off if those names are internal.' },
      ],
      onSubmit(v, { keyFor }) {
        const body = { ...(report && { revision: report.revision }), customer: v.customer, scope: v.scope, language: v.language, timeZone: v.timeZone,
          remarks: v.remarks, showTargets: v.showTargets, ...(report?.delivery && { delivery: report.delivery }), ...(v.scope === 'team' && { teamId: v.teamId }), ...(v.scope === 'names' && { domains: v.domains }) };
        return report ? api.call('updateCustomerReport', { params: { id: report.id }, body })
          : api.call('createCustomerReport', { body, idempotencyKey: keyFor(body) });
      },
      onSuccess() {
        closeModal();
        toast('Customer report saved.');
        V.app.reload();
      },
    });
  });

  // ---- email ------------------------------------------------------------------------------------
  const mailChannels = async () => (await api.call('notificationChannels')).channels.filter((c) => c.kind === 'smtp');
  const channelField = (channels, value) => ({ name: 'channelId', label: 'Send through', type: 'select', required: true,
    value: channels.some((c) => c.id === value) ? value : channels.length === 1 ? channels[0].id : '', options: channels.map((c) => ({ value: c.id, label: c.name })) });
  /** Both email dialogs need a sender and an SMTP channel. Without them the dialog says where to add each. */
  async function mailDialog(report, title, intro) {
    const channels = await mailChannels();
    const missing = !current().provider.name ? html`<p class="notice">Enter your company name first, so that the customer sees who sends the report. <a href="#settings/reports">Set the sender</a></p>`
      : !channels.length && html`<p class="notice">Add an SMTP mail channel first. Its rules and recipients do not apply to customer reports. <a href="#settings/notifications">Open notifications</a></p>`;
    const root = openModal(html`<h2 id="modal-title">${title}</h2>${missing || html`<p>${intro}</p><div id="customer-report-host"></div>`}`);
    return { root, channels, ready: !missing };
  }

  V.actions.register('email-customer-report', async (el) => {
    const report = byId(el.dataset.id);
    const { root, channels, ready } = await mailDialog(report, `Email schedule for ${report.customer}`,
      'Sends the last completed month or quarter at 08:00 without another confirmation. Send yourself a test first.');
    if (!ready) return;
    const on = (v) => v.frequency !== 'off';
    V.forms.mount($('#customer-report-host', root), {
      id: 'customer-report-email', labelledBy: 'modal-title', submit: 'Save schedule', onCancel: closeModal,
      fields: [
        { name: 'frequency', label: 'Send', type: 'select', required: true, value: report.delivery?.frequency || 'off', options: [
          { value: 'off', label: 'Never' }, { value: 'monthly', label: 'Every month' }, { value: 'quarterly', label: 'Every quarter' }] },
        { name: 'day', label: 'Day of the month', type: 'number', required: true, min: 1, max: 28, value: report.delivery?.day ?? 1, showWhen: on,
          hint: `Counted in the month after the period, in ${report.timeZone}.` },
        { ...channelField(channels, report.delivery?.channelId), showWhen: on, hint: 'The channel provides the mail server and the From address. Replies go to the email address of the sender in Settings.' },
        { name: 'recipients', label: 'Recipients', type: 'list', required: true, value: report.delivery?.recipients, placeholder: 'name@example.com', showWhen: on,
          hint: 'One address per line. All recipients see each other.' },
      ],
      onSubmit(v) {
        const { revision, customer, scope, teamId, domains, language, timeZone, remarks, showTargets } = report;
        const body = { revision, customer, scope, language, timeZone, remarks, showTargets, ...(scope === 'team' && { teamId }), ...(scope === 'names' && { domains }),
          ...(on(v) && { delivery: { frequency: v.frequency, day: Number(v.day), channelId: v.channelId, recipients: v.recipients.map((r) => r.trim()).filter(Boolean) } }) };
        return api.call('updateCustomerReport', { params: { id: report.id }, body });
      },
      onSuccess(_result, v) {
        closeModal();
        toast(on(v) ? 'Email schedule saved.' : 'Email is off for this report.');
        V.app.reload();
      },
    });
  });

  V.actions.register('test-customer-report', async (el) => {
    const report = byId(el.dataset.id);
    const { root, channels, ready } = await mailDialog(report, `Test email for ${report.customer}`,
      'Sends the complete report to one address of yours. The subject starts with TEST. The customer receives nothing.');
    if (!ready) return;
    V.forms.mount($('#customer-report-host', root), {
      id: 'customer-report-test', labelledBy: 'modal-title', submit: 'Send test', onCancel: closeModal,
      fields: [
        { name: 'recipient', label: 'Your email address', type: 'text', required: true, autocomplete: 'email' },
        channelField(channels, report.delivery?.channelId),
        { name: 'frequency', label: 'Period', type: 'select', required: true, value: report.delivery?.frequency || 'monthly', options: [
          { value: 'monthly', label: 'Last completed month' }, { value: 'quarterly', label: 'Last completed quarter' }] },
      ],
      onSubmit: ({ recipient, channelId, frequency }) => api.call('testCustomerReport', { params: { id: report.id }, body: { recipient, channelId, frequency } }),
      onSuccess(r) {
        const done = openModal(html`<h2 id="modal-title">Test email for ${report.customer}</h2>
          <p>${V.notificationResult.state(r.state, r)} ${r.state === 'sent' ? 'The mail server accepted the test. Check that it arrived with both attachments.'
            : r.state === 'unknown' ? 'The mail server may have accepted the test. Check the mailbox before you send another.' : 'The test was not sent.'}</p>
          ${r.cause && V.causes.block(r.cause, { step: false })}${V.notificationResult.steps(r)}
          <div class="dialog-footer"><button type="button" class="primary" data-done>Close</button></div>`);
        $('[data-done]', done).addEventListener('click', () => closeModal());
      },
    });
  });

  const periodWords = (p) => p[5] === 'Q' ? `quarter ${p[6]}, ${p.slice(0, 4)}` : monthName.format(new Date(p + '-01T00:00:00Z'));
  function email(r) {
    const last = r.lastEmail;
    const queued = last?.state === 'unknown' && last.nextAt;
    const sent = last && html`<small>${V.notificationResult.state(queued ? 'pending' : last.state, null)} ${periodWords(last.period)}</small>${!queued && last.reason && html`<small>${last.reason}</small>`}`;
    return html`${r.delivery ? html`${{ monthly: 'Every month', quarterly: 'Every quarter' }[r.delivery.frequency]}<small>Next ${when(r.nextAt)}</small>` : 'Off'}${sent}`;
  }

  const repeatable = (r) => r.delivery && !r.lastEmail?.nextAt && ['unknown', 'parked'].includes(r.lastEmail?.state);
  V.actions.register('send-customer-report-again', (el) => {
    const { customer, delivery, lastEmail } = byId(el.dataset.id);
    return V.approvals.perform({
      heading: `Send the last report email for ${customer} again`,
      body: html`<p>The report for ${periodWords(lastEmail.period)} goes to ${delivery.recipients.join(', ')} within a minute.</p>
        ${lastEmail.state === 'unknown' && html`<p>The mail server may have accepted the first email. If it did, the customer receives this report twice.</p>`}`,
      confirm: 'Send again', hasKey: false, request: () => ['sendCustomerReportAgain', { params: { id: el.dataset.id } }],
      done: 'Queued.', after: () => V.app.reload(),
    });
  });

  V.actions.register('delete-customer-report', (el) => V.approvals.perform({
    heading: `Delete the report for ${byId(el.dataset.id)?.customer}`,
    body: html`<p>Certificates and reports you already saved are not affected.</p>`,
    confirm: 'Delete', tone: 'danger', hasKey: false, request: () => ['deleteCustomerReport', { params: { id: el.dataset.id } }],
    done: 'Deleted.', after: () => V.app.reload(),
  }));

  function coverage(r) {
    if (r.teamMissing) return html`${chip('error', 'Team deleted')}<small>Edit the report and choose its certificates again.</small>`;
    const names = r.domains.slice(0, 3).join(', ') + (r.domains.length > 3 ? ` and ${r.domains.length - 3} more` : '');
    return html`${count(r.certificates, 'certificate')}
      <small>${{ team: 'Certificates of a team', names, all: splitMode() ? 'Whole tenant' : 'Whole server' }[r.scope]}</small>
      ${r.partial > 0 && html`<small>${count(r.partial, 'certificate')} left out: only some names match</small>`}`;
  }

  function actions(r) {
    const create = button('Create report…', { action: 'create-customer-report', data: { id: r.id }, allowed: !api.isSample() && !r.teamMissing,
      reason: r.teamMissing ? 'Its team was deleted.' : 'Available on a signed-in instance.' });
    return may('manage') && !api.isSample() ? ui.rowMenu(`customer-report-actions-${r.id}`, r.customer, create,
      html`${button('Edit', { action: 'edit-customer-report', data: { id: r.id } })}
        ${button('Email schedule…', { action: 'email-customer-report', data: { id: r.id } })}
        ${repeatable(r) && button('Send last email again…', { action: 'send-customer-report-again', data: { id: r.id } })}
        ${button('Send test email…', { action: 'test-customer-report', data: { id: r.id } })}
        ${button('Delete…', { action: 'delete-customer-report', data: { id: r.id }, tone: 'danger' })}`) : create;
  }

  function reportsPanel(data) {
    if (!data) return panel('Customer reports', html`<p role="status">Customer reports are unavailable. ${button('Try again', { action: 'reload-view' })}</p>`, { id: 'customer-reports' });
    const { provider, reports } = data;
    if (!reports.length && !may('manage')) return '';
    const add = may('manage') && !api.isSample() && button('Add customer report', { action: 'edit-customer-report' });
    return panel('Customer reports', reports.length ? html`
      <p class="muted report-description">A report for one customer and period, ready to send: status, renewals, incidents and upcoming expiries.
        ${provider.name ? html`Sent in the name of ${provider.name}.` : 'No sender is set yet.'}
        ${may('manage') && html`<a href="#settings/reports">${provider.name ? 'Change the sender' : 'Set the sender'}</a>`}</p>
      ${table(['Customer', 'Certificates', 'Language', 'Email', fit('')], reports.map((r) => [
        html`<strong>${r.customer}</strong>`,
        coverage(r),
        html`${languages[r.language]}<small>${r.timeZone}</small>`,
        email(r),
        html`<div class="row-actions connection-row-actions">${actions(r)}</div>`,
      ]), 'Saved customer reports')}` : empty('No customer reports yet',
        'Create a document for a customer that shows the state of their certificates and what was done in a month or quarter.', add),
      { id: 'customer-reports', count: reports.length || undefined, actions: reports.length > 0 && add });
  }

  // ---- Settings: the sender -------------------------------------------------------------------
  function logoField(stored, wrap) {
    const input = wrap.querySelector('input');
    input.type = 'file';
    input.accept = '.png,.jpg,.jpeg,.svg,image/png,image/jpeg,image/svg+xml';
    let upload, issue = '';
    const shown = document.createElement('div');
    shown.className = 'report-logo';
    input.before(shown);
    const status = document.createElement('p');
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.textContent = 'Remove logo';
    const draw = async () => {
      remove.hidden = upload === '' || !(stored.logo || upload);
      status.textContent = upload === '' ? 'The logo is removed when you save.' : upload ? `${input.files[0]?.name} is stored when you save.` : stored.logo ? '' : 'No logo stored.';
      status.hidden = !status.textContent;
      const parts = [];
      if (upload === undefined && stored.logo) {
        const parsed = document.createElement('template');
        if (stored.logoType === 'image/svg+xml') {
          const holder = document.createElement('div');
          holder.className = 'logo';
          parsed.innerHTML = new TextDecoder().decode(Uint8Array.from(atob(stored.logo), (c) => c.charCodeAt(0)));
          holder.append(await rebuild(parsed.content.querySelector('svg'), document));
          holder.setAttribute('role', 'img');
          holder.setAttribute('aria-label', 'Stored logo');
          parts.push(holder);
        } else parts.push(await raster(document, stored.logo, 'Stored logo'));
      }
      shown.replaceChildren(...parts, status, remove);
    };
    remove.addEventListener('click', () => {
      upload = '';
      issue = '';
      input.value = '';
      draw();
      input.focus();
    });
    input.addEventListener('change', async () => {
      const file = input.files[0];
      upload = undefined;
      issue = !file ? '' : file.size > 512 * 1024 ? 'The logo must be 512 KB or smaller.' : '';
      if (file && !issue) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        let text = '';
        for (const b of bytes) text += String.fromCharCode(b);
        upload = btoa(text);
      }
      draw();
    });
    draw().catch(() => { shown.replaceChildren('The stored logo could not be shown.', remove); });
    return { read: () => upload, problem: () => issue };
  }

  V.views['settings-reports'] = {
    section: 'settings',
    title: 'Customer reports',
    load: () => api.call('customerReports'),
    render: () => html`${V.settingsTitle('reports', 'Your company as it appears on the reports you send to customers.', ui.linkButton('Open reports', '#reports'))}
      ${panel('Sender', html`<div id="form-host"></div>
        ${!may('manage') && html`<p class="notice">${roleReason('manage')} The values are shown, not editable.</p>`}`)}`,
    bind(root, { provider }) {
      const host = $('#form-host', root);
      V.forms.mount(host, {
        id: 'report-provider', submit: 'Save sender', labelledBy: 'panel-sender',
        fields: [
          { name: 'name', label: 'Company name', type: 'text', required: true, value: provider.name, autocomplete: 'organization' },
          { name: 'contact', label: 'Contact', type: 'text', value: provider.contact, hint: 'A person or a team, for example Service desk.' },
          { name: 'email', label: 'Email', type: 'text', value: provider.email },
          { name: 'phone', label: 'Phone', type: 'text', value: provider.phone },
          { name: 'website', label: 'Website', type: 'text', value: provider.website, placeholder: 'https://',
            validate: (value) => /^https:\/\/\S+$/.test(value) ? '' : 'Enter an address that starts with https://.' },
          { name: 'logo', label: 'Logo', type: 'text', enhance: (wrap) => logoField(provider, wrap),
            hint: 'PNG, JPEG or SVG up to 512 KB. An SVG must consist of shapes. Scripts, text elements and links to other files are refused.' },
        ],
        onSubmit: ({ logo, ...v }) => api.call('saveReportProvider', { body: { revision: provider.revision, ...v, ...(logo !== undefined && { logo }) } }),
        onSuccess() {
          toast('Sender saved.');
          V.app.reload();
        },
      });
      if (!may('manage')) {
        host.querySelectorAll('input, button').forEach((el) => (el.disabled = true));
        host.querySelector('.form-actions')?.remove();
      }
    },
  };

  V.customerReports = { panel: reportsPanel, periods, preview };
})();
