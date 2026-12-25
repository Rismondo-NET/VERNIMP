// Reports: what goes to customers or to the management once a month. The server writes the document;
// this file chooses it, shows it, and says what still keeps it from being sent.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, $, button, clock, panel, may, roleReason, closeModal, toast } = ui;
  const languages = { en: 'English', de: 'German' };
  const papers = { a4: 'A4', letter: 'Letter' };
  const count = (n, one, many = one + 's') => `${n.toLocaleString('en')} ${n === 1 ? one : many}`;

  // ---- the document ---------------------------------------------------------------------------
  // The answer stays in an inert template. Only known elements and attributes are built again, in a
  // shadow tree, so that neither the console's styles nor the report's touch each other.
  const SVG = 'http://www.w3.org/2000/svg';
  const htmlTags = new Set('main footer div h1 h2 p strong br table colgroup col thead tbody tr th td'.split(' '));
  const svgTags = new Set('svg g path rect circle ellipse line polyline polygon title desc defs linearGradient radialGradient stop clipPath'.split(' '));
  const plainAttributes = new Set('class lang scope width'.split(' '));
  const svgAttributes = new Set(`id role aria-label class viewBox preserveAspectRatio transform d x y x1 y1 x2 y2 cx cy r rx ry fx fy width height points offset
    gradientUnits gradientTransform spreadMethod clipPathUnits fill fill-opacity fill-rule stroke stroke-width stroke-linecap stroke-linejoin
    stroke-miterlimit stroke-dasharray stroke-dashoffset stroke-opacity opacity stop-color stop-opacity clip-path clip-rule`.split(/\s+/));
  const reference = /^url\(#logo-[\w.-]+\)$/;

  // The console allows no data: images, so the picture is drawn from its decoded bytes.
  async function raster(base64, name, width) {
    const bitmap = await createImageBitmap(new Blob([Uint8Array.from(atob(base64), (c) => c.charCodeAt(0))], { type: 'image/png' }));
    const canvas = document.createElement('canvas');
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    canvas.getContext('2d').drawImage(bitmap, 0, 0);
    canvas.className = 'logo';
    if (width) canvas.style.width = `${width}px`;
    if (name) {
      canvas.setAttribute('role', 'img');
      canvas.setAttribute('aria-label', name);
    }
    return canvas;
  }

  async function rebuild(node, depth = 0) {
    if (node.nodeType === 3) {
      // A long name in the headline breaks after a dot.
      const parts = node.parentNode.localName === 'h1' ? node.textContent.split(/(?<=\S\.)(?=\S)/) : [node.textContent];
      const out = document.createDocumentFragment();
      out.append(...parts.flatMap((part, i) => i ? [document.createElement('wbr'), part] : [part]));
      return out;
    }
    if (node.nodeType === 8) return document.createTextNode('');
    const vector = node.namespaceURI === SVG;
    if (depth > 24 || node.nodeType !== 1) throw new Error('Unexpected report structure');
    if (!vector && node.localName === 'img') {
      const [, data] = /^data:image\/png;base64,([\w+/=]+)$/.exec(node.getAttribute('src')) || [];
      if (!data) throw new Error('Unexpected report structure');
      return raster(data, node.getAttribute('alt') || '', Number(node.getAttribute('width')) || 0);
    }
    if (!(vector ? svgTags : htmlTags).has(node.localName)) throw new Error('Unexpected report structure');
    const copy = vector ? document.createElementNS(SVG, node.localName) : document.createElement(node.localName);
    for (const { name, value } of node.attributes) {
      if (!(vector ? svgAttributes : plainAttributes).has(name) || (/url\s*\(/i.test(value) && !reference.test(value))) continue;
      copy.setAttribute(name, value);
    }
    for (const child of node.childNodes) copy.append(await rebuild(child, depth + 1));
    return copy;
  }

  let reportStyle;
  async function style() {
    if (reportStyle) return reportStyle;
    const answer = await fetch('/customer-report.css', { credentials: 'same-origin' });
    if (!answer.ok) throw new Error('No stylesheet');
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(await answer.text());
    return (reportStyle = sheet);
  }

  /** Puts the finished page on the desk. */
  async function showPaper(host, source) {
    const parsed = document.createElement('template');
    parsed.innerHTML = source;
    const main = parsed.content.querySelector('main');
    if (!main?.lastElementChild?.matches('footer')) throw new Error('Incomplete report');
    const [sheet, page] = await Promise.all([style(), rebuild(main)]);
    if (!host.isConnected || host.shadowRoot) return;
    const body = document.createElement('div');
    body.className = 'customer-report';
    body.lang = /^\s*<!doctype html>\s*<html lang="([a-z]{2})"/i.exec(source)?.[1] || '';
    body.append(page);
    const shadow = host.attachShadow({ mode: 'open' });
    shadow.adoptedStyleSheets = [sheet];
    shadow.append(body);
  }

  // ---- periods --------------------------------------------------------------------------------
  const monthYear = new Intl.DateTimeFormat('en-GB', { month: 'long', year: 'numeric', timeZone: 'UTC' });
  const browserZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  const monthIn = (at, timeZone) => {
    const parts = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone, year: 'numeric', month: '2-digit' }).formatToParts(new Date(at)).map((p) => [p.type, p.value]));
    return `${parts.year}-${parts.month}`;
  };
  const addMonths = (month, n) => new Date(Date.UTC(Number(month.slice(0, 4)), Number(month.slice(5)) - 1 + n, 1)).toISOString().slice(0, 7);
  const quarterOf = (month) => `${month.slice(0, 4)}-Q${Math.ceil(Number(month.slice(5)) / 3)}`;
  /** The last month of a period. */
  const lastMonth = (period) => period[5] === 'Q' ? `${period.slice(0, 4)}-${String(period[6] * 3).padStart(2, '0')}` : period;
  const quarterly = (r) => r.delivery?.frequency === 'quarterly';
  const periodFor = (r, month) => quarterly(r) ? quarterOf(month) : month;
  const words = (period) => period[5] === 'Q' ? `Quarter ${period[6]}, ${period.slice(0, 4)}` : monthYear.format(new Date(`${period}-01T00:00:00Z`));
  const shortWords = (period) => period[5] === 'Q' ? `quarter ${period[6]}` : words(period).split(' ')[0];
  const running = (r, period) => lastMonth(period) >= monthIn(clock.now(), r.timeZone);
  /** The period that the next scheduled email covers. */
  const planned = (r) => r.nextAt && periodFor(r, addMonths(monthIn(r.nextAt, r.timeZone), quarterly(r) ? -3 : -1));

  const day = (at, timeZone) => new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone }).format(new Date(at));
  const moment = (at, timeZone) => {
    const date = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone }).format(new Date(at));
    return `${date}, ${new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', timeZone }).format(new Date(at))}`;
  };

  // ---- what the page shows --------------------------------------------------------------------
  const ICONS = {
    ok: '<circle cx="12" cy="12" r="9"/><path d="m8 12.5 2.7 2.7L16 9.5"/>',
    wait: '<path d="M12 3 4 6v5c0 5 3.4 8.4 8 10 4.6-1.6 8-5 8-10V6Z"/><path d="M12 8v4.5M12 15.5v.4"/>',
    error: '<path d="M12 3.5 21.5 20h-19Z"/><path d="M12 10v4.5M12 17v.4"/>',
    quiet: '<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>',
    back: '<path d="m14 6-6 6 6 6"/>', next: '<path d="m10 6 6 6-6 6"/>',
  };
  const icon = (name) => new ui.Markup(`<svg class="nav-icon is-${name}" viewBox="0 0 24 24" aria-hidden="true">${ICONS[name]}</svg>`);
  const state = (tone, text) => html`<span class="rp-state is-${tone}">${icon(tone)}${text}</span>`;
  const people = (list) => list.length === 1 ? list[0] : `${list.length} people`;
  const textButton = (label, action, data) => html`<button type="button" class="link-button" data-action="${action}"${data && html` data-id="${data}"`}>${label}</button>`;

  /** The report on the own certificates exists before anybody saved it. */
  const unsaved = () => ({ id: 'own', own: true, customer: 'Management report', scope: 'all', domains: [], language: 'en', timeZone: browserZone(), paper: 'a4', annex: false, showTargets: false, sends: [] });

  function select(list, params) {
    const own = list.reports.find((r) => r.own);
    const solo = !list.reports.some((r) => !r.own);
    const rows = solo ? [own || unsaved()] : list.reports;
    const chosen = rows.find((r) => r.id === (params.id || params.keep));
    const zone = (chosen || rows[0]).timeZone;
    const now = monthIn(clock.now(), zone);
    const first = Date.parse(list.recordsFrom) > 0 ? monthIn(list.recordsFrom, zone) : now;
    const complete = addMonths(now, -1);
    const asked = params.period ? lastMonth(params.period) : params.month;
    let month = asked || (complete < first ? now : complete);
    if (!quarterly(chosen || rows[0]) && month > now) month = now;
    const ordered = [...rows].sort((a, b) => order(a, month) - order(b, month) || a.customer.localeCompare(b.customer));
    const report = chosen || ordered[0];
    return { solo, rows: ordered, report, month, now, first, period: params.id && params.period ? params.period : periodFor(report, month) };
  }
  const sendOf = (r, period) => r.sends.find((s) => s.period === period);
  function order(r, month) {
    const rank = { held: 0, failed: 1, unknown: 2, due: 3, queued: 3, sent: 4 }[sendOf(r, periodFor(r, month))?.state];
    return r.teamMissing ? 0 : rank ?? 5;
  }

  function badge(r, period) {
    if (r.teamMissing) return state('error', 'Team deleted');
    const s = sendOf(r, period);
    if (s) return { held: () => state('wait', 'Held'), failed: () => state('error', s.refused ? 'Refused' : 'Not sent'), unknown: () => state('wait', 'Not certain'),
      due: () => state('quiet', 'On its way'), queued: () => state('quiet', 'On its way'), sent: () => state('ok', `Sent ${day(s.at, r.timeZone)}`) }[s.state]();
    return planned(r) === period ? state('quiet', `Goes out ${day(r.nextAt, r.timeZone)}`) : state('quiet', running(r, period) ? 'So far' : 'Not sent');
  }
  function finding(r, period) {
    const s = sendOf(r, period);
    if (s && s.state !== 'due') {
      const f = s.finding;
      return !f.known ? '' : [f.interruptions && count(f.interruptions, 'interruption'), f.expired && `${f.expired} not replaced in time`, f.retried && !f.interruptions && count(f.retried, 'second attempt'),
        f.open && count(f.open, 'open point'), f.asks && count(f.asks, 'request')].filter(Boolean).join(', ') || 'No interruption';
    }
    return r.certificates === undefined ? '' : count(r.certificates, 'certificate');
  }

  // One document is read again only when something about it changed, or after five minutes.
  let kept = null;
  const forget = () => { kept = null; };
  async function read(list, { report: r, period }) {
    const key = JSON.stringify([V.app.session?.activeTenantId, r, period, list.provider.revision]);
    if (kept?.key === key && clock.now() - kept.at < 5 * 60 * 1000) return kept.value;
    let value;
    try {
      value = r.teamMissing ? { problem: 'The team chosen for this report no longer exists.' }
        : await api.call('customerReport', { params: { id: r.id }, query: { period, ...(r.id === 'own' && { timeZone: r.timeZone }) } });
    } catch (error) {
      if ([401, 503].includes(error.status) || error.unreachable) throw error;
      return { problem: V.forms.explain(error, { write: false }) };
    }
    kept = { key, value, at: clock.now() };
    return value;
  }

  const hash = (r, period) => `#reports/${r.id}/${period}`;
  const waitsForCause = (r, doc) => !doc.problem && !r.delivery?.sendUnexplained && !['sent', 'unknown', 'queued'].includes(doc.send?.state) && doc.interruptions?.some((i) => !i.explained);

  /** One sentence on where this report stands, and the one thing to do about it. */
  function standing({ report: r, period }, doc) {
    const s = doc.send, to = r.delivery?.recipients || [];
    const act = (label, action, tone = 'primary') => may('manage') && button(label, { action, tone });
    if (r.teamMissing) return ['error', 'Its team was deleted. Choose the certificates of this customer again.', act('Choose certificates…', 'report-certificates')];
    if (doc.problem) return ['error', doc.problem, button('Try again', { action: 'reload-view' })];
    if (s?.state === 'queued' || s?.state === 'due') return ['quiet', s.reason && s.nextAt ? html`${s.reason} VERNIMP tries again at ${moment(s.nextAt, r.timeZone)}.` : 'On its way to the mail server.',
      s.state === 'queued' && s.reason && s.nextAt ? act('Send now…', 'report-send', '') : ''];
    // Without the copy, the document below is a new one.
    const gone = s?.customer && s.customer !== r.customer ? ` It was made for ${s.customer}. Below is a new report.` : s?.copied ? ' It had other certificates. Below is a new report.' : ' No copy is kept. Below is a new report.';
    if (s?.state === 'sent') return ['ok', doc.copy ? `Sent on ${moment(s.at, r.timeZone)}, to ${people(s.recipients)}. This is the exact copy.` : `Sent on ${moment(s.at, r.timeZone)}.${gone}`, act('Send again…', 'report-send', '')];
    if (s?.state === 'unknown') return ['wait', `The mail server may have accepted it on ${moment(s.at, r.timeZone)}. Ask a recipient before you send it again.${doc.copy ? '' : gone}`, act('Send again…', 'report-send', '')];
    if (running(r, period)) return ['quiet', `${words(period)} is not over yet. This is the report so far.`, ''];
    if (waitsForCause(r, doc)) return ['wait', s?.state === 'held' ? 'Held: it reports an interruption, but not the cause.' : 'It reports an interruption, but not the cause.', act('Explain the cause…', 'report-cause')];
    if (s?.state === 'failed') return s.refused
      ? ['error', `The mail server refused ${s.refused} on ${moment(s.at, r.timeZone)}. Nobody received the report.`, act('Correct the address…', 'report-send')]
      : ['error', s.reason, act('Send again…', 'report-send')];
    if (planned(r) === period) return ['quiet', `Goes out on ${moment(r.nextAt, r.timeZone)}, to ${people(to)}.`, act('Send report…', 'report-send')];
    return ['quiet', to.length ? `Not sent. Ready for ${people(to)}.` : 'Not sent. No recipient is entered.', act('Send report…', 'report-send')];
  }

  const isFirst = (view) => view.solo && may('manage') && !api.isSample() && !view.report.delivery?.recipients.length && !view.report.sends.length;

  function says(view, doc) {
    const { report: r, period, solo } = view;
    if (isFirst(view) && !doc.problem) return html`<header class="rp-says is-first"><div><h2 id="report-first-title">This is your first report</h2>
        <p>It covers ${words(period)}${running(r, period) ? ' so far' : ''}. Nobody receives it yet.</p></div><div id="report-first"></div></header>`;
    const [tone, text, act] = standing(view, doc);
    const files = !api.isSample() && !doc.problem;
    return html`<header class="rp-says"><div><h2>${solo ? words(period) : r.customer}</h2><p>${icon(tone)}<span>${text}</span></p></div>
      <div class="actions">${files && html`${button('PDF', { action: 'report-file', data: { kind: 'customerReportPDF' } })}${button('CSV', { action: 'report-file', data: { kind: 'customerReportCSV' } })}`}${act}</div></header>`;
  }

  function row(view, r, period, label) {
    return html`<li><a href="${hash(r, period)}" data-report-link ${r.id === view.report.id && period === view.period && html`aria-current="true"`}><b>${label}</b>${badge(r, period)}<small>${finding(r, period)}</small></a></li>`;
  }
  function listing(view, params) {
    const { solo, rows, report: r, month, now, first } = view;
    if (solo) {
      const months = [];
      for (let m = now; m >= first && months.length < 13; m = addMonths(m, -1)) if (m !== now || first === now) months.push(m);
      const periods = [...new Set([...months.map((m) => periodFor(r, m)), ...r.sends.map((s) => s.period), view.period])].sort((a, b) => lastMonth(b).localeCompare(lastMonth(a)));
      return html`<section class="panel panel-flush rp-list" aria-label="Months"><ul class="rp-rows">${periods.map((p) => row(view, r, p, words(p)))}</ul></section>`;
    }
    const jump = quarterly(r) && params.id ? 3 : 1;
    const step = (to, label, name, off) => off ? html`<span></span>`
      : html`<a class="button" data-report-link data-step="${name}" aria-label="${label}" href="${params.id ? hash(r, periodFor(r, to)) : `#reports?month=${to}`}">${icon(name)}</a>`;
    return html`<section class="panel panel-flush rp-list" aria-label="Reports of the month"><div class="rp-month">
        ${step(addMonths(month, -jump), 'Previous month', 'back', month <= first)}<h2>${words(month)}</h2>${step(addMonths(month, jump), 'Next month', 'next', month >= now)}</div>
      <ul class="rp-rows">${rows.map((x) => row(view, x, x.id === r.id ? view.period : periodFor(x, month), x.customer))}</ul></section>`;
  }

  const covers = (r) => r.scope === 'names' ? `with names under ${r.domains.slice(0, 2).join(', ')}${r.domains.length > 2 ? ` and ${r.domains.length - 2} more` : ''}` : r.scope === 'team' ? 'of one team' : '';
  function side(view, data) {
    const { report: r, solo } = view, d = r.delivery, doc = data.document, change = may('manage') && !api.isSample();
    const often = d?.frequency || 'never';
    const open = !doc.problem && !doc.copy;
    const others = r.sends.filter((s) => s.period !== view.period);
    return html`<aside class="panel rp-side" aria-label="Settings of this report">
      <section><div class="rp-part"><h2>${{ monthly: 'Every month', quarterly: 'Every quarter', never: 'Sending' }[often]}</h2>${change && textButton('Change…', 'report-plan')}</div>
        <dl class="rp-pairs"><dt>To</dt><dd>${d?.recipients.length ? d.recipients.map((x) => html`<span>${x.split('@')[0]}@<wbr />${x.split('@')[1]}</span>`) : 'Nobody yet'}</dd>
          <dt>When</dt><dd>${often === 'never' ? 'Only when you send it' : `Day ${d.day} of the next ${often === 'monthly' ? 'month' : 'quarter'}, 08:00`}</dd>
          <dt>Report</dt><dd>${languages[r.language]}, ${papers[r.paper]}${r.annex ? ', with all certificates' : ''}</dd>
          ${often !== 'never' && html`<dt>Interruption</dt><dd>${d.sendUnexplained ? 'Sent without waiting' : 'Held until the cause is explained'}</dd>`}</dl>
        ${change && open && html`<div class="rp-links">${doc.interruptions?.length > 0 && doc.cause && textButton('Change the explanation…', 'report-cause')}${textButton(doc.message ? 'Change the message…' : 'Add a message…', 'report-message')}</div>`}</section>
      ${!r.own && html`<section><div class="rp-part"><h2>Certificates</h2>${change && textButton('Change…', 'report-certificates')}</div>
        <p>${count(r.certificates, 'certificate')} ${covers(r)}</p>
        ${r.partial > 0 && html`<p class="muted">${count(r.partial, 'certificate')} left out, because only some of ${r.partial === 1 ? 'its' : 'their'} names belong to this customer.</p>`}</section>`}
      <section>${!solo && others.length > 0 && html`<h2>${quarterly(r) ? 'Other quarters' : 'Other months'}</h2><dl class="rp-pairs">${others.slice(0, 12).map((s) => html`<dt><a href="${hash(r, s.period)}" data-report-link>${words(s.period)}</a></dt><dd>${badge(r, s.period)}</dd>`)}</dl>`}
        <p class="muted">Copies are kept ${data.keepDays ? `for ${count(data.keepDays, 'day')}` : 'without limit'}. ${change && textButton('Change…', 'report-retention')}</p></section>
      ${change && html`<section class="rp-links">${textButton('Sender and logo…', 'report-sender')}${solo && textButton('Report for a customer instead…', 'report-add')}${!r.own && textButton('Delete this report…', 'report-delete')}</section>`}
    </aside>`;
  }

  function headline({ solo, rows, report: r, month }) {
    if (solo) {
      const held = r.sends.find((s) => s.state === 'held' || s.state === 'failed');
      if (held) return `The report for ${shortWords(held.period)} waits for you.`;
      const last = r.sends.find((s) => s.state === 'sent');
      return last ? `The report for ${shortWords(last.period)} went out.` : 'VERNIMP writes one report a month from what it recorded.';
    }
    const states = rows.map((x) => [x, sendOf(x, periodFor(x, month))?.state]);
    const sent = states.filter(([, s]) => s === 'sent').length;
    const wait = states.filter(([x, s]) => x.teamMissing || ['held', 'failed', 'unknown'].includes(s)).length;
    const none = states.filter(([x, s]) => !s && !x.teamMissing && !x.delivery?.recipients.length).length;
    return `${sent} of ${count(rows.length, 'report')} for ${shortWords(month)} went out. ${wait ? `${wait} ${wait === 1 ? 'waits' : 'wait'} for you` : 'Nothing waits for you'}${none ? `, ${none} ${none === 1 ? 'has' : 'have'} no recipient` : ''}.`;
  }

  /** The kinds of report. */
  const tabs = (active) => V.ui.tabs('Kinds of report', [
    { href: '#reports', label: 'Reports to send', current: active === 'reports' },
    ...(api.isSample() ? [] : [{ href: '#reports/weekly', label: 'Weekly mail', current: active === 'weekly' }]),
    { href: '#reports/inventory', label: 'All certificates', current: active === 'inventory' }]);

  // ---- dialogs --------------------------------------------------------------------------------
  const current = () => V.current.data;
  const chosen = () => current().view.report;
  const inLanguage = (r) => `in ${languages[r.language]}`;

  /**
   * One form in a dialog. It asks before a changed text is thrown away.
   * report and again: when somebody else changed this report, again opens the dialog for the report
   * as it is now, with what was typed. It returns false if the text has no place there any more.
   */
  let returned = null;
  function dialog(heading, spec, { description, onClose, report, again } = {}) {
    const { typed = {}, notice } = returned || {};
    returned = null;
    const root = ui.openEditor(heading, { description, onClose });
    const fields = (v) => (typeof spec.fields === 'function' ? spec.fields(v) : spec.fields).map((f) => f.name in typed ? { ...f, value: typed[f.name] } : f);
    const form = V.forms.mount($('#form-host', root), { id: 'report-form', labelledBy: 'modal-title', onCancel: () => ui.requestModalClose(), ...spec, start: { ...spec.start, ...typed }, fields,
      intro: html`${notice && html`<p class="notice" id="report-changed" tabindex="-1">${notice}</p>`}${spec.intro}`,
      async onSubmit(v, tools) {
        try {
          return await spec.onSubmit(v, tools);
        } catch (error) {
          if (!again || ![404, 409].includes(error.status) || !await changed(report)) throw error;
          await reopen(report, again, Object.fromEntries(Object.entries(v).filter(([name, value]) => name in typed || JSON.stringify(value) !== JSON.stringify(opened[name]))));
          return V.forms.CANCELLED;
        }
      } });
    const opened = form.values();
    if (Object.keys(typed).length) root.dispatchEvent(new Event('change')); // Closing asks first.
    if (notice) $('#report-changed', root).focus();
    else ui.focusEditor(root);
    return root;
  }
  const same = (r, x) => r.id === x.id || !!r.own && !!x.own;
  /** Whether somebody else changed or deleted a report since it was read. */
  async function changed(r) {
    const { reports } = await api.call('customerReports').catch(() => ({ reports: [r] })); // Then the first answer is shown.
    return reports.find((x) => same(r, x))?.revision !== r.revision;
  }
  async function reopen(before, again, typed) {
    closeModal();
    ui.hideToast();
    forget();
    await V.app.reload();
    const r = chosen(), there = same(before, r), to = r.delivery?.recipients || [];
    const nothing = 'Nothing was saved or sent.';
    returned = { typed, notice: r.own ? `Somebody changed this report while the dialog was open. ${nothing} Check it and confirm again.`
      : `Somebody changed this report while the dialog was open. ${nothing} It is now for ${r.customer}${covers(r) && `, covers the certificates ${covers(r)}`}${to.length ? `, and goes to ${to.join(', ')}` : ''}. Check it and confirm again.` };
    if (there && await again() !== false) return;
    returned = null;
    const why = there ? 'Somebody changed this report in the meantime.' : 'Somebody deleted this report in the meantime.';
    const text = typed.cause || typed.message;
    if (!text) return toast(`${why} ${nothing}`, { tone: 'warning' });
    const root = dialog('Your text was not saved', { intro: html`<p>${why} ${there ? 'This text has no place in it any more.' : ''} Copy it if you still need it.</p>`, submit: 'Close',
      fields: [{ name: 'text', label: 'What you wrote', type: 'textarea', flag: false, rows: 5, value: text }], onSubmit: async () => {}, onSuccess: () => closeModal() });
    $('#report-form-cancel', root).remove();
  }
  let refreshed; // The page after the last save. A dialog opened before that would act on the old report.
  async function done(message) {
    closeModal();
    forget();
    await (refreshed = V.app.reload());
    if (message) toast(message, { tone: 'success' });
  }

  /** Saves the report with some values changed. The first save of the own report creates it. */
  function save(r, change) {
    const { revision, customer, scope, teamId, domains, language, timeZone, showTargets, own, paper, annex, delivery, seenRecipients } = { ...r, ...change };
    const body = { ...(revision && { revision }), customer, scope, language, timeZone, showTargets, own, paper, annex, ...(delivery && { delivery }), ...(seenRecipients && { seenRecipients }), ...(scope === 'team' && { teamId }), ...(scope === 'names' && { domains }) };
    return revision ? api.call('updateCustomerReport', { params: { id: r.id }, body }) : api.call('createCustomerReport', { body, idempotencyKey: api.newKey() });
  }
  const saved = async (r) => r.revision ? r : Object.assign(r, follow(await save(r, {})));
  /** The own report gets its address when it is saved for the first time. */
  function follow(r) {
    if (V.current.params.id === 'own') {
      V.current.params = { ...V.current.params, id: r.id };
      history.replaceState(null, '', hash(r, V.current.params.period || current().view.period));
      V.current.hash = location.hash;
    }
    return r;
  }

  const addresses = (list) => list.join('\n').split(/[\s,;]+/).filter(Boolean);
  const badAddress = (list) => addresses(list).find((x) => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(x));
  const checkAddresses = (list) => badAddress(list) ? `${badAddress(list)} is not a complete address.` : '';
  const toField = (value, more) => ({ name: 'recipients', label: 'To', type: 'list', rows: 2, required: true, requiredText: 'Enter at least one address.', value, placeholder: 'name@example.test',
    hint: 'One address per line. All recipients see each other.', validate: checkAddresses, ...more });
  const channelField = (channels, value) => channels.length > 1 && { name: 'channelId', label: 'Mail server', type: 'select', required: true,
    value: channels.some((c) => c.id === value) ? value : channels[0].id, options: channels.map((c) => ({ value: c.id, label: c.name })) };

  /** Continues with the mail servers. Without one, it is set up here first. */
  async function withMailServer(address, then, { submit = 'Save and continue', ...to } = { label: 'Recipients of alerts', hint: 'Only for alerts that you send through this server. Each report has its own recipients.' }) {
    const channels = (await api.call('notificationChannels')).channels.filter((c) => c.kind === 'smtp');
    if (channels.length) return then(channels);
    const { kinds } = await api.call('notificationKinds');
    const form = V.notificationPieces.channelForm(kinds.filter((k) => k.id === 'smtp'), null, { labelledBy: 'modal-title', onSaved: async (channel) => { closeModal(); await then([channel]); } });
    const preset = { name: 'Mail server', smtp_port: 587, smtp_tls_mode: 'starttls', smtp_to: address ? [address] : undefined };
    dialog('How VERNIMP sends mail', { ...form, id: 'report-form', submit,
      fields: (v) => form.fields({ ...v, kind: 'smtp' }).filter((f) => f.name !== 'kind').map((f) => ({ ...f, value: f.value ?? preset[f.name],
        ...(f.name === 'smtp_to' && to) })),
      onSubmit: (v, tools) => form.onSubmit({ ...v, kind: 'smtp' }, tools) }, { description: 'Needed once, for reports and alerts.' });
  }

  /** What has to exist before a report can be sent: a sender, unless it is the own report, and a mail server. */
  function prepare(r, then) {
    const go = () => withMailServer(r.delivery?.recipients[0], then);
    return r.own || current().provider.name ? go() : senderDialog(go);
  }
  /** Reads another report into the same page: the place in the list stays. */
  async function visit(to) {
    const [path, query] = to.slice(1).split('?'), [, id = '', period = ''] = path.split('/');
    history.pushState(null, '', to);
    V.current.token++;
    Object.assign(V.current, { hash: location.hash, params: { id, period, month: new URLSearchParams(query).get('month') || '' }, pendingRead: null });
    ui.hideToast();
    $('.rp-doc')?.setAttribute('aria-busy', 'true');
    await V.app.reload();
  }

  const register = (name, fn) => V.actions.register(name, async (el) => { await refreshed; return fn(el); });

  function causeDialog() {
    const { view, document: doc } = current(), r = view.report, list = doc.interruptions;
    const held = doc.send?.state === 'held';
    const at = (t) => `${day(t, r.timeZone)}, ${new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', timeZone: r.timeZone }).format(new Date(t))}`;
    const line = (t, text) => html`<li><time datetime="${t}">${at(t)}</time><span>${text}</span></li>`;
    if (!list?.length) return false;
    const known = html`<p class="muted">What VERNIMP recorded:</p>${list.map((i) => html`${list.length > 1 && html`<h3 class="form-section-title">${i.name}</h3>`}<ul class="rp-known">
        ${i.tried && line(i.tried, 'The first attempt to replace the certificate failed.')}${line(i.expired, 'The old certificate expired.')}${i.found && line(i.start, 'A check saw it in use for the first time after that.')}
        ${i.end ? line(i.end, 'It was replaced.') : i.until ? line(i.until, i.left ? 'It left this report.' : 'A check saw it for the last time.') : html`<li><span></span><span>It is not repaired yet.</span></li>`}</ul>`)}`;
    // A service that was interrupted twice has one name.
    const named = (i, n) => i.labelled && list.findIndex((x) => x.name === i.name) === n;
    const example = r.language === 'de' ? 'das Kundenportal' : 'the customer portal';
    dialog(list.length === 1 ? `Why ${list[0].name.replaceAll('.', '.\u200b')} showed an expired certificate` : `Why ${list.length} services showed an expired certificate`, {
      intro: known, submit: held ? 'Save and send report' : 'Put into the report',
      fields: [
        ...list.map((i, n) => named(i, n) && { name: `label ${i.key}`, label: new Set(list.map((x) => x.name)).size === 1 ? 'What readers call this service' : `What readers call ${i.name}`, type: 'text', value: i.label,
          hint: `As in a sentence, for example “${example}”. Without it, the report uses the address. Only this report shows it.`,
          validate: (v) => v.length > 60 ? 'Use at most 60 characters.' : '' }).filter(Boolean),
        { name: 'cause', label: `Cause and what you changed, ${inLanguage(r)}`, type: 'textarea', rows: 5, required: true, requiredText: 'Write what happened and what you changed.', value: doc.cause,
          validate: (v) => v.length > 1000 ? 'Use at most 1,000 characters.' : '', ...(held && { hint: `The report then goes to ${people(r.delivery.recipients)}.` }) },
      ],
      async onSubmit(v) {
        const labels = Object.fromEntries(list.flatMap((i, n) => named(i, n) ? [[i.key, v[`label ${i.key}`]]] : []));
        const { id, revision } = await saved(r);
        return api.call('saveCustomerReportNote', { params: { id }, body: { revision, period: view.period, cause: v.cause, covers: list.map((i) => i.key), labels } });
      },
      onSuccess: () => done(held ? 'The report is on its way.' : 'The explanation is in the report.'),
    }, { report: r, again: causeDialog });
    if (!$('#report-changed')) $('#report-form-cause')?.focus();
  }
  register('report-cause', causeDialog);

  function messageDialog() {
    const { view, document: doc } = current(), r = view.report;
    if (doc.copy || doc.problem) return false;
    dialog('Message in this report', {
      submit: 'Put into the report',
      fields: [{ name: 'message', label: `Text, ${inLanguage(r)}`, type: 'textarea', rows: 5, value: doc.message, hint: `It appears once, in the report for ${words(view.period)}.`,
        validate: (v) => v.length > 2000 ? 'Use at most 2,000 characters.' : '' }],
      async onSubmit(v) {
        const { id, revision } = await saved(r);
        return api.call('saveCustomerReportNote', { params: { id }, body: { revision, period: view.period, message: v.message } });
      },
      onSuccess: () => done(),
    }, { report: r, again: messageDialog });
  }
  register('report-message', messageDialog);

  const planDialog = (r, channels, recipients) => {
    const d = r.delivery, regular = (v) => v.frequency !== 'never';
    dialog('Send this report regularly', {
      submit: 'Save', columns: false,
      fields: (v) => [
        toField(recipients || d?.recipients || [], { required: (v.frequency ?? d?.frequency ?? 'monthly') !== 'never' }),
        { name: 'frequency', label: 'How often', type: 'select', flag: false, required: true, half: true, value: d?.frequency || 'monthly', options: [
          { value: 'monthly', label: 'Every month' }, { value: 'quarterly', label: 'Every quarter' }, { value: 'never', label: 'Only when I send it' }] },
        { name: 'day', label: 'Day of the next month, at 08:00', type: 'number', flag: false, half: true, required: true, min: 1, max: 28, value: d?.day ?? 1, showWhen: regular },
        { name: 'language', label: 'Language', type: 'select', flag: false, half: true, required: true, value: r.language, options: Object.entries(languages).map(([value, label]) => ({ value, label })) },
        { name: 'paper', label: 'Paper', type: 'select', flag: false, half: true, required: true, value: r.paper, options: Object.entries(papers).map(([value, label]) => ({ value, label })) },
        channelField(channels, d?.channelId),
        { name: 'annex', label: 'Attach the list of all certificates', type: 'checkbox', value: r.annex },
        { name: 'hold', label: 'Hold the report after an interruption', type: 'checkbox', value: !d?.sendUnexplained, hint: 'It waits until you explain the cause. You get one alert.', showWhen: regular },
        { name: 'timeZone', label: 'Time zone', type: 'text', required: true, advanced: true, value: r.timeZone, list: Intl.supportedValuesOf?.('timeZone'), hint: 'Months begin at midnight here. UTC or a name such as Europe/Vienna.' },
        { name: 'showTargets', label: 'Name the systems in the CSV file', type: 'checkbox', advanced: true, value: r.showTargets, hint: 'Leave it off if the names under Systems are internal.' },
      ].filter(Boolean),
      redrawOn: ['frequency'],
      onSubmit: (v) => save(r, { language: v.language, paper: v.paper, annex: v.annex, timeZone: v.timeZone, showTargets: v.showTargets,
        delivery: { frequency: v.frequency, day: v.day ?? d?.day ?? 1, channelId: v.channelId || channels[0]?.id || d?.channelId || '', recipients: addresses(v.recipients), sendUnexplained: v.hold === undefined ? !!d?.sendUnexplained : !v.hold } }),
      onSuccess: (result) => { follow(result); return done(result.nextAt ? `Saved. The next report goes out on ${moment(result.nextAt, result.timeZone)}.` : 'Saved.'); },
    }, { report: r, again: () => planDialog(chosen(), channels) });
  };
  register('report-plan', () => {
    const r = chosen();
    return prepare(r, (channels) => planDialog(r, channels));
  });

  /** Everything after an answer of the mail server that is not a plain yes. */
  function refusal(result, otherwise = 'The mail server did not accept the report.') {
    const error = new api.ApiError(result.cause?.summary || otherwise, { status: 400 });
    if (result.refused) Object.assign(error, { field: 'recipients', fieldMessage: `The mail server refused ${result.refused}.` });
    return error;
  }
  let testAddress = '';
  function testDialog(r, channels, period) {
    dialog('Send a test to me', {
      submit: 'Send test',
      fields: [toField(testAddress ? [testAddress] : [], { label: 'Your address', hint: 'The subject begins with TEST. Nobody else receives it.' }), channelField(channels, r.delivery?.channelId)].filter(Boolean),
      async onSubmit(v) {
        const { id, revision } = await saved(r);
        const result = await api.call('sendCustomerReport', { params: { id }, body: { revision, period, channelId: v.channelId || channels[0].id, recipients: addresses(v.recipients), subject: '', keep: false, test: true, fresh: false } });
        if (result.state !== 'sent') throw refusal(result);
        testAddress = addresses(v.recipients)[0];
      },
      onSuccess: () => done(`The mail server accepted the test for ${testAddress}.`),
    }, { report: r, again: () => testDialog(chosen(), channels, period) });
  }
  function sendDialog(channels) {
    const { view, document: doc } = current(), r = view.report, s = doc.send, d = r.delivery;
    const copy = doc.copy;
    const bad = s?.state === 'failed' && s.refused;
    let answered = false;
    const root = dialog(view.solo ? `Send the report for ${words(view.period)}` : `Send the report to ${r.customer}`, {
      submit: 'Send report',
      intro: s?.state === 'unknown' ? html`<p class="notice">The mail server may have accepted this report already. If it did, the recipients get it twice.</p>`
        : s?.state === 'sent' && !copy && html`<p class="notice">A report for this period was already sent on ${moment(s.at, r.timeZone)}. This one is written again from today’s records.</p>`,
      fields: [
        toField(copy ? s.recipients : d?.recipients || [], { validate: (list) => checkAddresses(list) || (bad && addresses(list).includes(bad) ? `The mail server refused ${bad}. Enter another address.` : '') }),
        { name: 'subject', label: 'Subject', type: 'text', required: true, flag: false, value: doc.subject, validate: (v) => v.length > 200 ? 'Use at most 200 characters.' : '' },
        channelField(channels, d?.channelId),
        { name: 'keep', label: 'Use these addresses next time as well', type: 'checkbox', value: !d?.recipients.length || !!bad },
        copy && { name: 'fresh', label: 'Write the report again from today’s records', type: 'checkbox', value: false, hint: 'Without this, the recipients get exactly the copy that was sent before.' },
      ].filter(Boolean),
      summary: html`<p class="muted">Attached: the report as PDF, and all records as CSV.</p>`,
      async onSubmit(v) {
        const { id, revision } = await saved(r);
        const result = await api.call('sendCustomerReport', { params: { id }, body: { revision, period: view.period, channelId: v.channelId || channels[0].id, recipients: addresses(v.recipients),
          subject: v.subject === doc.subject ? '' : v.subject, keep: v.keep, test: false, fresh: !!v.fresh,
          lastSend: s ? { id: s.id, state: s.state } : null } }) // What this person saw. A sending in the meantime needs a new decision.
          .catch((error) => { answered = error.status === 409; throw error; });
        answered = true;
        r.revision = result.revision; // Keeping the addresses is a change of the report.
        if (!['sent', 'unknown'].includes(result.state)) throw refusal(result);
        return result;
      },
      async onSuccess(result, v) {
        await done(result.state === 'sent' && `The mail server accepted the report for ${people(addresses(v.recipients))}.`);
        if (result.state === 'unknown') toast('The mail server did not confirm the report. It may have accepted it.', { tone: 'warning' });
      },
    }, { onClose: () => { if (answered) done(); }, report: r, again: () => sendDialog(channels) });
    const test = document.createElement('button');
    test.type = 'button';
    test.className = 'footer-lead';
    test.textContent = 'Send a test to me…';
    test.addEventListener('click', () => testDialog(r, channels, view.period));
    if (!copy) $('.form-actions', root).prepend(test);
  }
  register('report-send', () => prepare(chosen(), sendDialog));

  register('report-retention', () => {
    dialog('Copies of sent reports', {
      submit: 'Save',
      fields: [{ name: 'days', label: 'Keep copies', type: 'period', after: 'Delete after', min: 1, max: 36500, value: current().keepDays, hint: 'Each copy is the PDF and the CSV as they were sent. A shorter time deletes older copies within a minute. When a report was sent stays on record.' }],
      onSubmit: ({ days }) => api.call('saveReportRetention', { body: { days } }),
      onSuccess: () => done('Saved.'),
    });
  });

  // ---- customers ------------------------------------------------------------------------------
  const inTenant = () => !!V.app?.session?.activeTenantId;
  async function customerDialog(r) {
    const { teams } = await api.call('teams');
    const channels = r ? [] : (await api.call('notificationChannels')).channels.filter((c) => c.kind === 'smtp');
    const scope = r?.scope || 'names';
    // Who gets the report is part of the question whose certificates it shows.
    const known = r?.delivery?.recipients || [];
    dialog(r ? `Certificates of ${r.customer}` : 'Add a customer report', {
      submit: r ? 'Save' : 'Create report',
      fields: [
        { name: 'customer', label: 'Customer', type: 'text', required: true, requiredText: 'Enter the name of the customer.', value: r?.customer, hint: r && 'Printed on the report. If you enter another customer, the explanations and service names written so far are deleted.' },
        { name: 'scope', label: 'Certificates', type: 'select', required: true, flag: false, value: scope, options: [
          { value: 'names', label: 'All names under certain domains' }, { value: 'team', label: 'All certificates of a team' }, { value: 'all', label: inTenant() ? 'All certificates of this tenant' : 'All certificates on this server' }] },
        { name: 'domains', label: 'Domains of this customer', type: 'list', required: true, requiredText: 'Enter at least one domain.', value: r?.domains, placeholder: 'customer.example.test', showWhen: (v) => v.scope === 'names',
          hint: 'One per line. Only certificates whose names all belong to these domains are in the report.' },
        { name: 'teamId', label: 'Team', type: 'select', required: true, value: r?.teamMissing ? '' : r?.teamId, options: teams.map((t) => ({ value: t.id, label: t.name })), showWhen: (v) => v.scope === 'team' },
        ...(r ? [known.length && toField(known, { label: 'The report goes to', required: false,
          hint: 'One address per line. For another customer, enter their addresses. If you leave it empty, the report is not sent any more.' })].filter(Boolean) : [
          toField([], { label: 'Send every month to', required: false, hint: 'Leave it empty to read the report first.' }),
          { name: 'language', label: 'Language', type: 'select', flag: false, required: true, value: 'en', options: Object.entries(languages).map(([value, label]) => ({ value, label })) },
        ]),
      ],
      onSubmit(v) {
        const chosen = { customer: v.customer, scope: v.scope, teamId: v.teamId, domains: v.domains };
        const to = addresses(v.recipients || []);
        if (r) return save(r, { ...chosen, ...(known.length && { delivery: { ...r.delivery, recipients: to, ...(!to.length && { frequency: 'never' }) }, seenRecipients: known }) });
        const fresh = { language: v.language, timeZone: browserZone(), showTargets: false, own: false, paper: 'a4', annex: false };
        return save(fresh, { ...chosen, delivery: to.length ? { frequency: channels.length && current().provider.name ? 'monthly' : 'never', day: 1, channelId: channels[0]?.id || '', recipients: to, sendUnexplained: false } : undefined });
      },
      async onSuccess(result, v) {
        forget();
        closeModal();
        if (r) return done(known.length && !result.delivery.recipients.length ? 'Saved. The report is not sent by email any more.' : 'Saved.');
        const to = addresses(v.recipients);
        await visit(hash(result, current().view.month));
        toast(`The report for ${result.customer} is ready.`, { tone: 'success' });
        if (!to.length || result.delivery?.frequency === 'monthly') return;
        // Something is still missing before it can go out: the sender, a mail server or both.
        const finish = () => withMailServer(to[0], async ([channel]) => { await save(result, { delivery: { ...result.delivery, frequency: 'monthly', channelId: channel.id } }); await done(`The report for ${result.customer} goes out every month.`); });
        if (current().provider.name) return finish();
        senderDialog(finish);
      },
    }, r && { report: r, again: () => customerDialog(chosen()) });
  }
  register('report-add', () => customerDialog());
  register('report-certificates', () => customerDialog(chosen()));
  function deleteDialog() {
    const r = chosen(), copies = r.sends.filter((s) => s.copied).length;
    return V.approvals.perform({
      heading: `Delete the report for ${r.customer}`,
      body: html`<p>${copies ? `The ${copies === 1 ? 'copy' : `${copies} copies`} of sent reports and the` : 'The'} explanations of this customer are deleted as well. Certificates stay. The audit log keeps the name of the customer.</p>`,
      confirm: 'Delete', tone: 'danger', hasKey: false, request: () => ['deleteCustomerReport', { params: { id: r.id }, body: { revision: r.revision } }],
      done: 'Deleted.', after: () => { forget(); return visit('#reports'); },
      recover: (error) => error.status === 409 && { message: V.forms.explain(error), action: { label: 'Review again', async run() {
        forget();
        await V.app.reload();
        if (chosen().id === r.id) deleteDialog();
      } } },
    });
  }
  register('report-delete', deleteDialog);

  // ---- sender ---------------------------------------------------------------------------------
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
          holder.append(await rebuild(parsed.content.querySelector('svg')));
          holder.setAttribute('role', 'img');
          holder.setAttribute('aria-label', 'Stored logo');
          parts.push(holder);
        } else parts.push(await raster(stored.logo, 'Stored logo'));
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

  const senderForm = (provider) => ({
    submit: 'Save sender',
    fields: [
      { name: 'name', label: 'Name on every report', type: 'text', required: true, value: provider.name, autocomplete: 'organization' },
      { name: 'contact', label: 'Contact', type: 'text', value: provider.contact, hint: 'A person or a team, for example Service desk.' },
      { name: 'email', label: 'Email', type: 'text', value: provider.email, hint: 'Printed on the report. Answers go here.' },
      { name: 'phone', label: 'Phone', type: 'text', value: provider.phone },
      { name: 'website', label: 'Website', type: 'text', value: provider.website, placeholder: 'https://',
        validate: (value) => /^https:\/\/\S+$/.test(value) ? '' : 'Enter an address that starts with https://.' },
      { name: 'logo', label: 'Logo', type: 'text', enhance: (wrap) => logoField(provider, wrap),
        hint: 'PNG, JPEG or SVG up to 512 KB. An SVG must consist of shapes. Scripts, text elements and links to other files are refused.' },
    ],
    onSubmit: ({ logo, ...v }) => api.call('saveReportProvider', { body: { revision: provider.revision, ...v, ...(logo !== undefined && { logo }) } }),
  });
  const senderDialog = (then) => dialog('Sender and logo', { ...senderForm(current().provider), onSuccess: () => then ? then() : done('Saved. The next report carries it.') },
    { description: 'Printed at the top of every report.' });
  register('report-sender', () => { senderDialog(); });

  // ---- pages ----------------------------------------------------------------------------------
  register('report-file', async (el) => {
    const { view, document: doc } = current(), r = view.report;
    el.disabled = true;
    try {
      const { filename, blob } = await api.call('tenantFile', { params: { id: r.id, kind: el.dataset.kind, period: view.period },
        query: { ...(doc.copy ? { send: doc.send.id } : r.revision && { revision: r.revision }), ...(r.id === 'own' && { timeZone: r.timeZone }) } });
      const link = document.createElement('a');
      const url = URL.createObjectURL(blob);
      Object.assign(link, { download: filename, href: url }).click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      toast(V.forms.explain(error, { write: false }), { tone: 'error' });
    } finally {
      el.disabled = false;
    }
  });

  let watching;
  V.views.reports = {
    section: 'reports',
    title: 'Reports',
    // While a report is on its way, its state is read every two seconds.
    busy: ({ view }) => view.rows.some((r) => r.sends.some((s) => ['due', 'queued'].includes(s.state) && !(Date.parse(s.nextAt) > clock.now() + 60000))),
    async load(params) {
      const list = await api.call('customerReports');
      const view = select(list, params);
      params.keep = view.report.id; // It stays in view when its place in the list changes.
      return { ...list, view, document: api.isSample() ? { sample: true, interruptions: [] } : await read(list, view) };
    },
    render(data, params) {
      const { view, document: doc } = data;
      const open = view.solo || !!params.id;
      return html`<div class="rp-page ${open && !view.solo && 'is-open'}">${ui.title('Reports', headline(view), !view.solo && may('manage') && !api.isSample() && button('Add customer…', { action: 'report-add' }))}
        ${tabs('reports')}
        <div class="rp ${view.solo ? 'is-solo' : ''} ${open ? 'is-open' : ''}">${listing(view, params)}
          <section class="rp-doc" aria-label="Report">${!view.solo && html`<a class="all-settings rp-back" href="#reports?month=${view.month}" data-report-link>${icon('back')}Customer reports</a>`}
            ${says(view, doc)}
            <div class="rp-desk">${doc.html ? html`<div class="rp-paper is-${view.report.paper}" id="report-paper"></div>` : html`<p class="rp-none">${doc.sample ? 'The sample data has no document. Sign in to a server to read a report.' : 'There is no document to show.'}</p>`}</div></section>
          ${side(view, data)}</div></div>`;
    },
    bind(main, data) {
      watching?.disconnect();
      const { view, document: doc } = data;
      const paper = $('#report-paper', main), desk = $('.rp-desk', main);
      if (paper) {
        const width = view.report.paper === 'letter' ? 816 : 794;
        // The paper keeps its proportions. On a telephone it is a page for a telephone.
        watching = new ResizeObserver(([entry]) => {
          const phone = matchMedia('(max-width: 640px)').matches;
          paper.style.width = phone ? '100%' : `${width}px`;
          paper.style.zoom = phone ? 1 : Math.min(1, entry.contentRect.width / width);
        });
        watching.observe(desk);
        showPaper(paper, doc.html).catch(() => { paper.replaceWith(Object.assign(document.createElement('p'), { className: 'rp-none', textContent: 'The report could not be shown here. The PDF is complete.' })); });
      }
      // Another report is read into the same page: the place in the list and the focus stay.
      for (const link of main.querySelectorAll('[data-report-link]')) link.addEventListener('click', async (event) => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.button) return;
        event.preventDefault();
        const moved = matchMedia('(max-width: 900px)').matches, step = link.dataset.step;
        await visit(link.hash);
        if (step) ($(`[data-step="${step}"]`) || $('[data-step]'))?.focus({ preventScroll: true });
        if (moved && !step) window.scrollTo(0, 0);
      });
      const first = $('#report-first', main);
      if (first) V.forms.mount(first, {
        id: 'report-first-form', submit: 'Send every month', labelledBy: 'report-first-title',
        fields: [{ name: 'to', label: 'Send it every month to', type: 'text', flag: false, required: true, requiredText: 'Enter an address.', autocomplete: 'email', placeholder: 'name@example.test', validate: (v) => checkAddresses([v]) }],
        async onSubmit({ to }) {
          await withMailServer(to, async ([channel]) => {
            const result = follow(await save(view.report, { delivery: { frequency: 'monthly', day: 1, channelId: channel.id, recipients: addresses([to]), sendUnexplained: false } }));
            await done(`The first report goes out on ${moment(result.nextAt, result.timeZone)}.`);
          });
          return V.forms.CANCELLED;
        },
      });
    },
  };

  V.views['settings-reports'] = {
    section: 'settings',
    title: 'Customer reports',
    load: () => api.call('customerReports'),
    render: () => html`${V.settingsTitle('reports', 'Who sends the reports, as printed on each of them.', ui.linkButton('Open reports', '#reports'))}
      ${panel('Sender', html`<div id="form-host"></div>
        ${!may('manage') && html`<p class="notice">${roleReason('manage')} The values are shown, not editable.</p>`}`)}`,
    bind(root, { provider }) {
      const host = $('#form-host', root);
      V.forms.mount(host, { ...senderForm(provider), id: 'report-provider', labelledBy: 'panel-sender',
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

  V.customerReports = { tabs, icon, dialog, done, addresses, checkAddresses, withMailServer, refusal, browserZone };
})();
