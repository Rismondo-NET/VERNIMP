// Weekly mail: one mail to the operators with what the Overview says. It is a summary rule without filters.
// The server writes the mail; this page shows it, says whether the last one arrived, and turns it on or off.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, $, button, may, closeModal, toast } = ui;
  const { tabs, icon, dialog, done, addresses, checkAddresses, withMailServer, refusal, browserZone } = V.customerReports;
  const weekdays = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  const hours = Array.from({ length: 24 }, (_, h) => `${String(h).padStart(2, '0')}:00`);
  const often = { weekly: 'Every week', daily: 'Every day', monthly: 'Every month' };
  const usual = () => ({ frequency: 'weekly', weekday: 1, hour: 7, time_zone: browserZone() });
  const change = () => may('manage') && !api.isSample();
  const textButton = (label, action, id) => html`<button type="button" class="link-button" data-action="${action}" ${id && html`data-id="${id}"`}>${label}</button>`;

  // ---- the mail -------------------------------------------------------------------------------
  // Only these elements are built again, in a shadow tree. The styles are set one by one, because the console
  // allows no style attributes, and a link opens the page of this console.
  const known = new Set('h1 h2 p table tbody tr th td strong span br a'.split(' '));
  function rebuild(node, depth = 0) {
    if (node.nodeType !== 1) return document.createTextNode(node.nodeType === 3 ? node.textContent : '');
    if (node.localName === 'img') return picture(node);
    if (depth > 24 || !known.has(node.localName)) throw new Error('Unexpected mail structure');
    const copy = document.createElement(node.localName), style = node.dataset.style || '';
    if (node.className) copy.className = node.className;
    if (!/url\s*\(/i.test(style)) copy.style.cssText = style;
    for (const name of ['role', 'width', 'cellpadding', 'cellspacing', 'align', 'valign', 'scope']) if (node.hasAttribute(name)) copy.setAttribute(name, node.getAttribute(name));
    const page = node.localName === 'a' && /#[a-z][\w./?=&%-]*$/i.exec(node.getAttribute('href') || '');
    if (page) copy.setAttribute('href', page[0]);
    copy.append(...[...node.childNodes].map((child) => rebuild(child, depth + 1)));
    return copy;
  }
  // The mail carries its logo. The console allows no picture from inside a page, so it is drawn.
  function picture(node) {
    const [, data] = /^data:image\/png;base64,([a-z0-9+/=]+)$/i.exec(node.getAttribute('src')) || [];
    if (!data) throw new Error('Unexpected picture in the mail');
    const canvas = document.createElement('canvas');
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', node.alt);
    canvas.style.cssText = `display:block;width:${Number(node.getAttribute('width'))}px;height:${Number(node.getAttribute('height'))}px`;
    createImageBitmap(new Blob([Uint8Array.from(atob(data), (c) => c.charCodeAt(0))], { type: 'image/png' })).then((image) => {
      canvas.width = image.width;
      canvas.height = image.height;
      canvas.getContext('2d').drawImage(image, 0, 0);
    }).catch(() => canvas.replaceWith(node.alt));
    return canvas;
  }
  function showMail(host, source) {
    const parsed = document.createElement('template');
    // The policy of the console reports a style attribute even here. In a text the quotation mark is escaped.
    parsed.innerHTML = source.replaceAll(' style="', ' data-style="');
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(parsed.content.querySelector('style').textContent);
    const page = document.createElement('div');
    page.lang = 'en';
    page.append(rebuild(parsed.content.querySelector('table')));
    const shadow = host.attachShadow({ mode: 'open' });
    shadow.adoptedStyleSheets = [sheet];
    shadow.append(page);
  }

  // ---- what the page shows --------------------------------------------------------------------
  /** A summary without filters says everything. This is the mail. */
  const plain = (r) => r.delivery === 'summary' && !r.team_id && !r.environment && !r.certificate_ids?.length && !r.events.includes('expiry_digest');
  const isMail = (c) => c.kind === 'smtp';
  const mailOf = (r, channels) => channels.filter((c) => isMail(c) && r.channel_ids.includes(c.id));
  const recipients = (channels) => [...new Set(channels.flatMap((c) => c.settings.to || []))];
  const people = (list) => list.length === 1 ? list[0] : `${list.length} people`;
  const moment = (at, timeZone) => {
    const part = (options) => new Intl.DateTimeFormat('en-GB', { ...options, timeZone }).format(new Date(at));
    return `${part({ weekday: 'long' })}, ${part({ day: 'numeric', month: 'long' })}, ${part({ hour: '2-digit', minute: '2-digit' })}`;
  };
  const sentence = (text) => text && (/[.!?]$/.test(text) ? text : `${text}.`);

  async function read() {
    const [{ kinds }, { channels }, { rules }] = await Promise.all(['notificationKinds', 'notificationChannels', 'notificationRules'].map((name) => api.call(name)));
    const all = rules.filter(plain), rule = all.find((r) => mailOf(r, channels).length);
    return { kinds, channels, rules, rule, others: all.filter((r) => r !== rule), ...await api.call('overviewMail', { query: rule ? { rule: rule.id, channel: mailOf(rule, channels)[0].id } : {} }) };
  }

  /** What became of the last mail on each mail server of the rule. */
  const outcomes = ({ rule, channels, sends }) => sends.filter((s) => s.rule_id === rule?.id && mailOf(rule, channels).some((c) => c.id === s.channel_id));

  /** What became of the last mail, and the one thing to do about it. */
  function standing(data) {
    const { rule, channels, others } = data;
    const test = (tone = '') => change() && channels.some(isMail) && button('Send one now to me…', { action: 'weekly-send', tone });
    if (!rule) {
      const also = others.flatMap((r) => channels.filter((c) => r.channel_ids.includes(c.id)).map((c) => c.name));
      return ['quiet', 'The weekly mail is off', `${also.length ? `${also.join(' and ')} ${also.length === 1 ? 'gets' : 'get'} it as a message, nobody by mail.` : 'Nobody gets it.'} This is what it would say now.`,
        html`${test()}${change() && button(channels.some(isMail) ? 'Turn on…' : 'Set up mail and turn on…', { action: 'weekly-on', tone: 'primary' })}`];
    }
    const zone = rule.schedule.time_zone, states = outcomes(data);
    const find = (...wanted) => states.find((s) => wanted.includes(s.state));
    const next = `The next mail goes out on ${moment(rule.next_at, zone)}`;
    const stopped = find('parked'), open = find('unknown'), waits = find('retrying', 'sending', 'pending');
    if (stopped) return ['error', 'The last mail was not sent', html`${sentence(stopped.cause)} ${stopped.again_at && `VERNIMP sends a new one on ${moment(stopped.again_at, zone)}, or as soon as one to you gets through.`}`,
      html`${test()}${change() && button('Edit the mail server…', { action: 'edit-notification', data: { id: stopped.channel_id }, tone: 'primary' })}`];
    if (open) return ['wait', 'It is not known whether the last mail arrived', `The mail server did not confirm it on ${moment(open.at, zone)}. ${open.next_at ? `VERNIMP repeats the same mail once, on ${moment(open.next_at, zone)}.` : 'VERNIMP does not send it again.'} Send one to yourself to see whether mail gets through. ${next}.`, test('primary')];
    if (waits) return ['wait', 'The mail is on its way', html`${sentence(waits.cause)} ${waits.next_at && `VERNIMP tries again on ${moment(waits.next_at, zone)}.`}`, test('primary')];
    const last = states.map((s) => s.sent_at).filter(Boolean).sort().at(-1);
    return [last ? 'ok' : 'quiet', next, last ? `The mail server accepted the last one on ${moment(last, zone)}.` : 'None has gone out yet.', test('primary')];
  }

  function side({ rule, rules, channels, others }) {
    if (!rule) return '';
    const s = rule.schedule, mine = mailOf(rule, channels), rest = channels.filter((c) => !isMail(c) && rule.channel_ids.includes(c.id));
    const more = others.filter((r) => r.channel_ids.length).map((r) => r.name);
    const when = s.frequency === 'weekly' ? `${weekdays[s.weekday]}, ${hours[s.hour]}` : s.frequency === 'monthly' ? `Day ${s.day}, ${hours[s.hour]}` : hours[s.hour];
    return html`<aside class="panel rp-side" aria-label="Settings of the weekly mail">
      <section><div class="rp-part"><h2>${often[s.frequency]}</h2>${change() && textButton('Change…', 'weekly-plan')}</div>
        <dl class="rp-pairs"><dt>When</dt><dd><span>${when}</span><span class="muted">${s.time_zone.replaceAll('_', ' ')}</span></dd>
          ${rest.length > 0 && html`<dt>Also to</dt><dd>${rest.map((c) => html`<span>${c.name}</span>`)}</dd>`}</dl></section>
      ${mine.map((c) => html`<section><div class="rp-part"><h2>${mine.length > 1 ? c.name : 'Recipients'}</h2>${change() && textButton('Change…', 'edit-notification', c.id)}</div>
        <ul class="plain">${recipients([c]).map((x) => html`<li>${x.split('@')[0]}@<wbr />${x.split('@')[1]}</li>`)}</ul>
        ${rules.some((r) => r.delivery === 'immediately' && r.channel_ids.includes(c.id)) && html`<p class="muted">They get the alerts as well.</p>`}</section>`)}
      ${(more.length > 0 || change()) && html`<section class="rp-links">${more.length > 0 && html`<a href="#settings/notifications">${more.length === 1 ? 'Another summary' : 'Other summaries'}: ${more.join(', ')}</a>`}
        ${change() && textButton('Turn off…', 'weekly-off')}</section>`}
    </aside>`;
  }

  V.views['weekly-mail'] = {
    section: 'reports',
    title: 'Reports',
    busy: ({ rule, sends }) => sends.some((s) => s.rule_id === rule?.id && ['pending', 'sending'].includes(s.state)),
    load: read,
    render(data) {
      const [tone, heading, text, actions] = standing(data);
      return html`<div class="rp-page">${ui.title('Reports', 'One mail that says whether anything needs you, what was done, and what comes next.')}
        ${tabs('weekly')}
        <div class="rp is-mail is-open"><section class="rp-doc" aria-label="Weekly mail">
            <header class="rp-says"><div><h2>${heading}</h2><p>${icon(tone)}<span>${text}</span></p></div><div class="actions">${actions}</div></header>
            <div class="rp-desk">${data.mail ? html`<p class="rp-subject"><span>${data.rule ? 'If it went out now' : 'Subject'}</span><b>${data.mail.subject}</b></p><div class="rp-mail" id="weekly-mail"></div>`
              : html`<p class="rp-none">The sample data has no mail. Sign in to a server to read it.</p>`}</div></section>
          ${side(data)}</div></div>`;
    },
    bind(main, { mail }) {
      const host = $('#weekly-mail', main);
      if (!host) return;
      try {
        showMail(host, mail.html);
      } catch {
        host.replaceWith(Object.assign(document.createElement('pre'), { className: 'rp-mail', textContent: mail.text }));
      }
    },
  };

  // ---- dialogs --------------------------------------------------------------------------------
  const current = () => V.current.data;
  function freeName(rules) {
    for (let n = 1; ; n++) {
      const name = n > 1 ? `Weekly mail ${n}` : 'Weekly mail';
      if (!rules.some((r) => r.name === name)) return name;
    }
  }
  const body = (rule, channels, schedule, rules) => ({ name: rule?.name || freeName(rules), delivery: 'summary', events: rule?.events || ['summary'], certificate_ids: [], schedule, channel_ids: channels });
  const save = (rule, channels, schedule, rules) => api.call(rule ? 'updateNotificationRule' : 'createNotificationRule', { ...(rule && { params: { id: rule.id } }), body: body(rule, channels, schedule, rules) });
  const goesOut = (saved, channels) => `The next mail goes out on ${moment(saved.next_at, saved.schedule.time_zone)}, to ${people(recipients(channels))}.`;

  /** Two or more mail servers: each has its own recipients. */
  const through = (channels, value) => channels.length > 1 && { name: 'channels', label: 'To', type: 'choices', required: true, requiredText: 'Choose at least one.', value,
    options: channels.map((c) => ({ value: c.id, label: `${c.name}: ${recipients([c]).join(', ')}` })) };

  /** Turning on makes a rule of its own. A summary that goes somewhere else keeps its day and time. */
  function planDialog({ rule, rules, channels: all }) {
    const on = !!rule, channels = all.filter(isMail), s = on ? rule.schedule : usual();
    const how = (v) => v.frequency || s.frequency;
    dialog(on ? 'When the mail goes out' : 'Turn on the weekly mail', {
      submit: on ? 'Save' : 'Turn on',
      columns: false,
      fields: () => [
        { name: 'frequency', label: 'How often', type: 'select', flag: false, half: true, required: true, value: s.frequency, options: Object.entries(often).map(([value, label]) => ({ value, label })) },
        { name: 'weekday', label: 'Day', type: 'select', flag: false, half: true, required: true, value: String(s.weekday ?? 1), options: [1, 2, 3, 4, 5, 6, 0].map((d) => ({ value: String(d), label: weekdays[d] })), showWhen: (v) => how(v) === 'weekly' },
        { name: 'day', label: 'Day of the month', type: 'number', flag: false, half: true, required: true, min: 1, max: 28, value: s.day ?? 1, showWhen: (v) => how(v) === 'monthly' },
        { name: 'hour', label: 'Time', type: 'select', flag: false, half: true, required: true, value: String(s.hour), options: hours.map((label, value) => ({ value: String(value), label })) },
        { name: 'time_zone', label: 'Time zone', type: 'text', flag: false, half: true, required: true, value: s.time_zone, list: Intl.supportedValuesOf?.('timeZone') },
        through(channels, on ? mailOf(rule, channels).map((c) => c.id) : [channels[0].id]),
      ].filter(Boolean),
      async onSubmit(v) {
        const chosen = v.channels || [channels[0].id], frequency = v.frequency;
        const kept = (rule?.channel_ids || []).filter((id) => !channels.some((c) => c.id === id));
        const saved = await save(rule, [...kept, ...chosen], { frequency, hour: Number(v.hour), time_zone: v.time_zone,
          ...(frequency === 'weekly' ? { weekday: Number(v.weekday) } : frequency === 'monthly' ? { day: v.day } : {}) }, rules);
        return goesOut(saved, channels.filter((c) => chosen.includes(c.id)));
      },
      onSuccess: (message) => done(message),
    }, { description: !on && channels.length === 1 && `It goes to ${recipients(channels).join(', ')}.` });
  }
  V.actions.register('weekly-plan', () => planDialog(current()));

  V.actions.register('weekly-on', () => {
    if (current().channels.some(isMail)) return planDialog(current());
    // The first channel of a server brings a summary for itself. It gets the time that this page proposes.
    return withMailServer('', async ([channel]) => {
      const { rules } = await api.call('notificationRules');
      const rule = rules.find((r) => plain(r) && r.channel_ids.length === 1 && r.channel_ids[0] === channel.id);
      const saved = await save(rule, [channel.id], usual(), rules);
      await done(goesOut(saved, [channel]));
    }, { submit: 'Save and turn on', label: 'Send to', hint: 'One address per line. They get the weekly mail, and alerts when something fails.' });
  });

  V.actions.register('weekly-off', () => {
    const { rule, rules, channels, others } = current();
    const rest = rule.channel_ids.filter((id) => !mailOf(rule, channels).some((c) => c.id === id));
    const messages = channels.filter((c) => rest.includes(c.id)).map((c) => c.name), mails = others.filter((r) => mailOf(r, channels).length).map((r) => r.name);
    const waits = outcomes(current()).some((s) => ['pending', 'retrying'].includes(s.state));
    return V.approvals.perform({
      heading: 'Turn off the weekly mail', confirm: 'Turn off', hasKey: false,
      body: html`<p>${mails.length ? `“${rule.name}” no longer goes out by mail.` : 'Nobody gets it by mail any more.'}
        ${waits && 'The one that still waits is not sent.'}
        ${messages.length > 0 && `${messages.join(' and ')} still ${messages.length === 1 ? 'gets' : 'get'} it as a message.`}
        ${rules.some((r) => r.delivery === 'immediately' && r.events.includes('failure') && r.channel_ids.length) && 'Alerts still go out when something fails.'}</p>
        ${mails.length > 0 && html`<p>${mails.map((name) => `“${name}”`).join(' and ')} still ${mails.length === 1 ? 'goes' : 'go'} out by mail. Change that under <a href="#settings/notifications">Settings → Notifications</a>.</p>`}`,
      request: () => rest.length ? ['updateNotificationRule', { params: { id: rule.id }, body: body(rule, rest, rule.schedule) }] : ['deleteNotificationRule', { params: { id: rule.id } }],
      done: mails.length ? `“${rule.name}” is off.` : 'The weekly mail is off.', after: () => V.app.reload(),
    });
  });

  /** After a refusal the way on is the mail server. */
  function repair(root, id) {
    $('.footer-lead', root)?.remove();
    const edit = Object.assign(document.createElement('button'), { type: 'button', className: 'footer-lead', textContent: 'Edit the mail server…' });
    edit.dataset.id = id;
    edit.addEventListener('click', () => { closeModal(); V.actions.run('edit-notification', edit); });
    $('.form-actions', root).prepend(edit);
  }
  V.actions.register('weekly-send', () => {
    const { rule, channels, sends } = current(), servers = rule ? mailOf(rule, channels) : channels.filter(isMail);
    // One that gets through opens the way for the mail of every rule that was given up on this server, and on no other.
    const holds = (id) => sends.some((s) => s.channel_id === id && s.state === 'parked' && s.again_at);
    const hint = (id) => `Nobody else gets this one.${holds(id) ? ' If it gets through, VERNIMP also sends the mail that it could not send through this mail server.' : rule ? ' The next mail goes out as planned.' : ''}`;
    const first = (servers.find((c) => holds(c.id)) || servers[0]).id;
    const name = V.app.session?.user?.name || '';
    const root = dialog('Send one now to me', {
      submit: 'Send',
      fields: [
        { name: 'to', label: 'Your address', type: 'text', flag: false, required: true, requiredText: 'Enter an address.', autocomplete: 'email', placeholder: 'name@example.test', value: checkAddresses([name]) ? '' : name,
          validate: (v) => addresses([v]).length > 1 ? 'Enter one address.' : checkAddresses([v]), hint: hint(first) },
        servers.length > 1 && { name: 'channel', label: 'Mail server', type: 'select', flag: false, required: true, value: first, options: servers.map((c) => ({ value: c.id, label: c.name })) },
      ].filter(Boolean),
      onChange: (v) => { $('#report-form-to-hint', root).textContent = hint(v.channel || first); },
      async onSubmit(v) {
        const [to] = addresses([v.to]);
        const result = await api.call('sendOverviewMail', { body: { ...(rule && { rule_id: rule.id }), channel_id: v.channel || first, to } });
        if (!['sent', 'unknown'].includes(result.state)) {
          repair(root, v.channel || first);
          throw refusal(result, 'The mail server did not accept the mail.');
        }
        return { state: result.state, to };
      },
      async onSuccess({ state, to }) {
        await done(state === 'sent' && `The mail server accepted the mail for ${to}.`);
        if (state === 'unknown') toast('The mail server did not confirm the mail. It may have accepted it.', { tone: 'warning' });
      },
    });
  });
})();
