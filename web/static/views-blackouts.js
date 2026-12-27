// Settings › Blackout periods: when nothing new is delivered by itself. And what the delivery dialogs say while a period or the maintenance window holds a system.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, chip, when, may, button, linkButton, openModal, closeModal, toast, put, $ } = V.ui;
  const { api, model } = V;
  const count = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;
  const manages = () => may('manage') && !api.isSample();
  const STATES = { active: ['info', 'Running'], upcoming: ['neutral', 'Upcoming'], ended: ['neutral', 'Over'] };
  const certificateHref = (id) => '#certificates/' + encodeURIComponent(id);
  const late = (p) => p.effects.filter((e) => e.tooLate);

  // ---- what a period means for the certificates ------------------------------------------------
  // `at` words a time: in the reader's zone on the pages, in the zone of the period while it is edited.
  const resumes = (e, at) => e.resumesAt ? html`from ${at(e.resumesAt)}` : 'once the maintenance window is corrected';
  /** One certificate on one system. `link` leads to where it can be renewed or delivered. */
  const effectRow = (e, link, at) => html`<li><strong class="break">${link ? html`<a href="${certificateHref(e.certificate.id)}">${e.certificate.name}</a>` : e.certificate.name}</strong> on ${e.system.name}${e.tooLate
    ? html` ends ${at(e.endsAt)}. A new version can be delivered ${resumes(e, at)}.` : html`: the new version can be delivered ${resumes(e, at)}.`}</li>`;
  /** What helps before the period, and what helps during it. */
  const wayOut = (p, at) => p.state === 'active' ? 'Renew it if needed, then choose Deliver now on its page. Or end the period earlier.'
    : html`Renew ${late(p).length === 1 ? 'it' : 'them'} in time for a delivery before ${at(p.startsAt)}, or choose Deliver now on the certificate during the period.`;
  function effects(p, link, at = when) {
    const early = late(p), waits = p.effects.filter((e) => !e.tooLate);
    const list = (rows) => rows.length > 5 ? html`<details><summary>Show all ${rows.length}</summary><ul class="spaced-list">${rows.map((e) => effectRow(e, link, at))}</ul></details>`
      : html`<ul class="spaced-list">${rows.map((e) => effectRow(e, link, at))}</ul>`;
    return html`${early.length > 0 && html`<div class="notice blackout-late"><p><strong>${count(early.length, 'certificate ends', 'certificates end')} before a new version can be delivered.</strong> ${wayOut(p, at)}</p>${list(early)}</div>`}
      ${waits.length > 0 && html`<p>${count(waits.length, 'new version waits', 'new versions wait')}. There is time to deliver ${waits.length === 1 ? 'it' : 'them'} afterwards.</p>${list(waits)}`}
      ${!p.effects.length && html`<p>No certificate is affected.</p>`}`;
  }

  // ---- the list ---------------------------------------------------------------------------------
  const systemsOf = (p) => p.allSystems ? 'All systems' : p.systems.length > 3 ? html`${p.systems.slice(0, 3).map((s) => s.name).join(', ')} and ${p.systems.length - 3} more` : p.systems.map((s) => s.name).join(', ');
  const meaning = (p) => p.state === 'ended' ? '' : !p.effects.length ? html`<span class="muted">None affected</span>`
    : late(p).length ? html`${chip('warning', count(late(p).length, 'ends too early', 'end too early'))}` : count(p.effects.length, 'new version waits', 'new versions wait');

  V.views['settings-blackouts'] = {
    section: 'settings', title: 'Blackout periods',
    load: () => api.call('blackouts'),
    render({ blackouts }) {
      const add = manages() && button('Add a period…', { action: 'edit-blackout', tone: 'primary' });
      const troubled = blackouts.filter((p) => p.state !== 'ended' && late(p).length);
      return html`${V.settingsTitle('blackouts', 'In a blackout period no new certificate is delivered by itself. Renewals go on, and a delivery that has started goes on to its end. A period does not hold agent updates, a change of the root certificate that agents trust, or what a person or an approved assistant starts.', blackouts.length > 0 && add)}
        ${troubled.map((p) => html`<section class="panel" aria-labelledby="late-${p.id}"><div class="panel-title"><h2 id="late-${p.id}">${p.name}</h2></div>${effects({ ...p, effects: late(p) }, true)}</section>`)}
        <section class="panel"><h2 class="visually-hidden">All periods</h2>${blackouts.length ? V.tables.list('blackout', blackouts, {
          caption: 'Blackout periods', noun: 'periods', placeholder: 'Search name or system', quiet: true,
          search: (p) => [p.name, p.reason, p.systems.map((s) => s.name)], ids: (p) => [p.id],
          columns: [
            { id: 'name', label: 'Period', locked: true, value: (p) => p.name, cell: (p) => html`<strong class="break">${p.name}</strong><small class="break">${p.reason}</small>` },
            { id: 'state', label: 'State', fit: true, value: (p) => STATES[p.state][1], cell: (p) => chip(...STATES[p.state]) },
            { id: 'starts', label: 'When', fit: true, type: 'date', value: (p) => p.startsAt, cell: (p) => html`${when(p.startsAt)}<br>to ${when(p.endsAt)}` },
            { id: 'systems', label: 'Systems', cell: systemsOf },
            { id: 'effects', label: 'Certificates', type: 'number', words: ['least affected first', 'most affected first'], value: (p) => late(p).length * 1000 + p.effects.length, cell: meaning },
            ...(manages() ? [{ id: 'actions', label: '', locked: true, fit: true, cell: (p) => V.ui.rowActions(`blackout-more-${p.id}`, p.name,
              p.state !== 'ended' && button('Change…', { action: 'edit-blackout', data: { id: p.id } }), [button('Delete…', { action: 'delete-blackout', data: { id: p.id }, tone: 'danger' })]) }] : []),
          ],
        }) : V.ui.empty('No blackout periods', 'For times when nothing may change, for example the end of the year or a stocktaking.', add)}</section>`;
    },
  };

  // ---- add and change ---------------------------------------------------------------------------
  const zoneHere = () => Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  async function edit({ id, system }) {
    const [{ blackouts }, { consumers }] = await Promise.all([api.call('blackouts'), api.call('consumers')]);
    const p = id && blackouts.find((x) => x.id === id);
    if (id && !p) { toast('This period was deleted in the meantime.', { tone: 'error' }); return V.app.reload(); }
    const root = openModal(html`<h2 id="modal-title">${p ? `Change ${p.name}` : 'Add a blackout period'}</h2><div id="blackout-form"></div>`, { wide: true });
    const some = ({ scope }) => scope === 'some';
    const body = ({ name, reason, starts, ends, timeZone, scope, consumerIds }) => ({ name, reason, starts, ends, timeZone, ...(scope === 'all' ? { allSystems: true } : { consumerIds }) });
    const names = [...consumers].sort((a, b) => a.name.localeCompare(b.name, 'en', { numeric: true }));
    const host = $('#blackout-form', root);
    const form = V.forms.mount(host, {
      id: 'blackout', labelledBy: 'modal-title', submit: p ? 'Save period' : 'Add period', onCancel: closeModal, columns: true,
      summary: html`<h3>What this means</h3><div id="blackout-effects" role="status"></div>`,
      fields: [
        { name: 'name', label: 'Name', required: true, value: p?.name || '', placeholder: 'Year end' },
        { name: 'starts', label: 'From', inputType: 'datetime-local', required: true, half: true, value: p?.starts || '' },
        { name: 'ends', label: 'Until', inputType: 'datetime-local', required: true, half: true, value: p?.ends || '',
          validate: (value, all) => all.starts && value <= all.starts ? 'Choose a time after the start.' : '' },
        { name: 'timeZone', label: 'Time zone', required: true, value: p?.timeZone || zoneHere(), hint: 'UTC or a name such as Europe/Vienna. Daylight saving time counts.' },
        { name: 'reason', label: 'Reason', required: true, value: p?.reason || '', placeholder: 'No changes while the accounts are closed', hint: 'Shown on every system that waits, and kept in History.' },
        { name: 'scope', label: 'Systems', type: 'radio', column: 'right', required: true, flag: false, value: p ? (p.allSystems ? 'all' : 'some') : system ? 'some' : 'all',
          options: [{ value: 'all', label: 'All systems, also those added later' }, { value: 'some', label: 'Only these systems' }] },
        { name: 'consumerIds', label: 'Choose the systems', type: 'choices', column: 'right', required: true, showWhen: some, requiredText: 'Choose at least one system.',
          value: p ? p.systems.map((s) => s.id) : system ? [system] : [], options: names.map((c) => ({ value: c.id, label: c.name })), emptyText: 'There is no system yet.' },
      ],
      async onSubmit(values) {
        // A certificate that ends too early is read before it is saved, not after.
        if (!await check.seen(values)) return V.forms.CANCELLED;
        return p ? api.call('changeBlackout', { params: { id: p.id }, body: { ...body(values), revision: p.revision } }) : api.call('createBlackout', { body: body(values) });
      },
      onSuccess() {
        closeModal();
        toast(p ? 'Blackout period saved.' : 'Blackout period added.', { tone: 'success' });
        return V.app.reload();
      },
    });
    $('.form-actions', host).classList.add('dialog-footer'); // as in every other dialog
    const check = preview(host, form, (values) => ({ ...body(values), ...(p && { id: p.id }) }), some);
  }

  /** Times on the clock of the zone that was typed, or of the reader when the browser does not know it. */
  function clockOf(timeZone) {
    try {
      const shown = new Intl.DateTimeFormat('en-GB', { timeZone, day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' });
      const wall = new Intl.DateTimeFormat('sv-SE', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
      return { at: (iso) => shown.format(new Date(iso)), wall: (ms) => wall.format(new Date(ms)).replace(' ', 'T') };
    } catch { return { at: when }; }
  }
  /** What a typed time becomes when the clocks change just then: it does not exist, or it comes twice. */
  function changed(typed, iso, { at, wall }) {
    const ms = Date.parse(iso), hour = typed.slice(11, 16);
    if (!wall) return '';
    if (wall(ms) !== typed.slice(0, 16)) return html` ${hour} does not exist on that day, because the clocks change. ${at(iso)} counts.`;
    return [30, 60, 120].some((m) => wall(ms + m * 60e3) === wall(ms)) ? html` ${hour} comes twice on that day, because the clocks change. The first one counts, ${at(iso)}.` : '';
  }

  /**
   * Says while the form is filled in which certificates the period reaches. Every change withdraws the answer at once.
   * `seen` is what saving waits for: whether the answer to exactly these values was on the page, or warns of nothing.
   */
  function preview(host, form, body, some) {
    let shown = '', asked, timer;
    const show = (content) => { const box = $('#blackout-effects', host); if (box) put(box, content); };
    // The name and the reason change nothing here, and may still be missing.
    const question = (values) => ({ ...body(values), name: 'Period', reason: 'Preview' });
    const ask = (values) => {
      const key = JSON.stringify(question(values));
      if (asked?.key !== key) {
        clearTimeout(timer);
        const mine = asked = { key };
        mine.answer = api.call('previewBlackout', { body: question(values) }).then((result) => {
          if (asked !== mine) return result;
          const clock = clockOf(values.timeZone);
          mine.view = html`<p>From ${clock.at(result.startsAt)} to ${clock.at(result.endsAt)}.${changed(values.starts, result.startsAt, clock)}${changed(values.ends, result.endsAt, clock)}</p>${effects(result, false, clock.at)}`;
          show(mine.view);
          shown = key;
          return result;
        });
        mine.answer.catch((error) => { if (asked === mine) { asked = undefined; show(html`<p>${V.forms.explain(error, { write: false })}</p>`); } });
      }
      return asked.answer;
    };
    const update = () => {
      const values = form.values();
      if (asked?.key === JSON.stringify(question(values))) return;
      asked = undefined; shown = '';
      clearTimeout(timer);
      if (!values.starts || !values.ends || !values.timeZone || values.ends <= values.starts || (some(values) && !values.consumerIds?.length))
        return show(html`<p class="muted">Choose the times and the systems to see which certificates are affected.</p>`);
      show(html`<p class="muted">Checking which certificates are affected…</p>`);
      timer = setTimeout(() => host.isConnected && ask(values).catch(() => {}), 300);
    };
    host.addEventListener('input', update);
    host.addEventListener('change', update);
    update();
    return { async seen(values) {
      const key = JSON.stringify(question(values)), before = shown === key, result = await ask(values);
      if (asked?.key !== key) return false; // changed meanwhile
      if (before || !late(result).length) return true;
      show(html`<p><strong>Not saved yet. Read what this means, then save again.</strong></p>${asked.view}`);
      $('#blackout-effects', host).scrollIntoView({ block: 'nearest' });
      return false;
    } };
  }
  V.actions.register('edit-blackout', async (el) => {
    if (!manages()) return;
    el.disabled = true;
    try { await edit(el.dataset); }
    catch (error) { toast(V.forms.explain(error, { write: false }), { tone: 'error' }); }
    finally { el.disabled = false; }
  });

  V.actions.register('delete-blackout', (el) => {
    const p = V.current?.data?.blackouts?.find((x) => x.id === el.dataset.id);
    if (!p || !manages()) return;
    return V.pieces.confirmAction({
      heading: `Delete ${p.name}?`,
      body: html`<p>${p.state === 'active' ? 'The period ends now. Deliveries that wait go on by themselves, in their maintenance window if the system has one.'
        : p.state === 'upcoming' ? 'Deliveries go on as usual at that time.' : 'It is over already. History keeps it.'}</p>`,
      confirm: 'Delete period', tone: 'danger', done: 'Blackout period deleted.', hasKey: false,
      request: () => ['deleteBlackout', { params: { id: p.id, revision: p.revision } }],
      after: () => V.app.reload(),
    });
  });

  // ---- the delivery dialogs ----------------------------------------------------------------------
  /**
   * The dialog of a delivery, while a period or the maintenance window holds the system: it says so, and that this one
   * goes out anyway. A version that already waits there is only let go, for the places that the dialog shows. Otherwise
   * the dialog stays as it is.
   */
  const SINCE = { queued: 'goes on by itself', running: 'is already running', succeeded: 'is already finished' };
  function now(spec, { consumer, certificateId, version }) {
    const places = consumer?.bindings?.filter((b) => b.certificateId === certificateId) || [];
    const rule = model.ruleOf(consumer, places[0]);
    if (!rule?.deliveriesHeld) return spec;
    const waiting = places.map(model.bindingDelivery).find((d) => model.waitsForTime(d) === 'before' && d.versionNumber === version);
    return { ...spec,
      heading: `Deliver to ${consumer.name} now`,
      body: html`<p class="notice">${model.heldText(rule)} This one delivery goes out anyway. Later ones wait again.</p>${spec.body}`,
      confirm: 'Deliver now', done: 'Delivery started.',
      ...(waiting && { question: null, details: undefined, detailsRequired: false, hasKey: false, done: '',
        request: () => ['runJobNow', { params: { id: waiting.jobId }, body: { reviewedBindings: places.map((b) => b.reviewToken) } }],
        after(result) {
          toast(result.started ? 'Delivery started.' : `Nothing was changed. The delivery ${SINCE[result.state] || 'has stopped'}.`);
          return V.app.reload();
        } }),
    };
  }

  // ---- on the pages of systems and certificates -------------------------------------------------
  const line = (p) => html`${p.name}, ${when(p.startsAt)} to ${when(p.endsAt)}`;
  /** The row beside "Maintenance window" on the page of a system. */
  const systemRow = (consumer, own) => html`<li><div><strong>Blackout periods</strong>${consumer.blackouts?.length ? consumer.blackouts.map((p) => html`<p>${line(p)}</p><p>${p.reason}</p>`) : html`<p>None planned.</p>`}</div>
    ${own && (consumer.blackouts?.length ? linkButton('Open', '#settings/blackouts') : button('Add…', { action: 'edit-blackout', data: { system: consumer.id } }))}</li>`;

  V.blackouts = { now, line, systemRow, late, effects };
})();
