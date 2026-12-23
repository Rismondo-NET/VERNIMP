// Settings › Cleanup: how long expired certificates, their private keys and old job records stay, and what is deleted next.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, table, fit, panel, when, date, chip, toast, may } = V.ui;
  const api = V.api;
  const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;
  const ENVIRONMENTS = [['lab', 'Lab'], ['staging', 'Staging'], ['production', 'Production']];
  const nameOf = (id) => ENVIRONMENTS.find(([key]) => key === id)?.[1] || id;
  const unlimited = (periods) => periods.keyDays === null && periods.recordDays === null;
  const same = (a, b) => a.keyDays === b.keyDays && a.recordDays === b.recordDays;
  const shorter = (a, b) => ENVIRONMENTS.some(([env]) => ['keyDays', 'recordDays'].some((d) => a[env][d] !== null && (b[env][d] === null || a[env][d] < b[env][d])));

  const states = {
    due: ['neutral', 'Due'], scheduled: ['neutral', 'Scheduled'], held: ['success', 'Kept'], unlimited: ['neutral', 'No limit'],
  };

  /** "2 private keys and 1 expired certificate", without what is zero. */
  function amounts({ keys, certificates }) {
    return [keys && plural(keys, 'private key'), certificates && plural(certificates, 'expired certificate')].filter(Boolean).join(' and ');
  }

  /** Versions of a certificate with the same outcome share a row. */
  function rowsOf(items) {
    const rows = [];
    const open = new Map();
    for (const item of items) {
      const key = [item.certificateId, item.state, item.goes, item.decidedBy, item.reason, item.erasable].join(' ');
      if (item.state !== 'scheduled' && item.goes !== 'certificate' && open.has(key)) open.get(key).items.push(item);
      else {
        const row = { ...item, items: [item] };
        rows.push(row);
        open.set(key, row);
      }
    }
    return rows;
  }

  function whatOf(row) {
    if (row.goes === 'certificate') return 'Archived certificate';
    const numbers = row.items.map((i) => i.versionNumber).sort((a, b) => a - b);
    const versions = (numbers.length === 1 ? 'version ' : 'versions ') + numbers.join(', ');
    if (row.goes === 'key') return `${numbers.length === 1 ? 'Private key' : 'Private keys'} of ${versions}`;
    return `${versions[0].toUpperCase()}${versions.slice(1)} with ${numbers.length === 1 ? 'its' : 'their'} deliveries`;
  }

  function outcome(row) {
    const other = row.decidedBy !== row.environment && html`<small>The period for ${nameOf(row.decidedBy)} applies because of its CA or a target.</small>`;
    if (row.state === 'held') return row.reason;
    if (row.state === 'scheduled') return html`From ${when(row.goesAfter)}${other}`;
    if (row.state === 'unlimited') return html`${row.goes === 'key' && row.reason ? row.reason : 'Kept without limit.'}${other}`;
    return html`Goes with the next cleanup.${other}`;
  }

  /** When the next cleanup is, and what the last one did. */
  function schedule(s, limited, result) {
    const last = s.lastRun;
    const first = !last && 'VERNIMP waits 14 days after an installation or update, so that you can check the list first.';
    return html`<p>${!limited ? html`<strong>Everything stays without limit.</strong> Nothing is deleted on schedule.`
        : s.nextRunAt ? html`<strong>${last ? 'Next cleanup' : 'Nothing is deleted before'} ${V.ui.dateTime(s.nextRunAt)}.</strong> ${first}`
          : html`<strong>Nothing is deleted yet.</strong> ${first}`}
      ${last && html`Last cleanup ${when(last.at)}: ${result(last)}.`}</p>
      ${last?.failed > 0 && html`<p class="notice">${last.failed} ${last.failed === 1 ? 'deletion' : 'deletions'} failed. The server log says why. The next cleanup tries again.</p>`}`;
  }

  /** What a production period does, for the person who approves it. */
  function reviewMarkup(policy, review) {
    const now = ENVIRONMENTS.map(([key, name]) => [name, amounts(review.now[key])]).filter(([, text]) => text);
    const days = (n) => (n === null ? 'Kept without limit' : `Deleted ${plural(n, 'day')} after expiry`);
    return html`<p>This is the standing approval for Production. VERNIMP does not ask again before it deletes. The approval has no end date. To withdraw it, choose Keep without limit for both values.</p>
      <dl class="definition">${[
        ['Private keys', policy.production.keyDays === null ? days(null) : `Erased ${plural(policy.production.keyDays, 'day')} after expiry`],
        ['Expired certificates', days(policy.production.recordDays)],
        ['First cleanup', `Not before ${V.ui.dateTime(review.firstRunAt)}`],
        ...(now.length ? now.map(([name, text]) => [`${name}, due now`, text]) : [['Due now', 'Nothing']]),
      ].map(([term, text]) => html`<div><dt>${term}</dt><dd>${text}</dd></div>`)}</dl>
      ${review.names.length > 0 && html`<p>${review.names.length + review.moreNames === 1 ? 'This production certificate is affected now:' : `These ${review.names.length + review.moreNames} production certificates are affected now:`}</p>
        <ul class="retention-names" tabindex="0" aria-label="Affected production certificates">${review.names.map((name) => html`<li class="break">${name}</li>`)}</ul>
        ${review.moreNames > 0 && html`<p>The list shows the first ${review.names.length}.</p>`}`}
      <p>You cannot undo a deletion.</p>`;
  }

  /** The form for the three environments. The setup guide uses it as well. */
  function bindRetention(host, report, { onSaved, labelledBy }) {
    const { policy, keptWithoutLimit: kept } = report;
    const piled = (env) => {
      const text = amounts(kept[env]);
      const now = text ? `Kept without limit now: ${text}.` : unlimited(policy[env]) ? 'Kept without limit. No expired certificate has piled up yet.' : '';
      return env === 'production' ? `${now} A period for Production is a standing approval. You review and confirm it.`.trim() : now;
    };
    host.classList.add('retention-periods');
    const read = (values) => Object.fromEntries(ENVIRONMENTS.map(([env]) => [env, { keyDays: values[env + 'Key'], recordDays: values[env + 'Record'] }]));
    V.forms.mount(host, {
      id: 'retention-form', submit: 'Save', labelledBy,
      fields: ENVIRONMENTS.flatMap(([env, name]) => [
        { name: env + 'Key', type: 'period', group: name, groupHint: piled(env), label: 'Private keys', after: 'Erase after', min: 1, max: 36500, value: policy[env].keyDays },
        { name: env + 'Record', type: 'period', group: name, label: 'Expired certificates', after: 'Delete after', min: 1, max: 36500, value: policy[env].recordDays, validateWith: env + 'Key',
          validate: (value, all) => all[env + 'Key'] === null ? 'Set a period for private keys as well. A certificate is not deleted before its key.'
            : value < all[env + 'Key'] ? `Enter at least ${all[env + 'Key']} days. A certificate is not deleted before its key.` : '' },
      ]),
      async onSubmit(values) {
        const next = read(values);
        const send = (proof, review) => api.call('setCleanup', { body: { certificates: { policy: next, ...(review && { review }) }, ...proof } });
        // A certificate can belong to Production and another environment, so a shorter period there reaches it too.
        if (unlimited(next.production) || (same(next.production, policy.production) && !shorter(next, policy))) return send({});
        const change = { policy: next };
        await V.confirm.dialog({
          heading: 'Delete expired production certificates on schedule', confirm: 'Approve and save', danger: true,
          change, action: 'retention.change', route: 'reauthCleanup',
          body: api.call('reviewCleanup', { body: { policy: next } }).then((review) => {
            change.review = review.review;
            return reviewMarkup(next, review);
          }),
          send: (proof) => send(proof, change.review),
          done: (result) => onSaved(result),
        });
        return V.forms.CANCELLED;
      },
      onSuccess: (result, _values, submitter) => onSaved(result, submitter),
    });
  }

  V.views['settings-cleanup'] = {
    section: 'settings', title: 'Cleanup', bindRetention,
    load: () => api.call('cleanup'),
    render({ certificates: c, history }) {
      const rows = rowsOf(c.items);
      const total = Object.values(c.counts).reduce((sum, n) => sum + n, 0);
      const limited = ENVIRONMENTS.some(([env]) => !unlimited(c.policy[env]));
      return html`${V.settingsTitle('cleanup', 'Choose how long expired certificates, their private keys and old job records stay.')}
        ${panel('Certificate retention', html`${schedule(c, limited, (run) => `${plural(run.keys, 'private key')} erased, ${plural(run.certificates, 'expired certificate')} deleted`)}
          <p>Days count from the expiry date. The latest version of an active certificate always stays with its private key. If a certificate, its CA and its targets belong to different environments, the longest period applies. You cannot undo a deletion. After a shorter period, nothing is deleted for at least a day.</p>
          <div id="retention-policy"></div>`)}
        ${panel('Expired certificates', html`${rows.length ? table(['Certificate', fit('Expired'), fit('State'), 'What happens', ''], rows.map((row) => [
            html`<a class="break" href="#certificates/${encodeURIComponent(row.certificateId)}">${row.certificateName}</a>
              <small>${whatOf(row)}</small>${row.items.length === 1 && html`<small>SHA-256 <code>${V.ui.shortFp(row.fingerprint)}…</code></small>`}`,
            date(row.expiredAt),
            chip(...states[row.state]),
            outcome(row),
            !row.erasable ? '' : html`<button type="button" data-action="erase-expired-keys" data-id="${row.certificateId}" aria-label="Erase expired private keys of ${row.certificateName}">Erase keys…</button>`,
          ]), 'Expired certificates and private keys') : html`<p>There is no expired certificate that could be deleted.</p>`}
          ${total > c.items.length && html`<p class="muted">The first ${c.items.length} of ${total} are shown.</p>`}`, { count: total })}
        ${panel('Old job records', html`${schedule(history, history.days !== null, (run) => `${plural(run.records, 'record')} deleted`)}
          <p>${plural(history.stored, 'finished discovery or monitoring run is', 'finished discovery and monitoring runs are')} stored. The latest run of each schedule stays, and so do all issuance, delivery and rollback jobs. Endpoint check results stay for at least 400 days because reports use them. The audit log is never shortened.</p>
          <div id="history-policy"></div>`)}`;
    },
    bind(root, { certificates, history }) {
      const onSaved = () => { toast('Cleanup settings saved.'); return V.app.reload(); };
      bindRetention(root.querySelector('#retention-policy'), certificates, { onSaved, labelledBy: 'panel-certificate-retention' });
      V.forms.mount(root.querySelector('#history-policy'), {
        id: 'history-form', submit: 'Save', labelledBy: 'panel-old-job-records',
        fields: [{ name: 'days', type: 'period', label: 'Finished discovery and monitoring runs', after: 'Delete after', min: 7, max: 36500, value: history.days }],
        onSubmit: (values) => api.call('setCleanup', { body: { historyDays: values.days } }),
        onSuccess: onSaved,
      });
    },
  };

  V.actions.register('erase-expired-keys', async (el) => {
    if (!may('manage') || api.isSample()) return;
    const erasable = V.current.data.certificates.items.filter((i) => i.certificateId === el.dataset.id && i.erasable);
    if (!erasable.length) return;
    // One approval names at most this many versions, longest expired first.
    const items = erasable.slice(0, 19);
    const { certificateId: id, certificateName: name, environment } = items[0];
    await V.approvals.perform({
      heading: `Erase expired private keys of ${name}`, tone: 'danger', readFirst: true,
      question: { action: 'expired_key_erase', certificateId: id },
      subjects: [{ type: 'certificate', id, name, environment }, ...items.map((i) => ({ type: 'version', id: i.versionId, name: `Version ${i.versionNumber}` }))],
      body: html`<p>VERNIMP erases ${plural(items.length, 'private key')}. You cannot undo this. The certificate, its versions and their history stay.</p>
        ${table([fit('Version'), fit('Expired'), 'SHA-256 fingerprint'], items.map((i) => [i.versionNumber, date(i.expiredAt), html`<code>${V.ui.shortFp(i.fingerprint)}…</code>`]), 'Versions whose private keys are erased')}
        ${erasable.length > items.length && html`<p>${plural(erasable.length - items.length, 'more key')} can be erased afterwards.</p>`}`,
      confirm: 'Erase private keys', hasKey: false,
      request: () => ['eraseExpiredKeys', { params: { id }, body: { versionIds: items.map((i) => i.versionId) } }],
      done: 'Private keys erased.',
      after: () => V.app.reload(),
    });
  });
})();
