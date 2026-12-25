// Changing what an active VERNIMP CA may issue: the form of a new CA with the present answers, what its certificate rules out,
// the review of what the change means, and the history.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, views } = V;
  const { html, title, panel, linkButton, may, $, put } = V.ui;

  const LISTED = 5;
  const href = (id) => `${V.issuingCA.href(id)}/policy`;
  /** Only for an active CA, and only for a person who may change it. */
  const policyButton = (ca) => ca.draft !== 'ca' && !ca.retiredAt && !(ca.kind && !ca.activeGeneration) && may('manage') && !api.isSample()
    && linkButton('Change what it may issue…', href(ca.id));

  const useWords = (value) => V.issuingCA.uses.find((u) => u.value === value)?.label || value;
  const list = (names) => names.length ? V.issuingCA.codes(names) : 'Every name';
  /** One change in the words of the form: [name, before, after]. */
  const words = ({ field, before, after }) => ({
    ekuTemplate: () => ['Use', useWords(before), useWords(after)],
    allowedNamePatterns: () => ['Allowed names', list(before), list(after)],
    leafValidityDays: () => ['Longest validity', V.issuingCA.days(before), V.issuingCA.days(after)],
    keyUsages: () => ['Key usages', ...[before, after].map((v) => v.join(', ').replaceAll('_', ' '))],
    allowKerberosLogon: () => ['Sign-in to Windows through templates', ...[before, after].map((v) => v ? 'Allowed' : 'Not allowed')],
    crlValidityDays: () => ['Revocation list', ...[before, after].map((v) => `Valid for ${V.issuingCA.days(v)}`)],
    expiryNoticeDays: () => ['Warn before the CA expires', ...[before, after].map((v) => V.issuingCA.days(v || 30))],
  })[field]();
  const changeRows = (changes) => V.issuingCA.definition(changes.map((c) => {
    const [name, before, after] = words(c);
    return [name, html`<strong class="break">${after}</strong><small class="muted break">Before: ${before}</small>`];
  }));

  /** Under the policy on the page of the CA. The first entry is how the CA was created. */
  function history(policy) {
    const changes = policy?.history.filter((h) => h.changes.length) || [];
    return changes.length > 0 && html`<details class="destination" data-detail="ca-policy-history"><summary><span data-closed>Show the earlier limits</span><span data-open>Hide the earlier limits</span></summary>
      ${changes.map((h) => html`<h3>${V.ui.dateTime(h.createdAt)}${h.createdByName && ` by ${h.createdByName}`}</h3>${changeRows(h.changes)}`)}</details>`;
  }

  // ---- what the certificate of the CA rules out -------------------------------------------------
  const sentence = (text) => text[0].toUpperCase() + text.slice(1);
  const certificateOf = (c) => c.own ? 'the certificate of this CA' : `the certificate of the parent CA “${c.name}”`;
  const allowsOnly = (limits) => limits.serverAuth.allowed ? 'servers' : 'devices and people';

  function useOptions(limits) {
    const need = { tls_server: [limits.serverAuth], tls_client: [limits.clientAuth], tls_both: [limits.serverAuth, limits.clientAuth] };
    return V.issuingCA.uses.map((u) => {
      const by = need[u.value].find((l) => !l.allowed)?.forbiddenBy;
      return by ? { ...u, disabled: true, hint: `Not possible. ${sentence(certificateOf(by))} is for ${allowsOnly(limits)} only.` } : u;
    });
  }

  /** What each certificate of the chain says about DNS names, in one sentence. */
  const namesPossible = (limits) => limits.names.length ? limits.names.flatMap((n) => [
    n.permitted.length && `${sentence(certificateOf(n.certificate))} allows DNS names only within ${n.permitted.join(', ')}.`,
    n.excluded.length && `${sentence(certificateOf(n.certificate))} allows no DNS names within ${n.excluded.join(', ')}.`,
  ]).filter(Boolean).join(' ') : 'The certificate of this CA allows every name.';

  /** A certificate can't be changed, so another CA is the way on for the use that is missing. */
  function wayOn(ca, limits) {
    const missing = !limits.clientAuth.allowed ? 'tls_client' : !limits.serverAuth.allowed && 'tls_server';
    if (!missing) return '';
    const what = missing === 'tls_client' ? 'devices and people' : 'servers';
    return html`<div class="notice" id="ca-policy-way-on"><p>Certificates for ${what} need another CA. The new one starts with the names and validity of this one. If certificates have to move, choose Replace certificates… afterwards.</p>
      <div class="actions">${linkButton(`Create CA for ${what}…`, `#settings/ca/vernimp/new?${new URLSearchParams({ like: ca.id, use: missing })}`)}${V.caReissue?.button({ ...ca, source: 'vernimp' })}</div></div>`;
  }

  /** Every certificate of the chain has to allow a name. The server has the last word. */
  function nameRefused(names, known, limits) {
    for (const name of V.issuingCA.lines(names).filter((n) => !known.includes(n))) {
      const by = limits.names.find((l) => !V.issuingCA.someNameLeft([name], V.issuingCA.lines(l.permitted), V.issuingCA.lines(l.excluded)));
      if (by) return `${sentence(certificateOf(by.certificate))} does not allow “${name}”.${by.permitted.length ? ` It allows only names within ${by.permitted.join(', ')}.` : ''}`;
    }
    return '';
  }

  // ---- the review -------------------------------------------------------------------------------
  const place = {
    certificate: (e) => ['Certificate', `#certificates/${encodeURIComponent(e.id)}`, 'certificates'],
    order: (e) => ['Unfinished order', `#certificates/${encodeURIComponent(e.id)}`, 'orders'],
    acme: (e) => ['ACME profile', `#settings/acme/${encodeURIComponent(e.id)}`, 'profiles'],
    acme_order: (e) => ['Open ACME order', `#settings/acme/${encodeURIComponent(e.id)}`, 'orders'],
    scep: (e) => ['SCEP or EST profile', `#settings/scep/${encodeURIComponent(e.id)}`, 'profiles'],
    scep_request: (e) => ['Open SCEP or EST request', `#settings/scep/${encodeURIComponent(e.id)}`, 'requests'],
    request: (e) => ['Certificate request', `#requests?request=${encodeURIComponent(e.id)}`, 'requests'],
    unsigned: (e) => ['Unsigned request', `#certificates/sign-csr/${encodeURIComponent(e.id)}`, 'requests'],
    template: (_e, ca) => ['Certificate template', V.issuingCA.href(ca.id), 'templates'],
  };
  const groups = [
    ['refused', 'Refused from now on', 'The CA signs no further certificate for these. Change them, or keep what they need.'],
    ['partly', 'Partly refused from now on', 'The CA still signs, but not all of the names.'],
    ['changed', 'Different from the next certificate on', ''],
    ['kept', 'Still under the former limits', ''],
  ];
  function effectList(ca, effects) {
    return groups.map(([effect, heading, note]) => {
      const some = effects.filter((e) => e.effect === effect);
      // What is the same for all of them is said once.
      const same = some.length > 1 && some.every((e) => e.text === some[0].text) && some[0].text;
      // Entries with the same words and link become one line with a count.
      const grouped = [...some.reduce((by, e) => {
        const [kind, to, plural] = place[e.kind](e, ca);
        const key = `${to}\0${kind}\0${e.name}\0${e.text}`;
        const prev = by.get(key);
        return by.set(key, prev ? { ...prev, n: prev.n + 1 } : { e, kind, to, plural, n: 1 });
      }, new Map()).values()];
      const row = ({ e, kind, to, plural, n }) => html`<li><a class="break" href="${to}">${e.name || kind}${n > 1 && `, ${n} ${plural}`}</a><small>${kind}${n > 1 && 's'}${!same && `. ${e.text}`}</small></li>`;
      const rows = (part) => html`<ul class="plain retire-needs">${part.map(row)}</ul>`;
      return some.length > 0 && html`<h3>${heading} (${some.length})</h3>${note && html`<p>${note}</p>`}${same && html`<p>${same}</p>`}
        ${rows(grouped.slice(0, LISTED))}
        ${grouped.length > LISTED && html`<details class="destination"><summary>Show ${grouped.length - LISTED} more</summary>${rows(grouped.slice(LISTED))}</details>`}`;
    });
  }

  async function review(ca, body, again) {
    const params = { id: ca.id };
    const found = await api.call('reviewCAPolicy', { params, body });
    return V.approvals.perform({
      heading: `Change what ${found.name} may issue`,
      body: html`<div id="ca-policy-review">${changeRows(found.changes)}
        ${effectList(ca, found.effects)}
        <p>${found.effects.length ? '' : 'Nothing that uses this CA is affected. '}Issued certificates and the certificate of the CA stay as they are.</p></div>`,
      question: { action: 'ca_policy_change', caProfileId: ca.id, caPolicy: body },
      subjects: [{ type: 'ca_profile', id: ca.id, name: found.name, environment: found.production ? 'production' : undefined }],
      confirmObject: { type: 'ca_profile', id: ca.id },
      confirm: 'Change CA', hasKey: false, readFirst: true,
      request: () => ['changeCAPolicy', { params, body: { ...body, reviewed: found.reviewed } }],
      recover: (error) => error.status === 409 && { message: V.forms.explain(error), action: { label: 'Review again', run: again } },
      done: `${found.name} issues by the new limits from now on.`,
    });
  }

  views['issuing-ca-policy'] = {
    section: 'settings', parent: ['settings/ca', 'Certificate authorities'],
    title: 'Change what it may issue',
    form: true,
    async load({ id }) {
      const [ca, policy] = await Promise.all([V.issuingCA.load(id), api.call('caPolicy', { params: { id } })]);
      return { ca, policy };
    },
    render({ ca, policy }) {
      const heading = 'Change what it may issue';
      if (!may('manage')) return V.issuingCA.denied(heading);
      const body = policy.limits && !ca.retiredAt ? html`<div id="ca-policy"></div>`
        : html`<p>${ca.retiredAt ? 'This CA is retired and issues nothing more.' : 'This CA is not active yet. Activate it first, or discard it and create it again.'}</p>`;
      return html`${title(heading, ca.name, linkButton('Back to CA', V.issuingCA.href(ca.id)))}${panel('What it may issue from now on', body, { id: 'ca-policy-form-title' })}`;
    },
    bind(root, { ca, policy: { policy: p, revision, limits } }) {
      const host = $('#ca-policy', root);
      if (!host) return;
      const { policyFields: fields, effects } = V.issuingCA;
      const oldNotice = p.expiryNoticeDays || 30, oldEncipherment = p.keyUsages.includes('key_encipherment');
      const last = ['Stays', 'The certificate of the CA and every issued certificate. An approval given before allows nothing more than it did.'];
      const summary = (v) => effects({ ...v, leafValidityDays: Math.min(v.leafValidityDays, limits.days), signedNames: limits.names }, last);
      const fixed = { type: 'display', advanced: true, column: 'right', transient: true };
      const longest = Math.max(limits.days, p.leafValidityDays);
      const again = async () => {
        const now = await api.call('caPolicy', { params: { id: ca.id } }).catch(() => null);
        if (now?.revision === revision && host.isConnected) $('form', host).requestSubmit();
        else V.app.reload();
      };
      V.forms.mount(host, {
        id: 'ca-policy-form',
        submit: 'Review change',
        cancel: { href: V.issuingCA.href(ca.id) },
        columns: true,
        summary: (v) => html`<h3>What you get</h3><div data-ca-effects aria-live="polite">${summary(v)}</div>`,
        onChange: (v) => put($('[data-ca-effects]', host), summary(v)),
        fields: [
          { ...fields.use, value: p.ekuTemplate, options: useOptions(limits), hint: wayOn(ca, limits) ? '' : fields.use.hint, help: wayOn(ca, limits) },
          { ...fields.names, value: p.allowedNamePatterns, validate: (names) => fields.names.validate(names) || nameRefused(names, p.allowedNamePatterns, limits),
            hint: `${fields.names.hint} ${namesPossible(limits)}` },
          { ...fields.validity, value: p.leafValidityDays, max: longest,
            hint: `Set now: ${V.issuingCA.days(p.leafValidityDays)}. Possible today: up to ${V.issuingCA.days(limits.days)}. ${sentence(certificateOf(limits.endsFirst))} ends on ${V.ui.date(limits.endsAt)}.` },
          { ...fixed, name: 'signingKey', section: 'CA certificate', label: 'Signing key of the CA', value: V.ui.keyName(ca.policy.keyPolicy), hint: 'Fixed. Another key needs another CA.' },
          ...limits.names.flatMap((n, i) => [['permitted', 'DNS names only within'], ['excluded', 'DNS names never within']].filter(([key]) => n[key].length).map(([key, label]) => (
            { ...fixed, name: key + i, label, value: n[key].join(', '), hint: `Fixed by ${certificateOf(n.certificate)}.` }))),
          { ...fields.encipherment, value: oldEncipherment },
          p.allowKerberosLogon && { name: 'allowKerberosLogon', advanced: true, column: 'right', label: 'Allow sign-in to Windows through templates', type: 'checkbox', value: true,
            hint: 'If you turn it off, only the certificate templates of the CA can allow it again.' },
          { ...fields.crl, value: p.crlValidityDays, max: Math.max(fields.crl.max, p.crlValidityDays) },
          { ...fields.notice, value: oldNotice },
        ].filter(Boolean),
        onSubmit: (v) => review(ca, { revision, policy: {
          ekuTemplate: v.ekuTemplate, allowedNamePatterns: V.issuingCA.lines(v.allowedNamePatterns), leafValidityDays: v.leafValidityDays, crlValidityDays: v.crlValidityDays,
          expiryNoticeDays: v.expiryNoticeDays === oldNotice ? p.expiryNoticeDays : v.expiryNoticeDays,
          keyUsages: v.encipherment === oldEncipherment ? p.keyUsages : v.encipherment ? ['digital_signature', 'key_encipherment'] : ['digital_signature'],
          allowKerberosLogon: !!v.allowKerberosLogon,
        } }, again),
        onSuccess: () => { location.hash = V.issuingCA.href(ca.id); },
      });
    },
  };

  V.caPolicy = { href, button: policyButton, history };
})();
