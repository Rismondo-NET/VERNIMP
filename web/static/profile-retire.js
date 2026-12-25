// Retire a CA or DNS profile, or a VERNIMP CA. The server says first what still needs it.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, button, may, environment, date, openModal, closeModal, toast, $ } = V.ui;

  const retireButton = (p, kind) => button('Retire profile…', { action: 'retire-profile', data: { id: p.id, name: p.name, kind, type: p.adcs ? 'adcs' : '' } });

  /** Nothing for a CA that was never active: that one is discarded. */
  const issuingButton = (ca) => may('manage') && !V.api.isSample() && ca.draft !== 'ca' && !ca.retiredAt
    && button('Retire…', { action: 'retire-profile', data: { id: ca.id, name: ca.name, kind: 'ca', type: 'vernimp' } });

  /** Where the thing is changed that still needs the profile: [label, href]. */
  function wayOut(found, kind, id) {
    const first = found.certificates[0];
    if (found.jobId) return ['Open the job', `#jobs/${found.jobId}`];
    if (['certificates', 'reissue'].includes(found.need) && kind === 'ca') return [found.need === 'reissue' ? 'Open the replacement' : 'Replace certificates…', V.caReissue.href(id)];
    const kept = found.replacements?.kept || [];
    if (kept.some((c) => c.need === 'provider')) return ['Add a DNS provider', '#settings/dns/new?' + new URLSearchParams({ for: 'retire', profile: id })];
    if (kept.some((c) => c.need === 'team')) return ['Open teams', '#settings/teams'];
    if (first) return [`Open ${first.name}`, `#certificates/${first.id}`];
    return { enrollment: ['Open SCEP and EST', '#settings/scep'], team: ['Open teams', '#settings/teams'] }[found.need];
  }

  const certificates = (n) => n === 1 ? '1 certificate' : `${n} certificates`;
  const LISTED = 8;
  /** Certificates with what matters about each. The first ones show, the rest on request. */
  function listed(all, note) {
    const items = (some) => html`<ul class="plain retire-needs">${some.map((c) => html`<li><a class="break" href="${c.href || `#certificates/${c.id}`}">${c.name}</a>${note(c)}</li>`)}</ul>`;
    return html`${items(all.slice(0, LISTED))}${all.length > LISTED && html`<details class="destination"><summary>Show ${all.length - LISTED} more</summary>${items(all.slice(LISTED))}</details>`}`;
  }
  const validity = (c) => c.validUntil && html`<small>Valid until ${date(c.validUntil)}</small>`;
  const reason = (c) => html`<small>${c.reason}</small>`;

  const proven = (all, name) => all.length === 1 ? `${all[0].name} proves its names through ${name}.` : `${certificates(all.length)} prove their names through ${name}.`;

  const result = (done) => done && html`<p class="break" role="status"><strong>${done}</strong></p>`;

  function blocked(found, kind, id, done) {
    const way = wayOut(found, kind, id);
    const kept = found.replacements?.kept || [];
    return html`<h2 id="modal-title" tabindex="-1" class="break">${found.name} is still needed</h2>
      ${result(done)}
      <p class="break">${!kept.length ? found.reason : html`${proven(found.certificates, found.name)} ${kept.some((c) => c.need === 'provider')
        ? `No other DNS provider fits. Add one that does, then move ${kept.length === 1 ? 'the certificate' : 'them'} here.` : 'What is in the way of a move:'}`}</p>
      ${kept.length ? listed(kept, reason) : found.certificates.length > 1 && listed(found.certificates, validity)}
      <div class="dialog-footer"><button type="button" id="retire-close">Close</button>
        ${way && html`<a class="button primary break" id="retire-way-out" href="${way[1]}">${way[0]}</a>`}</div>`;
  }

  /** What holds a VERNIMP CA, and how it is moved or ended: [name, href, what to do there]. */
  const holder = ({ need, id, name }) => {
    const at = encodeURIComponent(id || '');
    return {
      certificates: [name, `#certificates/${at}`, 'Certificate. Choose Change certificate… and select another CA, or remove it from the inventory.'],
      acme: [name, `#settings/acme/${at}`, 'ACME profile. Move its clients to a profile of another CA, then revoke its credentials.'],
      scep: [name, `#settings/scep/${at}`, 'SCEP or EST profile. Move its devices to a profile of another CA. Then turn it off, finish its open requests and end its approval.'],
      team: [name, '#settings/teams', 'Team. Remove the CA from it.'],
      setup: [name || 'A system', `#secure/${at}`, 'Setup that isn’t finished. Finish or discard it.'],
      reissue: [name, id ? V.caReissue.href(id) : '#certificates/replace', 'Replacement of certificates between the two CAs. Let it finish, or stop it.'],
      job: [name || 'A job', `#jobs/${at}`, 'Unfinished job. Let it finish, or open it to see what it needs.'],
      request: [name || 'A request', `#requests?request=${at}`, 'Certificate request. Open the request to check its progress. Have another reviewer decide any request you submitted.'],
      rule: [name, '', 'Rule in the configuration of the server. It approves requests for this CA. Remove it there, then restart the server.'],
      work: ['Open work', '', name],
      approval: [V.approvals.ACTION_WORDS[name] || name, '#approvals', 'Open approval. Revoke it.'],
    }[need];
  };

  function inUse(found) {
    const { holds } = found.issuing;
    const row = (h) => {
      if (h.need === 'renewal') return html`<li><strong>Prepared renewal</strong><small>It isn’t active. Discard it first.</small>
        <div class="actions">${button('Discard renewal…', { action: 'discard-ca-draft', data: { id: found.id } })}</div></li>`;
      const [name, href, how] = holder(h);
      return html`<li>${href ? html`<a class="break" href="${href}">${name}</a>` : html`<strong>${name}</strong>`}<small>${how}</small></li>`;
    };
    const rows = (some) => html`<ul class="plain retire-needs">${some.map(row)}</ul>`;
    const several = holds.filter((h) => h.need === 'certificates').length > 1;
    return html`<h2 id="modal-title" tabindex="-1" class="break">${found.name} is still in use</h2>
      <p>Move or end ${holds.length === 1 ? 'this' : 'these'} first. Then you can retire the CA.</p>
      ${rows(holds.slice(0, LISTED))}
      ${holds.length > LISTED && html`<details class="destination"><summary>Show ${holds.length - LISTED} more</summary>${rows(holds.slice(LISTED))}</details>`}
      <div class="dialog-footer"><button type="button" id="retire-close">Close</button>
        ${several && html`<a class="button primary" id="retire-way-out" href="${V.caReissue.href(found.id)}">Replace certificates…</a>`}</div>`;
  }

  /** What stays when a VERNIMP CA stops issuing. */
  function staying({ issuing: { validUntil, restored, unsignedRequests: unsigned, unpublished, withoutRenewal: { count, certificates: valid } } }) {
    const one = unsigned.length === 1;
    return html`<p>It stops issuing now and can’t be made active again.</p>
      <dl class="definition">
        ${count > 0 && html`<div><dt>Certificates</dt><dd>${restored ? `${count === 1 ? '1 on a device stays' : `${count} on devices stay`} valid. ${V.issuingCA.RESTORED}`
          : html`${count === 1 ? '1 on a device stays valid until' : `${count} on devices stay valid. The last one VERNIMP knows of ends on`} ${date(valid[0].validUntil)}.`}
          <small>VERNIMP can still revoke ${count === 1 ? 'it' : 'them'}. Get ${count === 1 ? 'its successor' : 'their successors'} from another CA.</small>
          <details class="destination"><summary>Show ${count === 1 ? 'the certificate' : count > valid.length ? `the ${valid.length} that end last` : `the ${count} certificates`}</summary><ul class="plain retire-needs">${valid.map((c) => html`<li><a class="break" href="#certificates/${c.id}">${c.name}</a>${validity(c)}</li>`)}</ul></details></dd></div>`}
        ${restored && !count && html`<div><dt>Certificates</dt><dd>${V.issuingCA.RESTORED}</dd></div>`}
        ${unsigned.length > 0 && html`<div><dt>Unsigned requests</dt><dd>${one ? '1 request waits' : `${unsigned.length} requests wait`} for a signature. A retired CA can’t sign ${one ? 'it' : 'them'}.
          <small>Sign ${one ? 'it' : 'them'} first, or prepare ${one ? 'it' : 'them'} again with another CA. VERNIMP removes ${one ? 'it' : 'each'} one day after it was prepared.</small>
          ${listed(unsigned.map((r) => ({ ...r, href: `#certificates/sign-csr/${encodeURIComponent(r.id)}` })), () => '')}</dd></div>`}
        <div><dt>Revocation list</dt><dd>VERNIMP keeps signing and publishing it until ${date(validUntil)}.</dd></div>
        ${unpublished.length > 0 && html`<div><dt>Not published</dt><dd>${V.issuingCA.unpublished(unpublished)}</dd></div>`}
        <div><dt>Signing key</dt><dd>Stays in VERNIMP, encrypted, for the revocation list.</dd></div>
      </dl>`;
  }

  function reviewIssuing(show, found, again) {
    if (!found.ready) {
      $('#modal-title', show(inUse(found))).focus();
      return;
    }
    V.approvals.perform({
      heading: `Retire ${found.name}`,
      body: staying(found),
      question: { action: 'ca_retire', caProfileId: found.id },
      subjects: [{ type: 'ca_profile', id: found.id, name: found.name, environment: found.issuing.production ? 'production' : undefined }],
      confirmObject: { type: 'ca_profile', id: found.id },
      confirm: 'Retire CA', tone: 'danger', noDefault: true, hasKey: false,
      request: () => ['retireCaProfile', { params: { id: found.id }, body: { confirmName: found.name } }],
      recover: (error) => error.status === 409 && { message: V.forms.explain(error), action: { label: 'Review again', run: again } },
      done: `${found.name} is retired.`,
      after: () => V.app.reload(),
    });
  }

  /** The certificates of a DNS provider move to another one here, all at once. */
  function moving(found, target, done) {
    const total = found.certificates.length;
    const n = target.certificates.length;
    const ends = target.certificates.filter((c) => c.approvalEnds);
    const moves = [...ends, ...target.certificates.filter((c) => !c.approvalEnds)];
    return html`<h2 id="modal-title" tabindex="-1" class="break">${found.name} is still needed</h2>
      ${result(done)}
      <p class="break">${proven(found.certificates, found.name)}</p>
      <div class="field"><label for="retire-target">Use instead</label>
        <select id="retire-target" aria-describedby="retire-target-hint">${found.replacements.providers.map((p) => html`<option value="${p.id}" ${p.id === target.id && html`selected`}>${p.name}${p.certificates.length < total && ` (${p.certificates.length} of ${total})`}</option>`)}</select>
        <p class="hint" id="retire-target-hint">Nothing is ordered or delivered now. The next order of ${n === 1 ? 'the' : 'each'} certificate uses this provider.</p></div>
      ${ends.length > 0 && html`<p class="notice break">${ends.length < n ? `The approval for unattended renewal ends for ${ends.length} of them` : n === 1 ? 'Its approval for unattended renewal ends' : 'Their approvals for unattended renewal end'},
        because it names ${found.name}. Approve ${ends.length === 1 ? 'it' : 'each'} again on the page of the certificate before renewal is due.</p>
        ${total > 1 && html`<h3>${certificates(n)} ${n === 1 ? 'moves' : 'move'}</h3>${listed(moves, (c) => c.approvalEnds && html`<small>Its approval ends</small>`)}`}`}
      ${target.kept.length > 0 && html`<h3>${certificates(target.kept.length)} cannot move</h3>${listed(target.kept, reason)}`}
      ${total > 1 && !ends.length && html`<details class="destination"><summary>Show the ${certificates(n)} ${n === 1 ? 'that moves' : 'that move'}</summary><ul class="plain retire-needs">${moves.map((c) => html`<li class="break">${c.name}</li>`)}</ul></details>`}
      <p class="error-text" id="retire-error" role="alert"></p>
      <div class="dialog-footer"><button type="button" id="retire-close">Close</button>
        <button type="button" class="primary" id="retire-move">Move ${certificates(n)}</button></div>`;
  }

  const consequence = {
    acme: 'VERNIMP deletes the key of its account at this CA for good. The account itself stays registered there.',
    adcs: 'VERNIMP no longer orders certificates through this profile. Nothing changes at the CA.',
    dns: 'VERNIMP deletes the stored credential for good. Withdraw it at the provider too if nothing else uses it.',
  };

  /** Asks the server what still needs the profile, and shows it. done says what just happened, targetId what was chosen. */
  async function review(profile, done, targetId) {
    const { id, kind } = profile;
    const found = await V.api.call(`${kind}ProfileRetirement`, { params: { id } });
    const again = () => review(profile).catch((error) => toast(V.forms.explain(error), { tone: 'error' }));
    const show = (body) => {
      const root = openModal(body);
      $('#retire-close', root).onclick = closeModal;
      return root;
    };
    if (found.issuing) return reviewIssuing(show, { ...found, id }, again);
    if (found.replacements?.providers.length) return choose(show, found, profile, done, targetId);
    if (!found.ready && !found.records) {
      $('#retire-way-out', show(blocked(found, kind, id, done)))?.focus();
      return;
    }
    const records = found.records || [];
    // Not awaited: the dialog stays open for as long as the person needs.
    V.pieces.confirmAction({
      heading: `Retire ${found.name}`,
      body: html`${result(done)}
        ${records.length > 0 && html`<p class="break">${found.reason}</p><ul class="plain retire-needs">${records.map((r) => html`<li><code class="break">${r.name}</code><small>TXT value <code class="break">${r.value}</code></small></li>`)}</ul>`}
        <p>${consequence[kind === 'dns' ? 'dns' : profile.type || 'acme']}</p>
        <p>${records.length ? 'The profile' : 'Nothing uses this profile any more. It'} moves to Retired and stays there for the history of past certificates. This cannot be undone.</p>`,
      acknowledge: records.length > 0 && (records.length === 1 ? 'I removed this record at the provider.' : 'I removed these records at the provider.'),
      confirm: 'Retire profile', tone: 'danger', noDefault: true, hasKey: false,
      request: () => [kind === 'dns' ? 'retireDnsProfile' : 'retireCaProfile', { params: { id }, body: { confirmName: found.name, ...(records.length && { removedRecords: records }) } }],
      recover: (error) => error.status === 409 && { message: V.forms.explain(error), action: { label: 'Review again', run: again } },
      done: `${found.name} is retired.`,
      after: () => V.app.reload(),
    });
  }

  function choose(show, found, profile, done, targetId) {
    const providers = found.replacements.providers;
    const target = providers.find((p) => p.id === targetId) || providers[0];
    const root = show(moving(found, target, done));
    const select = $('#retire-target', root), move = $('#retire-move', root);
    select.onchange = () => choose(show, found, profile, done, select.value);
    const failed = (error) => {
      if (!move.isConnected) return toast(V.forms.explain(error), { tone: 'error' });
      move.disabled = select.disabled = false;
      move.textContent = `Move ${certificates(target.certificates.length)}`;
      $('#retire-error', root).textContent = V.forms.explain(error);
    };
    move.onclick = async () => {
      move.disabled = select.disabled = true;
      move.textContent = 'Moving…';
      try {
        const { moved } = await V.api.call('moveDnsCertificates', { params: { id: profile.id }, body: { dnsProfileId: target.id, reviewed: target.reviewed } });
        await review(profile, moved && `${certificates(moved)} now ${moved === 1 ? 'uses' : 'use'} ${target.name}.`);
      } catch (error) {
        // Something changed since it was shown. The dialog shows the new state, and why nothing moved.
        if (error.status === 409 && move.isConnected) await review(profile, V.forms.explain(error), target.id).catch(failed);
        else failed(error);
      }
    };
    select.focus();
  }

  V.actions.register('retire-profile', async (element) => {
    const label = element.textContent;
    element.disabled = true;
    element.textContent = 'Checking…';
    try {
      await review(element.dataset);
    } catch (error) {
      toast(V.forms.explain(error), { tone: 'error' });
    } finally {
      element.disabled = false;
      element.textContent = label;
    }
  });

  /** Back from adding a DNS provider: the dialog that asked for it opens again. */
  const resume = (id) => review({ id, kind: 'dns' }).catch((error) => toast(V.forms.explain(error), { tone: 'error' }));

  /** The retired profiles below the list. typeName turns a source or provider id into its name. */
  const section = (retired, typeName, open) => retired?.length > 0 && html`<details class="destination" id="retired-profiles" ${open && html`open`}><summary>Retired (${retired.length})</summary>
    <p>Kept for the history of past certificates. They cannot be chosen.</p>
    ${V.tables.list('retired-profile', retired, {
      caption: 'Retired profiles', noun: 'retired profiles', placeholder: 'Search name or type', sort: 'name', prefix: 'retired', quiet: true,
      search: (p) => [p.name, typeName(p.type), p.scope],
      columns: [
        { id: 'name', label: 'Name', locked: true, value: (p) => p.name, cell: (p) => p.type === 'vernimp' ? html`<a class="break" href="${V.issuingCA.href(p.id)}">${p.name}</a>` : html`<span class="break">${p.name}</span>` },
        { id: 'type', label: 'Type', value: (p) => typeName(p.type), cell: (p) => html`${typeName(p.type)}${p.validUntil && html`<small>${Date.parse(p.validUntil) > V.ui.clock.now() ? 'Publishes its revocation list until' : 'CA certificate expired on'} ${date(p.validUntil)}</small>`}${p.scope.length > 0 && html`<small class="break">${p.scope.join(', ')}</small>`}` },
        { id: 'environment', label: 'Environment', value: (p) => V.ui.ENVIRONMENTS[p.environment], cell: (p) => environment(p.environment) },
        { id: 'retired', label: 'Retired', value: (p) => p.retiredAt, cell: (p) => date(p.retiredAt) },
      ],
    })}</details>`;

  V.profileRetire = { button: retireButton, issuingButton, section, resume };
})();
