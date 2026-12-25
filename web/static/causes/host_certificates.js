(() => {
  'use strict';
  // Certificates that services of a host use and that VERNIMP does not manage.
  const V = window.Vernimp;
  const { register } = V.causes;
  const CODE = 'unmanaged_expiring';

  register({
    unmanaged_expiring: { icon: 'clock', short: 'a certificate outside VERNIMP expires' },
    found_expiring: { icon: 'clock', short: 'a found certificate expires' },
  });

  // Where the repair is on the host itself. Any other service has one sentence in the host page's list.
  const GUIDES = {
    entra_connector: () => V.ui.html`<p>The connector gets its certificate from Microsoft. It cannot be replaced by hand.</p><ol>
      <li>On the computer, check that the service Microsoft Entra private network connector (WAPCSvc) runs and that it reaches Microsoft.</li>
      <li>If the certificate has ended, register the connector again. Run PowerShell as administrator: <code>Import-Module MicrosoftEntraPrivateNetworkConnectorPSModule</code>, then <code>Register-MicrosoftEntraPrivateNetworkConnector</code></li>
      <li>Restart the service: <code>Restart-Service -Name WAPCSvc</code></li>
      <li>Choose Inspect now in VERNIMP. The warning closes when the connector uses a new certificate.</li>
    </ol>`,
    nps: (ev) => V.ui.html`<ol>
      <li>Install the new certificate, with its private key, in the personal store of the computer.${ev.connection && V.ui.may('manage') && V.ui.html` VERNIMP can do that at every renewal: <a href="${V.secure.href(ev.connection, { place: 'windows_store' })}">Put it in the certificate store…</a>`}</li>
      <li>On the computer, run <code>nps.msc</code>. Open Policies, then Network Policies.</li>
      <li>In each policy with the old certificate, open Constraints, then Authentication Methods. Select Microsoft: Protected EAP (PEAP) or Microsoft: Smart Card or other certificate, choose Edit and pick the new certificate.</li>
      <li>Do the same in Connection Request Policies if a policy there sets its own authentication.</li>
      <li>Test a sign-in. If it still shows the old certificate, restart the service IAS when nobody needs it. That also stops Remote Desktop Gateway on the same computer.</li>
      <li>Choose Inspect now in VERNIMP. The warning closes when the old certificate is no longer in use.</li>
    </ol>`,
  };

  const evidenceOf = (a) => (String(a?.condition).split(':')[0] === CODE && a.cause?.evidence) || null;
  const reviewHref = (ev) => ev.inspection && `#hosts/${encodeURIComponent(ev.hostId)}/certificates/${ev.fingerprint}?inspection=${encodeURIComponent(ev.inspection)}`;
  /** The services of a certificate, each once. */
  const services = (places) => [...new Map((places || []).map((p) => [p.service, p])).values()];

  /** What to do about the certificate, for each service that uses it. Without places it is no longer in use there. */
  function guide(ev) {
    const { html, may } = V.ui;
    if (!ev.places?.length) return html`<p>The latest inspection no longer finds this certificate in use. The warning closes within a minute.</p>`;
    const byHand = services(ev.places).filter((p) => !p.kind);
    return html`<div class="cause-step">${ev.canManage && html`<p><strong>Next step.</strong> ${may('manage')
        ? 'Let VERNIMP manage it. It then renews the certificate and delivers it in time.'
        : 'An administrator can let VERNIMP manage it. It then renews the certificate and delivers it in time.'}</p>`}
      ${byHand.map((p) => {
        const steps = GUIDES[p.service]?.(ev);
        const words = steps || html`<p>${V.hostServiceRenewal?.(p.service) || 'Replace the certificate in the settings of the service.'} Then choose Inspect now.</p>`;
        return html`<details class="host-certificate-guide" data-detail="guide-${ev.fingerprint}-${p.service}" ${!ev.canManage && html`open`}><summary>${p.service === 'entra_connector' ? 'Repair the renewal of' : 'Replace it in'} ${p.label}</summary>${words}</details>`;
      })}
      ${ev.observedAt && html`<p class="muted">Read from the computer ${V.ui.when(ev.observedAt)}.</p>`}</div>`;
  }

  V.hostCertificates = {
    evidenceOf,
    /** The alert behind a row of the system page, if it is about such a certificate. */
    ofIncident: (i) => i.cause?.code === CODE && i.cause.evidence?.fingerprint ? { condition: CODE, state: 'open', cause: i.cause, objectName: i.object.name } : null,
    alertExtra: (a) => { const ev = evidenceOf(a); return ev ? guide(ev) : ''; },
    /** The buttons of the alert. Everybody else keeps Open agent. `tone` is that of the first button. */
    alertButtons(a, tone = 'primary') {
      const { html, may } = V.ui;
      const ev = evidenceOf(a);
      if (!ev || a.state !== 'open' || !may('manage')) return '';
      return html`${ev.canManage && V.ui.linkButton('Let VERNIMP manage it…', reviewHref(ev), tone)}
        ${elsewhereButton({ id: ev.hostId, hostname: a.objectName }, ev.fingerprint, ev.certificateName)}`;
    },
    elsewhereButton: (...args) => elsewhereButton(...args),
    choiceWords: (...args) => choiceWords(...args),
    many: (n) => many(n),
    blockWords: (...args) => blockWords(...args),
    quietComputers: (...args) => quietComputers(...args),
    list: (...args) => list(...args),
  };
  const HANDLED = 'Handled elsewhere…';
  const elsewhereButton = (h, fingerprint, name, tone) => V.ui.button(V.ui.html`${HANDLED}${name && V.ui.html`<span class="visually-hidden"> for ${name}</span>`}`,
    { action: 'host-certificate-elsewhere', data: { id: h.id, host: h.hostname, fingerprint, name: name || '' }, tone });

  // ---- what VERNIMP does not warn about ---------------------------------------------------------
  const many = (n) => `${n} certificate${n === 1 ? '' : 's'}`;
  // This file loads before the pages, so the actions behind the buttons are in views-hosts.js.
  /** What a choice covers. The certificate itself has a name only while a computer still reports it. */
  function choiceWords(c) {
    const { html, shortFp } = V.ui;
    if (c.covers === 'computer') return 'All certificates outside VERNIMP';
    if (c.covers === 'service') return html`Each certificate of <strong class="break">${c.name || c.value}</strong>`;
    if (c.covers === 'issuer') return html`Each certificate from <strong class="break">${c.name || c.value}</strong>`;
    return html`Only this certificate${c.name && html`: <strong class="break">${c.name}</strong>`} <small>SHA-256 ${shortFp(c.value)}</small>`;
  }

  const listed = (words) => new Intl.ListFormat('en-GB').format(words);
  /** Why no warning comes about a service although somebody turned them on: the choices that keep it quiet. */
  const blockWords = (choices) => listed([...new Set(choices.map((c) => c.covers === 'computer' ? 'all warnings are off for the whole computer' : c.covers === 'service' ? 'this service is handled elsewhere'
    : c.covers === 'issuer' ? `certificates from ${c.name || c.value} are handled elsewhere` : 'this certificate is handled elsewhere'))]);
  /** Computers that stay quiet although the warnings are on for all, each with the reason. */
  const quietComputers = (quiet) => listed([...quiet.slice(0, 5).map((q) => `${q.host} (${blockWords(q.blockedBy)})`), ...(quiet.length > 5 ? [`${quiet.length - 5} more`] : [])]);

  /** Everything that is quiet, on the page Renewal policy, and the services that are quiet until somebody wants warnings. */
  function list({ choices: all, selfRenewing = [] }) {
    const choices = all.filter((c) => !c.watched);
    const { html, table, fit, button, when, may } = V.ui;
    const change = (label, name, data) => may('manage') && !V.api.isSample() && button(html`${label}<span class="visually-hidden"> about ${name}</span>`, { action: 'host-certificate-watch', data, tone: 'link' });
    const now = (n) => n ? many(n) : html`<span class="muted">None</span>`;
    const act = (label, name, action, data) => may('manage') && !V.api.isSample() && button(html`${label}<span class="visually-hidden">: ${name}</span>`, { action, data, tone: 'link' });
    const selfById = new Map(selfRenewing.map((s) => [s.id, s]));
    const watched = selfRenewing.flatMap(({ id, name, quietOn = [] }) => {
      const some = all.filter((c) => c.watched && c.value === id), every = some.find((c) => !c.hostId);
      const stop = (c) => act('Stop warning', name, 'service-unwatch', { id: c.hostId || '', host: c.host || '', service: id, name });
      const here = (c) => quietOn.find((q) => q.hostId === c.hostId)?.blockedBy;
      const line = (c, where) => [html`<span class="break">${name}</span>`, where, html`${here(c) ? `Warnings on, but none come: ${blockWords(here(c))}` : 'Warnings on'}
        ${!c.hostId && quietOn.length > 0 && html`<div class="break">Not on ${quietComputers(quietOn)}</div>`}<small>${c.by}, ${when(c.at)}</small>`, stop(c)];
      return [every ? line(every, 'All computers') : [html`<span class="break">${name}</span>`, 'All computers', html`<span class="muted">Warnings off</span>`, act('Turn on warnings…', name, 'service-watch', { service: id, name })],
        ...some.filter((c) => c.hostId).map((c) => line(c, html`<a class="break" href="#hosts/${encodeURIComponent(c.hostId)}">${c.host || 'Computer'}</a>`))];
    });
    return html`<p>These are certificates outside VERNIMP that services on your computers use or that a scan found. Certificates that VERNIMP manages always warn.</p>
      ${choices.length ? table(['Certificates', 'Computers', fit('Covers now'), 'Chosen by', ''], choices.map((c) => {
        const self = c.covers === 'service' ? selfById.get(c.value) : null;
        const buttonCell = self
          ? act('Warn again…', self.name, 'service-watch', { id: c.hostId || '', host: c.host || '', service: self.id, name: self.name })
          : change('Warn again', c.name || c.host || 'this certificate', { id: c.hostId || '', covers: c.covers, value: c.value });
        return [html`<div>${choiceWords(c)}</div>`,
          c.hostId ? html`<a class="break" href="#hosts/${encodeURIComponent(c.hostId)}">${c.host || 'Computer'}</a>` : 'All computers', now(c.count), html`${c.by}<small>${when(c.at)}</small>`, buttonCell];
      }), 'Chosen by an administrator')
        : html`<p class="muted">Nothing yet. A warning about a certificate outside VERNIMP has the button Handled elsewhere.</p>`}
      ${watched.length > 0 && html`<h3>Services that renew their certificate by themselves</h3>
        <p>VERNIMP warns about these only where you turn that on.</p>
        ${table(['Service', 'Computers', 'Warnings', ''], watched, 'Services that renew their certificate by themselves')}`}`;
  }
})();
