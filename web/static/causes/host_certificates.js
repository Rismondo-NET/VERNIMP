(() => {
  'use strict';
  // Certificates that services of a host use and that VERNIMP does not manage.
  const V = window.Vernimp;
  const { register } = V.causes;
  const CODE = 'unmanaged_expiring';

  register({
    unmanaged_expiring: { icon: 'clock', short: 'a certificate outside VERNIMP expires soon',
      // The server writes the date in UTC. Here it stands as everywhere else in the console.
      headline: (c) => String(c.summary || '').replace(/\d{4}-\d\d-\d\dT[\d:]+Z/, (at) => V.ui.dateTime(at)) },
  });

  // Where the repair is on the host itself. Any other service has one sentence in the host page's list.
  const GUIDES = {
    nps: (ev) => V.ui.html`<ol>
      <li>Install the new certificate, with its private key, in the personal store of the computer.${ev.connection && V.ui.may('manage') && V.ui.html` VERNIMP can do that at every renewal: <a href="${V.secure.href(ev.connection, { place: 'windows_store' })}">Put it in the certificate store…</a>`}</li>
      <li>On the computer, run <code>nps.msc</code>. Open Policies, then Network Policies.</li>
      <li>In each policy with the old certificate, open Constraints, then Authentication Methods. Select Microsoft: Protected EAP (PEAP) or Microsoft: Smart Card or other certificate, choose Edit and pick the new certificate.</li>
      <li>Do the same in Connection Request Policies if a policy there sets its own authentication.</li>
      <li>Restart the service: <code>Restart-Service -Name IAS</code></li>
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
        return html`<details class="host-certificate-guide" data-detail="guide-${ev.fingerprint}-${p.service}" ${!ev.canManage && html`open`}><summary>Replace it in ${p.label}</summary>${words}</details>`;
      })}
      ${ev.observedAt && html`<p class="muted">Read from the computer ${V.ui.when(ev.observedAt)}.</p>`}</div>`;
  }

  V.hostCertificates = {
    evidenceOf,
    alertExtra: (a) => { const ev = evidenceOf(a); return ev ? guide(ev) : ''; },
    /** The buttons of the alert. Everybody else keeps Open agent. */
    alertButtons(a) {
      const { html, may } = V.ui;
      const ev = evidenceOf(a);
      if (!ev || a.state !== 'open' || !may('manage')) return '';
      return html`${ev.canManage && html`<a class="button primary" href="${reviewHref(ev)}">Let VERNIMP manage it…</a>`}
        ${elsewhereButton({ id: ev.hostId, hostname: a.objectName }, ev.fingerprint, ev.certificateName)}`;
    },
    elsewhereButton: (...args) => elsewhereButton(...args),
  };
  const elsewhereButton = (h, fingerprint, name) => V.ui.button(V.ui.html`Handled elsewhere…${name && V.ui.html`<span class="visually-hidden"> for ${name}</span>`}`,
    { action: 'host-certificate-elsewhere', data: { id: h.id, host: h.hostname, fingerprint, name: name || '' } });
})();
