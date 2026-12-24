// Which repair belongs to a cause. This is the only place that decides it: pages ask it for the main button of
// something that stopped, and the repair dialog asks it what to do.
(function () {
  'use strict';
  const V = window.Vernimp;
  const { button, linkButton } = V.ui;
  const { model, api } = V;
  const CREDENTIAL = ['credential_rejected', 'dns_provider_authentication_failed', 'dns_tsig_key_rejected'];
  const SILENT = ['device_unreachable', 'dns_provider_unreachable', 'dns_provider_unavailable'];
  const EAB = ['ca_eab_rejected', 'ca_eab_required'];
  const canRepair = () => V.ui.may('manage') && !api.isSample();
  const WORDS = { dns_profile: 'DNS provider', ca_profile: 'certificate authority', connection_profile: 'connection' };

  /**
   * Whether an order waits for its next attempt after a failed one. A failed attempt always has a cause; a pause while the CA
   * works has none, or one for information. A retry keeps the old cause, but clears the error and is due at once.
   */
  const waits = (job) => job?.state === 'queued' && !!job.error && !!job.cause && job.cause.severity !== 'info' && Date.parse(job.nextRunAt) > Math.max(Date.parse(job.updatedAt), V.ui.clock.now());

  /**
   * The repair of a cause: { kind, type, id, name }, or null when the console has none. kind is 'credential' (enter a
   * new one), 'eab' (enter the EAB credential, first when there was none) or 'silent' (see whether it answers again). object is what the cause is
   * about, for a cause that does not name it.
   */
  function of(c, object) {
    if (!c) return null;
    const ev = c.evidence || {};
    const at = ev.dnsProfileId ? { type: 'dns_profile', id: ev.dnsProfileId, name: ev.dnsProfile }
      : ev.caProfileId ? { type: 'ca_profile', id: ev.caProfileId, name: ev.caProfile }
      : ev.connectionProfileId ? { type: 'connection_profile', id: ev.connectionProfileId, name: ev.connectionProfile }
      : WORDS[object?.type] && object.id ? { type: object.type, id: object.id, name: object.name } : null;
    if (!at) return null;
    at.name ||= `the ${WORDS[at.type]}`;
    if (EAB.includes(c.code)) return at.type === 'ca_profile' ? { kind: 'eab', first: c.code === 'ca_eab_required', ...at } : null;
    if (CREDENTIAL.includes(c.code)) return at.type === 'ca_profile' ? null : { kind: 'credential', ...at };
    return SILENT.includes(c.code) ? { kind: 'silent', ...at } : null;
  }

  /** Whether the repair dialog can do it. A connection that signs in with a certificate, and a host that calls VERNIMP itself, have their repair elsewhere. */
  function here(r, thing, kind) {
    if (r.type === 'dns_profile') return r.kind === 'silent' || kind?.fields?.length > 0;
    if (r.type !== 'connection_profile') return true;
    const own = (thing.config?.credential_kind || kind?.connection?.credential_kind) === 'certificate_assertion';
    return !own && (r.kind === 'credential' || (!kind?.connection && !kind?.capabilities?.async_external_actor && !kind?.capabilities?.in_process));
  }

  /** The page of the thing itself. */
  const pageOf = (r) => (r.type === 'connection_profile' ? '#consumers/connections/' : r.type === 'dns_profile' ? '#settings/dns?profile=' : '#settings/ca?profile=') + encodeURIComponent(r.id);

  /** Who can do it, for somebody who may not. */
  const ask = (r) => `Ask an administrator to ${r.kind === 'silent' ? `check ${r.name}` : `replace the ${r.kind === 'eab' ? 'EAB credential' : 'credential'} of ${r.name}`}.`;

  /** The button that opens the repair dialog. work is the order or delivery that the page shows: { job } or { delivery }. */
  function open(r, work = {}, label = '') {
    return { action: 'open-repair', data: { type: r.type, id: r.id, kind: r.kind, name: r.name, ...work },
      label: label || (r.kind === 'silent' ? `Check ${r.type === 'ca_profile' ? 'CA' : WORDS[r.type]}…` : r.first ? 'Enter EAB credential…' : 'Replace credential…') };
  }

  /** The next step of a cause as a button, for causes.js. null when the console cannot repair it or this person may not. */
  function step(c, object, work) {
    const replaced = c?.evidence?.credentialReplaced;
    const r = canRepair() && !(replaced && c.evidence.retryRunning) && of(c, object);
    if (!r) return null;
    const what = r.type === 'connection_profile' ? 'delivery' : 'order';
    return { want: 'link', direct: true, href: pageOf(r), ...open(r, work, replaced && `Continue ${what}…`),
      text: replaced ? `The credential was replaced. The ${what} can continue.`
        : r.kind === 'silent' ? `See whether ${r.name} answers now. What it stopped then continues.` : `${r.first ? 'Enter the EAB credential' : 'Replace the credential'}. What it stopped then continues.` };
  }

  /**
   * What removes the cause of a stopped order: { note, label, action, data } or { note, label, href }; { note } alone for
   * somebody who may not do it; { ready, note } when it is repaired; null when nothing in the console can repair it.
   * retry says that a retry can help without it.
   */
  function order(job, here = '') {
    const c = job?.cause;
    // An order that waits for its next attempt can be helped now.
    const waiting = waits(job);
    if (!c || job.approvalQuestion || !(waiting || model.isParked(job))) return null;
    const replaced = c.evidence?.credentialReplaced;
    const r = of(c);
    if (waiting && (replaced || !r)) return null;
    // Refused as long as the key is marked. A retry helps only after the mark was removed.
    if (c.code === 'key_leaked') return { retry: true, note: 'Ask the holder of the key to create a new one and to send a new request.' };
    if (r) {
      if (!canRepair()) return replaced ? { ready: true, note: 'The credential was replaced. Retry the order.' } : { retry: r.kind === 'silent' && !waiting, note: ask(r) };
      if (replaced) return { ...open(r, { job: job.id }, 'Continue order…'), note: 'The credential was replaced. The order can continue.' };
      return { ...open(r, { job: job.id }), note: r.kind === 'silent'
        ? `See whether ${r.name} answers now. ${waiting ? `Next automatic attempt: ${V.ui.dateTime(job.nextRunAt)}.` : 'The order then continues.'}`
        : `${r.kind === 'eab' ? 'Enter the key ID and HMAC key from the CA' : `Replace the credential of ${r.name}`}. The order then continues.` };
    }
    if (replaced) return { ready: true, note: 'The credential was replaced. Retry the order.' };
    const next = V.causes.CODES[c.code]?.step?.(c, { certificateHref: here, here });
    return next?.want === 'link' && next.href && next.href !== here && next.href !== '#certificates'
      ? { label: next.label, href: next.href, note: next.text, retry: !CREDENTIAL.includes(c.code) } : null;
  }

  /** The same for a delivery that stopped at the connection of its consumer. */
  function delivery(d, consumer) {
    const c = d?.failure;
    const p = consumer?.profile;
    if (!c || !p || !model.isParked(d)) return null;
    const r = of(c, { type: 'connection_profile', id: p.id, name: p.name });
    if (r?.kind === 'credential') {
      if (c.evidence?.credentialReplaced) return canRepair() ? { ...open(r, { delivery: d.id }, 'Continue delivery…'), note: 'The credential was replaced. The delivery can continue.' } : null;
      return !canRepair() ? { note: ask(r) }
        : !here(r, p, consumer.manifest) ? { label: 'Open connection', href: pageOf(r), note: `${p.name} rejected the sign-in. Renew its access on the connection.` }
        : { ...open(r, { delivery: d.id }), note: `${p.name} rejected the stored credential. Replace it. The delivery then continues.` };
    }
    if (r?.kind === 'silent' && canRepair() && p.status === 'ok' && here(r, p, consumer.manifest))
      return { ...open(r, { delivery: d.id }), note: `${p.name} (${model.addressOf(p)}) did not answer. See whether it answers now. The delivery then continues.` };
    return null;
  }

  const control = (fix, tone = 'primary') => !fix?.label ? ''
    : fix.href ? linkButton(fix.label, fix.href, tone) : button(fix.label, { action: fix.action, data: fix.data, tone });

  V.repair = { of, waits, here, pageOf, ask, step, order, delivery, control, canRepair, WORDS };
})();
