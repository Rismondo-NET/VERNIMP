// Take over a certificate that a server already uses: from a sighting or from a watched service.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { api } = V;
  const { $, html, put, linkButton, button, may, date } = V.ui;

  const LABEL = 'Let VERNIMP manage it…';
  const path = (base, id) => `${base}/${encodeURIComponent(id)}`;
  const address = (x) => x.host && x.port ? V.model.addressOf({ host: x.host, port: x.port }) : '';

  /** A name a CA can put into a new certificate here: a DNS name with a domain, also a wildcard. */
  const renewable = (name) => /^(\*\.)?([a-z0-9_-]{1,63}\.)+[a-z0-9-]{1,63}\.?$/i.test(name) && !/^[\d.]+$/.test(name);
  const bare = (name) => name.toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  const zoneFor = (name, zones) => zones.map(bare).filter((zone) => bare(name) === zone || bare(name).endsWith('.' + zone))
    .sort((a, b) => b.length - a.length)[0] || '';
  /** The providers that answer these names, one for each name: the one with the closest zone. */
  function providersFor(names, providers) {
    const chosen = names.map((name) => providers.map((p) => [p.id, zoneFor(name, p.zones).length])
      .filter(([, length]) => length).sort((a, b) => b[1] - a[1])[0]?.[0]);
    return [...new Set(chosen.filter(Boolean))];
  }

  const ORDER = ['lab', 'staging', 'production'];
  const highest = (...values) => ORDER[Math.max(0, ...values.map((value) => ORDER.indexOf(value)))];

  /** Where the new certificate is installed next. The address goes along. */
  function nextStep(x, certificateId = x.claim?.certificateId, draft = x.claim?.draft) {
    if (draft?.consumerId) return ['Review the binding', path('#consumers', draft.consumerId) + '/bind?' + new URLSearchParams({ certificate: certificateId, sighting: x.id })];
    const query = new URLSearchParams({ certificate: certificateId });
    if (x.protocol === 'tls' && address(x)) {
      query.set('at', address(x));
      if (x.sni) query.set('sni', x.sni);
    }
    return ['Choose the system', '#secure?' + query];
  }

  function missing(x, managed) {
    const query = '?' + new URLSearchParams({ for: 'takeover', sighting: x.id });
    // An ACME authority exists, so only its proof of control is missing.
    const [text, label, target] = managed.length
      ? ['VERNIMP proves to the certificate authority that the names are yours. For that it needs access to the DNS of these names.', 'Add a DNS provider', '#settings/dns/new']
      : ['VERNIMP needs a certificate authority that issues the new certificate.', 'Add a certificate authority', '#settings/ca/new'];
    return html`<p>${text} After saving you come back to this certificate.</p>
      <p>For internal names, <a href="#settings/ca/adcs/new${query}">connect Microsoft AD CS</a> or <a href="#settings/ca/vernimp/new${query}">create a VERNIMP CA</a>.</p>
      ${closing(html`<button type="button" data-action="cancel-editor">Cancel</button>${linkButton(label, target + query, 'primary')}`)}`;
  }

  /** The buttons below a dialog without a form, where a form has them. */
  const closing = (buttons) => html`<div class="form"><div class="form-actions">${buttons}</div></div>`;

  function done(x, made) {
    const [label, href] = nextStep(x, made.certificateId, made.draft);
    const at = address(x);
    return html`<p id="takeover-done" role="status">${at ? html`<strong class="break">${at}</strong> still uses its old certificate.` : 'Your servers still use the old certificate.'}
        ${made.draft?.consumerId ? 'Review where the new one goes, then issue and deliver it.' : 'Choose the system that receives the new one, then issue and deliver it.'}</p>
      ${closing(html`${linkButton('Open certificate', path('#certificates', made.certificateId))}${linkButton(label, href, 'primary')}`)}`;
  }

  /** The form. observed is what was found; the lists are what this installation offers. */
  function spec(observed, { caProfiles, dnsProfiles, consumers, adapters, connectionProfiles, certificates = [] }) {
    const authorities = caProfiles.filter((p) => ['adcs-agent', 'vernimp'].includes(p.source) || (p.source === 'acme' && dnsProfiles.length));
    const names = observed.names || [];
    const usable = names.filter(renewable);
    const option = (p) => ({ value: p.id, label: `${p.name} (${V.ui.ENVIRONMENTS[p.environment] || p.environment})` });
    const authority = (id) => authorities.find((p) => p.id === id) || (authorities.length === 1 ? authorities[0] : null);
    const kindsOf = (consumer) => V.model.bindingKinds(consumer, adapters.find((a) => a.type === consumer?.adapterType)).filter((k) => !V.model.consumerConflict(consumer, k));
    // Only a system whose connection leads to this address can be meant.
    const here = connectionProfiles.filter((p) => p.host && p.host === observed.host && p.port === observed.port).map((p) => p.id);
    const systems = consumers.filter((c) => here.includes(c.connectionProfileId) && kindsOf(c).length);
    const system = (id) => systems.find((c) => c.id === (id ?? (systems.length === 1 ? systems[0].id : '')));
    const suggested = providersFor(usable, dnsProfiles);
    // An archived certificate keeps its name.
    const free = (name) => {
      const taken = new Set(certificates.map((c) => c.name));
      let next = name;
      for (let n = 2; taken.has(next); n++) next = `${name} ${n}`;
      return next;
    };
    // What the person changed stays; everything else follows the authority and the providers.
    const ticked = new Map();
    let ownEnvironment = '';
    const state = (v) => {
      const ca = authority(v.caProfileId);
      const acme = ca?.source === 'acme';
      const providers = dnsProfiles.filter((p) => (v.dnsProfileIds ?? (dnsProfiles.length === 1 ? [dnsProfiles[0].id] : suggested)).includes(p.id));
      const zones = providers.flatMap((p) => p.zones);
      const covered = (name) => !acme || !!zoneFor(name, zones);
      return { ca, acme, providers, covered, consumer: system(v.systemId),
        names: usable.filter((name) => ticked.has(name) ? ticked.get(name) : covered(name)) };
    };
    const fields = (v) => {
      const now = state(v);
      const kinds = now.consumer ? kindsOf(now.consumer) : [];
      const kind = kinds.find((k) => k.kind === v.kind) || (kinds.length === 1 ? kinds[0] : null);
      const prefix = `param.${now.consumer?.id}.${kind?.kind}.`;
      return [
        { name: 'name', label: 'Certificate name', type: 'text', required: true, value: free((usable[0] || names[0] || observed.host || '').replace(/^\*\./, '').slice(0, 60)),
          validate: (value) => /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/.test(value) ? '' : 'Use 1 to 64 letters, digits, spaces, dots, hyphens or underscores, starting with a letter or digit.' },
        { name: 'caProfileId', label: 'Certificate authority', type: 'select', required: true, value: now.ca?.id || '', options: authorities.map(option) },
        ...(now.acme ? [{ name: 'dnsProfileIds', label: 'DNS providers', type: 'choices', required: true, value: now.providers.map((p) => p.id),
          options: dnsProfiles.map((p) => ({ ...option(p), hint: p.zones.join(', ') })) }] : []),
        ...(names.length ? [{ name: 'names', label: 'Names in the new certificate', type: 'choices', flag: false, derivedValue: true, value: now.names,
          validateEmpty: true, validate: (value, all) => value.length || all.extra?.length ? '' : 'Tick at least one name or add one.',
          options: names.map((name) => !renewable(name) ? { value: name, label: name, disabled: true, hint: 'Not a DNS name. It cannot be renewed here.' }
            : { value: name, label: name, hint: now.covered(name) ? '' : 'No chosen DNS provider covers this name.' }) }] : []),
        { name: 'extra', label: names.length ? 'Other names' : 'Names in the new certificate', type: 'list', rows: 2, required: !names.length,
          ...(names.length ? { fold: 'Add another name' } : {}), hint: 'One DNS name per line.',
          validate: (value) => { const wrong = value.find((name) => !renewable(name)); return wrong ? `${wrong} is not a DNS name.` : ''; } },
        ...(systems.length ? [{ name: 'systemId', label: 'System at this address', type: 'select', flag: false, value: now.consumer?.id || '', placeholder: 'Choose later',
          options: systems.map(option) }] : []),
        ...(now.consumer ? [
          { name: 'kind', label: 'Place on the system', type: 'select', required: true, value: kind?.kind || '', options: kinds.map((k) => ({ value: k.kind, label: k.description })) },
          ...(kind?.params || []).map((p) => ({ name: prefix + p, label: p, type: 'text', required: true, value: v[prefix + p] })),
        ] : []),
        { ...V.settingsFields.environment(), derivedValue: true, value: ownEnvironment || highest(now.ca?.environment, ...now.providers.map((p) => p.environment), now.consumer?.environment),
          hint: 'Orders and deliveries in Production need an approval that names them.' },
        { name: 'keyPolicy', label: 'Key of the new certificate', type: 'select', required: true, noPlaceholder: true, advanced: true, value: 'rsa-3072',
          options: [{ value: 'rsa-3072', label: 'RSA 3072' }, { value: 'ecdsa-p256', label: 'ECDSA P-256' }] },
      ];
    };
    return {
      // With public authorities only, none of the names could be proven.
      uncovered: usable.length > 0 && !suggested.length && authorities.every((p) => p.source === 'acme'),
      fields, authorities, redrawOn: ['caProfileId', 'dnsProfileIds', 'systemId', 'kind'],
      onChange(v, name) {
        if (name === 'environment') ownEnvironment = v.environment;
        if (name !== 'names') return;
        for (const one of usable) if (state(v).names.includes(one) !== v.names.includes(one)) ticked.set(one, v.names.includes(one));
      },
      body(v) {
        const { consumer, acme } = state(v);
        const body = { name: v.name, names: [...new Set([...(v.names || []), ...(v.extra || [])])], caProfileId: v.caProfileId, environment: v.environment, keyPolicy: v.keyPolicy };
        if (acme) body.dnsProfileIds = v.dnsProfileIds;
        if (consumer) {
          const prefix = `param.${consumer.id}.${v.kind}.`;
          body.draft = { consumerId: consumer.id, kind: v.kind,
            params: Object.fromEntries(Object.entries(v).filter(([key]) => key.startsWith(prefix)).map(([key, value]) => [key.slice(prefix.length), value])) };
        }
        return body;
      },
    };
  }

  async function open(x) {
    let made = null;
    const root = V.ui.openEditor('Let VERNIMP manage this certificate', { owner: null, onClose(destination) {
      if (destination) location.hash = destination;
      else if (made) V.app.reload(); // the page behind still shows the state before
    } });
    const host = $('#form-host', root);
    const shown = () => root.isConnected && V.ui.activeEditor()?.root === root;
    put(host, html`<p role="status">Loading certificate authorities…</p>`);
    V.ui.focusEditor(root);
    let lists;
    try {
      lists = Object.assign({}, ...await Promise.all(['caProfiles', 'dnsProfiles', 'consumers', 'adapters', 'connectionProfiles', 'certificateInventory'].map((name) => api.call(name))));
    } catch (error) {
      if (shown()) put(host, html`<p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p>
        ${closing(html`<button type="button" data-action="cancel-editor">Close</button>`)}`);
      return;
    }
    if (!shown()) return;
    const form = spec(x, lists);
    if (!form.authorities.length || form.uncovered) {
      put(host, missing(x, lists.caProfiles.filter((p) => p.source === 'acme')));
      $('a.primary', host).focus();
      return;
    }
    const at = address(x);
    V.forms.mount(host, {
      id: 'takeover', labelledBy: 'modal-title', submit: 'Set up certificate', onCancel: () => V.ui.requestModalClose(),
      intro: html`<p class="break">${at ? html`Found at <strong>${at}</strong>${x.sni && html` as <strong>${x.sni}</strong>`}` : html`Found in a public log as <strong>${x.names?.[0]}</strong>`}, valid until ${date(x.notAfter)}.
        Nothing changes there until you deliver the new certificate.</p>`,
      fields: form.fields, redrawOn: form.redrawOn, onChange: form.onChange,
      async onSubmit(values) {
        try {
          return await api.call('claimDiscovery', { params: { id: x.id }, body: form.body(values) });
        } catch (error) {
          if (error.unreachable) throw new api.ApiError('The server did not answer. Close this dialog and check whether the certificate was set up before you try again.');
          if (error.status === 409 && /Choose another name/.test(error.message)) error.field = 'name';
          const refused = { discovery_claim_names: 'Not a DNS name', discovery_claim_dns: 'Not covered' }[error.cause?.code];
          if (refused) {
            // The sentence below the form says what to do; the field only marks which names are meant.
            const names = error.cause.evidence?.names;
            error.field = (names || []).some((name) => x.names?.includes(name)) || !names?.length ? 'names' : 'extra';
            error.fieldMessage = names?.length ? `${refused}: ${names.join(', ')}` : 'Choose at least one DNS name.';
          }
          throw error;
        }
      },
      onSuccess(result) {
        made = result;
        if (!shown()) return V.app.reload();
        V.ui.activeEditor().dirty = false;
        const heading = $('#modal-title', root);
        heading.textContent = `${made.certificateName} is set up`;
        put(host, done(x, made));
        heading.focus();
      },
    });
    V.ui.focusEditor(root);
  }

  const canManage = (x) => x?.match?.status === 'unmanaged' && (!x.claim || x.claim.archived);
  const takeoverButton = (x, tone = 'primary') => button(LABEL, { action: 'discovery-claim', data: { id: x.id }, tone, allowed: may('manage'), reason: V.ui.roleReason('manage') });

  // The page that holds the button has read the sighting: the sighting itself or the watched service.
  V.actions.register('discovery-claim', () => open(V.current.data.sighting));

  V.actions.register('discovery-remove-draft', (element) => {
    const { sighting: x, planned } = V.current.data;
    if (!x?.claim?.draft || x.id !== element.dataset.id) return;
    const where = planned?.name || 'the system';
    return V.pieces.confirmAction({
      heading: 'Remove draft?',
      body: html`<p class="break"><strong>${x.claim.certificateName}</strong> stays, and nothing changes on any server.
        ${x.claim.draft.consumerId ? html`Only the plan to deliver it to <strong>${where}</strong> goes.` : 'Only the note to monitor this endpoint goes.'}</p>`,
      confirm: 'Remove draft', hasKey: false,
      request: () => ['removeDiscoveryDraft', { params: { id: x.id } }],
      done: 'Draft removed.',
      after: () => V.app.reload(),
    });
  });

  V.takeover = { open, spec, missing, nextStep, canManage, button: takeoverButton, address };
})();
