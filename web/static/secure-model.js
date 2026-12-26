// "Add a certificate": what the flow works out from the server's answers. No markup and no server access here.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const model = V.model;

  /** What is chosen for a place without saying which place it is. */
  const isSetting = (name) => name.startsWith('option.') || /_secret_id$/.test(name);
  /** One place on a system, however its parameters are ordered or escaped. */
  function placeKey(kind, params = {}) {
    const query = new URLSearchParams(Object.entries(params || {}).filter(([k, v]) => v && !isSetting(k)).sort(([a], [b]) => (a < b ? -1 : 1)));
    return String(query) ? `${kind}?${query}` : kind;
  }
  const parseKey = (key) => {
    const at = String(key).indexOf('?');
    return at < 0 ? { kind: String(key), params: {} } : { kind: key.slice(0, at), params: Object.fromEntries(new URLSearchParams(key.slice(at + 1))) };
  };

  /** The place in a link. It also says which certificate shall be replaced, where a place can have several. */
  function placeLink(kind, params = {}) {
    const key = placeKey(kind, params);
    return params[REPLACES] ? `${key}${key.includes('?') ? '&' : '?'}${REPLACES}=${params[REPLACES]}` : key;
  }
  const REPLACES = 'option.replaces';

  /** How the files of a place are stored. A link leaves it out, and it does not say which place is meant. */
  const isStorage = (name) => /^(?:key|chain)_path$|_(?:uid|gid|mode)$/.test(name);
  /** The place a link means. It may name only the kind, if there is one place of it, or leave out how the files are stored. */
  function linkedPlace(places, kind, wanted) {
    const exact = placeKey(kind, wanted);
    if (places.some((p) => p.key === exact)) return exact;
    const same = places.filter((p) => p.kind === kind);
    const fits = Object.keys(wanted).length ? same.filter((p) => placeKey(kind, Object.fromEntries(Object.entries(p.params).filter(([k]) => !isStorage(k)))) === exact)
      : same.filter((p) => !p.managed && !p.reason);
    return fits.length === 1 ? fits[0].key : exact;
  }

  const isAddress = (host) => /^[0-9.]+$/.test(host || '') || String(host).includes(':');
  /** Whether a DNS name of a certificate covers a host name. A wildcard stands for exactly one label. */
  function covers(pattern, name) {
    const a = String(pattern).toLowerCase();
    const b = String(name).toLowerCase();
    return a === b || (a.startsWith('*.') && b.indexOf('.') > 0 && b.slice(b.indexOf('.')) === a.slice(1));
  }

  const systemKind = (adapter) => String(adapter?.display_name || adapter?.type || '').replace(/ \(.*\)$/, '');

  /** The systems a person can choose, each with the connection behind it. */
  function systems({ connections = [], adapters = [], hosts = [], teams = null }) {
    const byType = new Map(adapters.map((a) => [a.type, a]));
    if (teams) return teams.filter((t) => t.access === 'manage').flatMap((team) => (team.connections || []).filter((c) => !byType.get(c.kind)?.capabilities?.in_process)
      .map((c) => ({ id: c.id, name: c.name, kind: systemKind(byType.get(c.kind)), address: teams.length > 1 ? team.name : '', environment: c.environment, teamId: team.id })))
      .sort((a, b) => a.name.localeCompare(b.name));
    const enrolled = new Map(hosts.map((h) => [h.connection_profile_id, h]));
    const rows = connections.flatMap((c) => {
      const adapter = byType.get(c.adapter);
      if (!adapter || adapter.capabilities?.in_process) return [];
      if (!adapter.capabilities?.async_external_actor)
        return [{ id: c.id, name: c.name, kind: systemKind(adapter), address: c.host && c.host !== c.name ? model.addressOf(c) : '', environment: c.environment }];
      const host = enrolled.get(c.id);
      if (!host || host.state !== 'active') return [];
      return [{ id: c.id, name: host.hostname, kind: host.linux ? 'Linux server' : 'Windows server', address: '', environment: c.environment, hostId: host.id }];
    });
    const waiting = hosts.filter((h) => h.state === 'pending').map((h) => ({ id: '', hostId: h.id, name: h.hostname, kind: 'Server', address: 'Confirm this server first', environment: h.environment, waiting: true }));
    return [...rows, ...waiting].sort((a, b) => a.name.localeCompare(b.name));
  }

  /** How the server can see the result at a place, and the address it uses for that. */
  function checkOf(kind, connection, params, hint = {}) {
    if (model.isStore(kind)) return { check: 'store', endpoint: null };
    if (model.readBackOnly(kind, params) || model.isUnchecked(kind)) return { check: 'readback', endpoint: null };
    if (kind.endpoint_from_target) return { check: 'target', endpoint: null };
    const host = hint.host || connection.host || '';
    const port = Number(hint.port) || (kind.affects_control_channel ? connection.port : 0) || kind.default_port || 0;
    return { check: 'wire', endpoint: { host, port, sni: hint.sni || '' }, optional: !!kind.endpoint_optional };
  }

  const certificate = (known, seen) => {
    const k = known?.[String(seen.fingerprint || '').toLowerCase()] || {};
    const subject = /(?:^|,)\s*CN=([^,+]+)/i.exec(seen.subject || '')?.[1].trim() || seen.subject;
    const names = k.names?.length ? k.names : seen.names?.length ? seen.names : [subject].filter((n) => /^(\*\.)?([a-z0-9_-]+\.)+[a-z][a-z0-9-]*$/i.test(n || ''));
    if (!seen.fingerprint && !names.length && !seen.subject) return null;
    return { fingerprint: seen.fingerprint || '', names, title: names[0] || seen.subject || (seen.object !== seen.fingerprint && seen.object) || '', issuer: k.issuer || seen.issuer || '',
      selfSigned: k.selfSigned ?? !!seen.selfSigned, notAfter: seen.notAfter || '', certificateId: k.certificateId || '', certificateName: k.certificateName || '' };
  };

  const paramWords = (kind, params) => {
    // "Default Web Site, port 9443": a website says itself what it is, and "every address" selects nothing.
    if (params.site) params = { site: params.site, hostname: params.hostname, ip: params.ip === '*' ? '' : params.ip, port: params.port };
    return Object.entries(params).filter(([k, v]) => v && !isSetting(k))
      .map(([k, v]) => (kind.params?.length === 1 || kind.one_of || (params.site && k !== 'port') ? v : `${k.replace(/_/g, ' ')} ${v}`)).join(', ');
  };
  /** A place in few words: "Administrative HTTPS listener", with what its description adds in brackets apart from it. */
  function placeWords(kind) {
    const [, text, note = ''] = /^(.*?)(?: \(([^()]*)\))?$/s.exec(model.placeLabel(kind));
    const short = text.replace(/^(?:server )?certificate of (?:the|one|an?) /i, '');
    return { label: short.replace(/^./, (c) => c.toUpperCase()), note: /^Windows Server \d|^read-back only$/.test(note) ? '' : note };
  }
  const rowId = /\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b/i;
  /** What the system calls its places that are selected by the ID of a row only. A name that two of them have tells nobody which one is meant. */
  function rowNames(places) {
    const named = places.filter((p) => p.kind && p.detail && !rowId.test(p.detail) && Object.values(p.params).some((v) => rowId.test(v)));
    return new Map(named.filter((p) => named.every((x) => x === p || x.kind !== p.kind || x.detail !== p.detail)).map((p) => [p.key, p.detail]));
  }
  /** A place the server named, by its kind and what selects it. `names` are those of rowNames: they stand in for the ID of a row. */
  const placeText = (kinds, p, names) => {
    const kind = kinds.get(p.kind);
    if (!kind) return p.kind;
    const words = paramWords(kind, p.params || {});
    return [placeWords(kind).label, rowId.test(words) && names?.get(placeKey(p.kind, p.params)) || words].filter(Boolean).join(': ');
  };
  /** The parameter that stands for a stored password, if a place of this kind has one. */
  const secretOf = (kind) => kind.params?.find((p) => /_secret_id$/.test(p)) || '';
  const place = (kind, params, more) => {
    const options = (kind.options || []).filter((o) => o.name !== 'option.probe_protocol' && !o.certificate);
    // A place where several services can have different certificates. The inspection says which.
    const replaces = (kind.options || []).find((o) => o.certificate)?.name || '';
    const defaults = Object.fromEntries(options.map((o) => [o.name, o.default]));
    return { key: placeKey(kind.kind, params), kind: kind.kind, params: { ...defaults, ...params }, label: placeWords(kind).label, detail: paramWords(kind, params), note: placeWords(kind).note,
      certificate: null, managed: null, replaces, reason: replaces && 'VERNIMP has to read first which certificates these services use.', effect: kind.effect || '', controlChannel: !!kind.affects_control_channel, read: true,
      options: options.filter((o) => !o.unlisted || more?.typed), snippets: kind.snippets || [], secret: secretOf(kind), ...more };
  };

  /** Chooses which certificate a place replaces. The names, the end and the address to check follow it. */
  function replaceAt(p, fingerprint, keepAddress = false) {
    const next = p.choices.find((c) => c.fingerprint === fingerprint) || p.choices[0];
    if (p.endpoint && !keepAddress && (!p.replacing || String(p.endpoint.port) === p.replacing.port)) p.endpoint = { ...p.endpoint, port: next.port };
    return Object.assign(p, { params: { ...p.params, [p.replaces]: next.fingerprint }, certificate: next.certificate, replacing: next });
  }

  const managedAt = (bindings, key) => bindings.find((b) => b.key === key) || null;
  /** What VERNIMP already delivers to on this system. A place that waits for its first delivery is still to be secured, unless a setup stands there. */
  const managedPlaces = (consumers, setups = []) => consumers.flatMap((c) => (c.bindings || []).map((b) => ({ key: placeKey(b.kind, b.params), consumerId: c.id, bindingId: b.id,
    certificateId: b.certificateId, certificateName: b.certificateName, unfinished: unfinishedAt(setups, c, b), waits: !!b.firstDelivery }))
    .filter((p) => !(p.waits && p.unfinished === true)));
  /** A place without a confirmed delivery: the setup that stands there, or true. One the certificate was taken over from has it already. */
  const unfinishedAt = (setups, consumer, b) => b.delivered !== false || b.imported ? null : setups.find((s) => s.state === 'open' && s.connectionProfileId === consumer.connectionProfileId
    && s.certificateId === b.certificateId && s.plan.places.some((p) => placeKey(p.kind, p.params) === placeKey(b.kind, b.params))) || true;
  /** A binding as the place of a plan. */
  const placeOfBinding = (consumer, b) => ({ kind: b.kind, params: b.params || {}, consumerId: consumer.id,
    endpoints: (b.endpoints || []).map(({ host, port, sni }) => ({ host, port, ...(sni && sni !== host ? { sni } : {}) })) });
  /** Places that were saved and wait for their first delivery keep what was saved for them. */
  function withWaiting(places, consumers) {
    for (const c of consumers) for (const b of c.bindings || []) {
      const p = b.firstDelivery && places.find((x) => x.bindingId === b.id || x.key === placeKey(b.kind, b.params));
      if (!p) continue;
      const { params, consumerId, endpoints } = placeOfBinding(c, b);
      const [first, ...further] = p.endpoint ? endpoints : [null, ...endpoints];
      Object.assign(p, { params, consumerId, further, waits: b.certificateId, ...(first ? { endpoint: { ...first, sni: first.sni || null } } : {}) });
    }
    return places;
  }

  /** The places a connection reported, each with the certificate that is selected there now. */
  function connectionPlaces({ answer, adapter, connection, managed = [] }) {
    const kinds = new Map(model.bindingKinds(null, adapter).map((k) => [k.kind, k]));
    const objects = new Map((answer?.inventory?.objects || []).map((o) => [o.name, o]));
    const known = answer?.known;
    const rows = new Map();
    for (const p of answer?.inventory?.places || []) {
      const { kind: name, params } = parseKey(p.binding);
      const kind = kinds.get(name);
      if (!kind) continue;
      let hint = {};
      try {
        const url = new URL(p.external_url);
        hint = { host: url.hostname, port: url.port || 443 };
      } catch { /* the target named no address */ }
      const row = place(kind, params, { ...checkOf(kind, connection, params, hint), managed: managedAt(managed, placeKey(name, params)), detail: p.name || paramWords(kind, params),
        certificate: certificate(known, { fingerprint: p.thumbprint, names: p.dns_names || objects.get(answer.inventory.bindings?.[p.binding]?.[0])?.dns_names, subject: p.subject, notAfter: p.not_after }), read: !p.cause });
      if (hint.host?.includes('.') && !isAddress(hint.host)) row.reported = hint.host;
      if (p.managed === false && p.cause) row.reason = p.cause.summary;
      rows.set(row.key, row);
    }
    for (const [key, selected] of Object.entries(answer?.inventory?.bindings || {})) {
      const { kind: name, params } = parseKey(key);
      const kind = kinds.get(name);
      if (!kind || rows.has(placeKey(name, params))) continue;
      const object = objects.get(selected?.[0]);
      rows.set(placeKey(name, params), place(kind, params, { ...checkOf(kind, connection, params), managed: managedAt(managed, placeKey(name, params)),
        certificate: object ? certificate(known, { fingerprint: object.fingerprint, names: object.dns_names, notAfter: object.not_after, object: object.name })
          : selected?.length ? certificate(known, { subject: selected[0] }) : null }));
    }
    return [...rows.values()];
  }

  /** The places that can be named without a report from the system. Kinds with a parameter have to be filled in. */
  const unreadPlaces = ({ adapter, connection, managed = [], platform }) => model.bindingKinds({ agentPlatform: platform }, adapter)
    .filter((k) => !(k.params || []).some((p) => !k.optional_params?.includes(p))).map((k) => place(k, {}, { ...checkOf(k, connection, {}), managed: managedAt(managed, k.kind), read: false }));
  const fillInKinds = ({ adapter, platform }) => model.bindingKinds({ agentPlatform: platform }, adapter)
    .filter((k) => (k.params || []).some((p) => !k.optional_params?.includes(p)))
    .flatMap((k) => k.one_of ? k.one_of.map((choice) => ({ ...k, id: `${k.kind} ${choice.param}`, params: [choice.param], choice })) : { ...k, id: k.kind });
  /** What the server knows about a service by the name of its unit: port, protocol and who reads the key. */
  const templateOf = (kind, params) => kind.pem_templates?.find((t) => t.unit === params.unit);
  /** The parameters a described place still lacks. */
  const missingOf = (kind, params) => kind.params.filter((p) => !params[p] && p !== secretOf(kind) &&
    (!kind.optional_params?.includes(p) || (p === 'key_uid' && templateOf(kind, params)?.key_owner === 'service')));
  /** One place the person described. */
  const typedPlace = (kind, params, { connection, managed = [] }) => place(kind, { ...params, ...(templateOf(kind, params)?.probe_protocol && { 'option.probe_protocol': templateOf(kind, params).probe_protocol }) }, { ...checkOf(kind, connection, params, { port: params.port || templateOf(kind, params)?.port }), managed: managedAt(managed, placeKey(kind.kind, params)), read: false, typed: true });

  /** Where a service of a server listens, in the words of this page. */
  const listener = ({ params: p, label }) => p?.site ? paramWords({}, p) : label.replace(/^(?:Local )?TLS (?=\S+$)/, '');

  /** The services of an enrolled server, from its last inspection. */
  function hostPlaces({ host, consumers = [], adapter, managed = [] }) {
    const certificates = host.observations?.inventory?.result?.certificates || [];
    const connection = { host: host.hostname, port: 0 };
    const kinds = new Map(model.bindingKinds({ agentPlatform: host.linux ? 'linux' : 'windows' }, adapter).map((k) => [k.kind, k]));
    const rows = new Map();
    for (const leaf of certificates) {
      const d = leaf.details || {};
      const cert = certificate(null, { fingerprint: leaf.fingerprint, names: d.dns_names?.length ? d.dns_names : d.common_name ? [d.common_name] : [], subject: d.friendly_name || d.name, issuer: d.issuer || '',
        selfSigned: !!d.issuer && [d.common_name, d.name].includes(d.issuer), notAfter: leaf.not_after });
      if (cert && d.more_dns_names) cert.moreNames = true;
      for (const r of V.hostInventory.adoptionRows({ host, leaf, services: consumers, adapter })) {
        const kind = kinds.get(r.kind);
        const id = `${r.kind}:${r.key}`;
        const choice = r.uses && cert && { fingerprint: r.params[REPLACES], certificate: cert, port: r.port || '', between: r.uses.every((u) => V.hostInventory.mailOf(u).kind === 'hub'), services: r.uses.map(V.hostInventory.mailWords), named: r.uses.filter((u) => u.named) };
        if (choice && rows.has(id)) rows.get(id).choices.push(choice);
        if (rows.has(id)) continue;
        const params = { ...r.params, ...r.fill };
        const row = kind ? place(kind, params, checkOf(kind, connection, params, { port: r.port, sni: r.sni || (r.kind === 'iis' ? r.params?.hostname : '') }))
          : { key: r.key, kind: '', params: {}, certificate: null, managed: null, effect: '', check: 'readback', endpoint: null, read: true };
        Object.assign(row, { key: kind ? row.key : id, label: r.service || (kind ? placeWords(kind).label : r.kind === 'http_sys' ? 'Another application' : ''), detail: choice ? '' : row.kind === 'nps' && row.detail || listener(r), certificate: cert, ...(choice && { choices: [choice] }),
          reason: kind ? r.reason || '' : r.kind === 'http_sys' ? 'Windows does not name the application. If you know it, choose HTTP.sys application under “The place is not listed”.' : r.kind ? 'VERNIMP cannot change the certificate of this service.' : r.reason, note: r.note || '', access: r.access || null,
          bindingId: r.paired?.b.id, managed: (r.paired ? managed.find((m) => m.bindingId === r.paired.b.id) : managedAt(managed, row.key)) || null });
        rows.set(id, row);
      }
    }
    for (const p of rows.values()) if (p.choices) {
      // What clients see comes first. Exchange servers normally keep a certificate of their own between each other.
      p.choices.sort((a, b) => a.between - b.between || b.services.length - a.services.length || (Date.parse(a.certificate.notAfter) || Infinity) - (Date.parse(b.certificate.notAfter) || Infinity));
      replaceAt(p, '');
    }
    return [...rows.values()];
  }

  /** What is missing when the agent could not read every mail service of Exchange. */
  function mailUnread(host) {
    const { state, uses = [] } = host.observations?.inventory?.result?.discovery?.services?.find((s) => s.service === 'exchange') || {};
    if (state === 'unavailable') return { summary: 'The connectors, IMAP and POP of Exchange are missing here. Check that the Exchange Management Shell opens on this computer. Then read again.' };
    const silent = state === 'partial' ? uses.filter((u) => !u.fingerprint && !u.note).map(V.hostInventory.mailWords) : [];
    return silent.length ? { summary: `The computer got no answer from ${new Intl.ListFormat('en-GB', { type: 'disjunction' }).format(silent)}. Check that the Exchange services run. Then read again.` } : null;
  }
  /** The website of Exchange with the certificate that the mail services give up. It keeps that one until it gets its own delivery. */
  const websiteBeside = (places, p) => p.replacing ? places.filter((x) => x.kind === 'iis' && !x.managed && !x.reason && !/^Exchange Back End$/i.test(x.params.site) && x.certificate?.fingerprint?.toLowerCase() === p.replacing.fingerprint) : [];
  /** Names that a certificate has only through a wildcard. Exchange takes a certificate for SMTP only with the exact name. */
  const onlyByWildcard = (names, wanted) => wanted.filter((n) => !names.some((have) => have.toLowerCase() === n.toLowerCase()) && names.some((have) => covers(have, n)));

  const everyAddress = ({ params }) => ['*', '0.0.0.0', '::'].includes(params.ip);
  const ownAddress = ({ params }) => /^127\.|^::1$/.test(params.ip);
  /** The same website on the same port for all addresses and for the computer itself, each with a certificate of its own: every Exchange server has *:443 and 127.0.0.1:443. */
  const siteElsewhere = (places, place) => place?.kind !== 'iis' || place.params.hostname ? [] : places.filter((p) => p.kind === 'iis' && !p.params.hostname
    && p.params.site === place.params.site && p.params.port === place.params.port && (everyAddress(p) && ownAddress(place) || ownAddress(p) && everyAddress(place)));
  /**
   * The places that are renewed together with this one because they use the same certificate, itself included: the network
   * policies, as whoever signs in through one of them checks the same certificate as before, and the addresses of one website.
   */
  const renewedTogether = (places, place) => {
    const related = place?.kind === 'nps' ? places.filter((p) => p.kind === 'nps' && p.key !== place.key) : siteElsewhere(places, place);
    return place ? places.filter((p) => p.key === place.key || related.includes(p) && !p.managed && !p.reason && place.certificate?.fingerprint && p.certificate?.fingerprint === place.certificate.fingerprint) : [];
  };

  /** The issuers in use now that did not issue the chosen certificate. Empty if VERNIMP does not know its issuer yet. */
  const otherIssuers = (seen, next) => next ? [...new Set(seen.filter((c) => c.issuer && !c.selfSigned && c.issuer !== next).map((c) => c.issuer))] : [];

  /** What deserves attention first: expired, then self-signed, then by expiry, then what was not read. */
  function order(places, now) {
    const rank = (p) => {
      const c = p.certificate;
      if (!c) return p.read ? 4 : 3;
      if (c.notAfter && Date.parse(c.notAfter) <= now) return 0;
      return c.selfSigned ? 1 : 2;
    };
    return [...places].sort((a, b) => rank(a) - rank(b) || (Date.parse(a.certificate?.notAfter) || Infinity) - (Date.parse(b.certificate?.notAfter) || Infinity) ||
      `${a.label} ${a.detail}`.localeCompare(`${b.label} ${b.detail}`));
  }

  /** The names a new certificate needs so that the chosen places keep working. */
  function wantedNames(places, connection) {
    const names = [];
    for (const p of places) {
      // A certificate that a system made for itself may name anything. The name people use for the system comes first.
      const own = p.reported ? [p.reported, ...(p.certificate?.selfSigned ? [] : (p.certificate?.names || []).filter((n) => n.includes('.')))] : p.certificate?.names || [];
      for (const n of own) if (!isAddress(n) && !names.includes(n.toLowerCase())) names.push(n.toLowerCase());
    }
    if (!names.length && connection?.host && connection.host.includes('.') && !isAddress(connection.host)) names.push(connection.host.toLowerCase());
    return names;
  }

  /**
   * What the page of one system works with. It keeps what the window held, unless the saved plan is another one: then
   * the plan alone counts. What no field shows is kept with it: options, further addresses and DNS providers.
   */
  function draftOf(held, saved, { adapter, platform, connection, managed } = {}) {
    if (held && (!saved || held.version === saved.version)) return held;
    const kinds = new Map(model.bindingKinds({ agentPlatform: platform }, adapter).map((k) => [k.kind, k]));
    const places = (saved?.places || []).filter((p) => kinds.has(p.kind)).map(({ kind, params, endpoints, consumerId }) => {
      const p = typedPlace(kinds.get(kind), params, { connection, managed });
      const further = [...endpoints || []];
      const first = p.endpoint && further.shift();
      return { ...p, params, further, consumerId, endpoint: p.endpoint && (first ? { ...first, sni: first.sni || null } : { ...p.endpoint, port: '' }) };
    });
    return { read: { state: 'none' }, places, chosen: new Set(places.map((p) => p.key)), names: (saved?.names || []).map((name) => ({ name, on: true, typed: true })),
      certificateId: saved ? saved.certificateId || '' : null, caProfileId: saved?.caProfileId || '', unattended: saved?.unattended, keyOn: saved?.keyOn || '', decided: !!saved, saved, setupId: saved?.setupId || '', version: saved?.version || '',
      check: null, checking: false, editing: '', error: '', placeErrors: {}, sequence: 0 };
  }

  /** The draft was saved as this plan. Its places stay when a later read does not report them. */
  function wasSaved(draft, plan, setupId, version) {
    Object.assign(draft, { setupId, version, saved: { ...plan, setupId, version } });
    for (const p of draft.places) if (draft.chosen.has(p.key)) p.further ||= [];
  }

  /** What was read says which places there are and what they use today. What the draft holds for a place stays. */
  function takeRead(draft, reported) {
    const held = new Map(draft.places.map((p) => [p.key, p]));
    for (const p of reported) {
      const { params, endpoint, further } = held.get(p.key) || {};
      p.params = { ...p.params, ...Object.fromEntries(Object.entries(params || {}).filter(([k]) => isSetting(k))) };
      if (further) Object.assign(p, { params, endpoint, further });
      else if (p.endpoint && endpoint?.port) p.endpoint = endpoint;
      if (p.choices) replaceAt(p, p.params[p.replaces], !!further || !!endpoint?.port);
    }
    draft.places = [...reported, ...draft.places.filter((p) => (p.typed || p.further) && !reported.some((r) => r.key === p.key))];
    draft.chosen = new Set([...draft.chosen].filter((k) => draft.places.some((p) => p.key === k && !p.managed && !p.reason)));
  }

  const wantedOf = (state) => state.names.filter((n) => n.on).map((n) => n.name);
  /** Whether the draft still asks for the certificate of its saved plan. */
  const sameCertificate = ({ saved, ...state }) => !!saved && (saved.certificateId || '') === (state.certificateId || '') && String(saved.names || []) === String(wantedOf(state))
    && (!!state.certificateId || (saved.caProfileId || '') === state.caProfileId);

  /** The name the live check asks for: the address itself if the certificate covers it, else a name the clients use. */
  function serverName(state, { endpoint, certificate: current }, names) {
    if (!endpoint) return '';
    if (endpoint.sni || (endpoint.sni === null && sameCertificate(state))) return endpoint.sni || '';
    if (names.some((n) => covers(n, endpoint.host))) return '';
    const plain = (list) => (list || []).find((n) => !n.startsWith('*.') && names.some((have) => covers(have, n)));
    return plain(current?.names) || plain(names) || '';
  }

  function planOf(state, check) {
    const existing = state.certificateId;
    const wanted = wantedOf(state);
    const names = existing ? check.existing.find((c) => c.id === existing)?.names || [] : wanted;
    return {
      places: state.places.filter((p) => state.chosen.has(p.key)).map((p) => {
        const sni = serverName(state, p, names);
        const first = p.endpoint?.host && p.endpoint.port ? [{ host: p.endpoint.host, port: Number(p.endpoint.port), ...(sni ? { sni } : {}) }] : [];
        const consumerId = p.consumerId || state.consumerId;
        return { kind: p.kind, params: p.params, endpoints: p.check === 'readback' ? [] : [...first, ...p.further || []], ...(consumerId ? { consumerId } : {}) };
      }),
      names: wanted,
      ...(existing ? { certificateId: existing } : { caProfileId: state.caProfileId || check.caProfileId || '', dnsProfileIds: (sameCertificate(state) && !state.dns ? state.saved : check).dnsProfileIds || [], ...(state.keyOn ? { keyOn: state.keyOn } : {}) }),
      unattended: state.unattended !== false,
    };
  }

  V.secureModel = { REPLACES, placeWords, placeText, rowNames, placeKey, placeLink, parseKey, replaceAt, mailUnread, websiteBeside, onlyByWildcard, linkedPlace, covers, isAddress, systems, checkOf, managedPlaces, connectionPlaces, unreadPlaces, fillInKinds, missingOf, typedPlace, placeOfBinding, secretOf, withWaiting, hostPlaces, siteElsewhere, renewedTogether, otherIssuers, order, wantedNames, draftOf, wasSaved, takeRead, serverName, planOf };
})();
