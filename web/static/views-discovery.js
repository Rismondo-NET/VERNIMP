// Certificate inventory, discovery jobs, and adoption of observed certificates.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { $, html, put, title, panel, table, fit, empty, button, linkButton, may, roleReason,
    chip, clock, day, date, when, facts, fingerprint, openModal, closeModal, toast } = ui;
  const views = (V.views = V.views || {});
  const discovery = '#discovery';
  const load = (name, params) => api.call(name, { params });
  const list = (name, params, sample = { items: [] }) => api.isSample() ? Promise.resolve(sample) : load(name, params);
  const idPath = (base, id) => `${base}/${encodeURIComponent(id)}`;
  const certPath = (id) => idPath('#certificates', id);
  const jobPath = (id) => idPath('#jobs', id);
  const runPath = (id) => idPath('#discovery/scan-runs', id);
  const sourceList = () => list('discoverySources', {}, { items: [], scanAllowlist: [] });
  const ctSources = (sources) => sources.filter((s) => s.kind === 'ct_log');
  // An unavailable label must not hide a recorded observation.
  const optionalSources = () => sourceList().then(({ items }) => items, () => []);
  const sourceNames = async () => Object.fromEntries((await optionalSources()).map((s) => [s.id, s.name]));
  const network = (x) => x.sourceId === 'network_scan';
  const sshFile = (x) => x.sourceId === 'ssh_files';
  const filePlace = (x) => /^ssh-file:\/\/([^/]+)(\/.*)$/.exec(x.place);
  const fileState = (x) => ({ current: 'Current', stale: 'Stale', history: 'History' }[x.fileState] || 'History');
  const observedAt = (x, names) => sshFile(x) ? `File on ${x.host}: ${filePlace(x)?.[2] || x.place}` : network(x) ? x.place : names[x.sourceId] || x.sourceId;

  const pageSize = 50;

  const MATCH = {
    outside: 'Outside VERNIMP',
    unmanaged: 'Not managed',
    candidate: 'Possible match',
    matched: 'In VERNIMP',
    expired: 'Expired, still in use',
  };
  const MATCH_RULE = {
    fingerprint: 'Leaf fingerprint',
    precertificate_tbs: 'Matching precertificate fields',
    names: 'Complete DNS name set',
    claim: 'Taken over here',
  };
  const FINDINGS = {
    discovery_expired: 'Expired',
    discovery_expiring: 'Expiring soon',
    discovery_weak_key: 'Weak or unsupported key',
    discovery_weak_signature: 'Weak signature',
    discovery_name_mismatch: 'Host name mismatch',
    discovery_chain_incomplete: 'Incomplete chain',
    discovery_chain_untrusted: 'Untrusted chain',
    discovery_self_signed: 'Self-signed leaf',
    discovery_delivered_mismatch: 'Delivered fingerprint mismatch',
    discovery_unexpected_issuer: 'Unexpected issuer',
    discovery_key_reused: 'Public key reused',
  };
  const ROOTS = {
    configured_issuer_roots: 'Configured issuer roots',
    installation_ca: 'Installation CA',
    linux_system_roots: 'Linux system roots',
  };
  const EXPIRY = [['0', 'Already expired'], ['7', 'Within 7 days'],
    ['30', 'Within 30 days'], ['90', 'Within 90 days']];
  const TABS = [
    ['', 'Found certificates'], ['managed', 'Managed certificates'], ['monitored-endpoints', 'Watched services'], ['ssh-hosts', 'SSH hosts'], ['scan-jobs', 'Scans'], ['ct-watches', 'Public logs'], ['sources', 'Networks and logs'],
  ];

  function heading(active, description, actions) {
    return title('Discovery', description, actions,
      V.ui.tabs('Discovery sections', TABS.map(([key, label]) => ({ href: key ? `${discovery}/${key}` : discovery, label, current: key === active }))));
  }

  function inventoryHref(filter = {}) {
    const query = new URLSearchParams();
    for (const name of ['match', 'finding', 'expiry', 'q', 'sort']) if (filter[name]) query.set(name, filter[name]);
    return query.size ? `${discovery}?${query}` : discovery;
  }

  const filterOptions = (options, value) => options.map(([key, label]) =>
    html`<option value="${key}" ${key === value && html`selected`}>${label}</option>`);
  const matchState = (status) => V.parts.state({ matched: 'green', candidate: 'waiting' }[status] || 'grey', MATCH[status] || 'Not known');
  const findingName = (code) => FINDINGS[code] || 'Certificate finding';
  const ipMismatch = (x) => network(x) && !x.sni && x.host && (/^[0-9.]+$/.test(x.host) || x.host.includes(':'))
    && x.findings.some((f) => f.code === 'discovery_name_mismatch');
  const sightingFinding = (x) => {
    const code = (x.findings.find((f) => f.code === 'discovery_expired') || x.findings[0]).code;
    return code === 'discovery_name_mismatch' && ipMismatch(x) ? 'Certificate does not cover this IP' : findingName(code);
  };
  const itemName = (x) => x.names?.[0] || x.host || x.place;
  const causeBlock = (cause) => V.causes.block(cause, { wide: true, step: false });
  const sightingPath = (id, filter) => idPath('#discovery/sightings', id) + inventoryHref(filter).slice(discovery.length);
  const action = (label, name, { id = '', level = 'manage', tone = '', reason = '' } = {}) =>
    button(label, { action: name, data: { id }, tone, allowed: may(level) && !reason, reason: reason || roleReason(level) });

  const access = () => may('manage')
    ? ''
    : may('deploy')
      ? 'As an operator, you can run the scans and checks that exist. Ask an administrator to add or change them.'
      : 'You have read-only access. Operators can run existing checks. Administrators can set up checks and manage certificates.';

  /** The other ways to find a certificate, below the one that starts the page. */
  const WAYS = [
    ['#discovery/monitored-endpoints', 'Watch one service you know', 'VERNIMP reads its certificate regularly and warns before it ends. Its owner keeps renewing it.'],
    ['#discovery/ssh-hosts', 'Read files over SSH', 'Inventory public certificate files on a host with a read-only account.'],
    ['#discovery/ct-watches', 'Search the public logs', 'They list every certificate that a public CA issued for your domain. Your domain is sent to the provider of the logs. The logs cannot tell which certificate is in use.'],
    ['#agents', 'Ask the agent on a computer', 'It lists the services of its own computer with their certificates, and which of them it could read.'],
  ];
  const otherWays = () => html`<ul class="other-ways">${WAYS.map(([href, words, text]) => html`<li><a href="${href}">${words}</a><p class="muted">${text}</p></li>`)}</ul>`;

  V.discovery = {
    heading,
    scanRestriction,
    summary: () => load('discoverySummary'),
  };

  views['discovery-managed'] = {
    detail: {
      title: 'Certificate details', href: certPath,
      describe: x => ({ name: x.name, sub: x.issuer, state: x.keyType, end: html`<span>Until ${date(x.notAfter)}</span>`,
        facts: [['Names', x.names?.join(', ')], ['Serial number', x.serial],
          ['SHA-256 fingerprint', fingerprint(x.fingerprint)], ['Findings', x.findings?.map(f => findingName(f.code)).join(', ') || 'None']] }),
    },
    section: 'discovery',
    title: 'Managed certificates',
    load: () => list('discoveryManaged', {}),
    render({ items }) {
      const { plain } = V.tables;
      return html`${heading('managed', 'Problems in the newest version of each certificate. Open the system to see which version it uses.')}
        ${items.length ? V.tables.list('managed', items.map(x => ({ ...x, id: x.certificateId })), {
          inventory: true, caption: 'Latest managed certificate versions', noun: 'certificates', placeholder: 'Search name, issuer or serial number', sort: '-findings',
          search: (x) => [x.name, x.names, x.issuer, x.serial, (x.findings || []).map((f) => findingName(f.code))], ids: (x) => [x.fingerprint],
          filters: [{ id: 'finding', label: 'Filter by finding', all: 'All findings', match: (x, code) => !!x.findings?.some((f) => f.code === code),
            options: (all) => Object.entries(FINDINGS).filter(([code]) => all.some((x) => x.findings?.some((f) => f.code === code))) }],
          columns: [
            { id: 'name', label: 'Certificate', locked: true, value: (x) => x.name, cell: (x) => html`<a class="break" href="${certPath(x.certificateId)}" data-entry="${x.certificateId}" aria-haspopup="dialog"><strong>${V.parts.wrapped(x.name)}</strong></a>${V.parts.copyButton(x.name, 'name', x.id)}
              ${x.names?.length > 0 && x.names.join() !== x.name && html`<small class="break">${x.names.join(', ')}</small>`}` },
            V.tables.issuerColumn(items, (x) => x.issuer),
            { id: 'expires', label: 'Expires', fit: true, type: 'date', first: 'asc', value: (x) => x.notAfter, cell: (x) => date(x.notAfter) },
            { id: 'findings', label: 'Findings', type: 'number', first: 'desc', words: ['fewest first', 'most first'], value: (x) => x.findings?.length || 0,
              cell: (x) => x.findings?.length ? html`<ul class="plain">${x.findings.map(f => html`<li>${findingName(f.code)}</li>`)}</ul>` : 'None' },
            plain('key', 'Key', (x) => x.keyType),
            plain('serial', 'Serial number', (x) => x.serial),
            plain('fingerprint', 'SHA-256 fingerprint', (x) => x.fingerprint, { cell: (x) => fingerprint(x.fingerprint) }),
          ],
        })
          : empty('No managed versions', 'Certificates appear here after their first version is issued.', linkButton('Open certificates', '#certificates'))}`;
    },
  };

  // Findings and matches are worked out for every sighting on the server, which also searches and sorts.
  function foundHref(id) {
    const { sort, ...asked } = V.tables.params('discovery', sightingSpec());
    return sightingPath(id, { ...asked, sort: sort === '-seen' ? '' : sort });
  }
  function sightingSpec(data = {}) {
    const { items = [], names = {}, total = items.length, all = items.length } = data;
    const issuer = V.ui.issuers(items.map((x) => x.issuer));
    return {
      inventory: true, caption: 'Found certificates', noun: 'certificates', placeholder: 'Name, place, issuer or serial number', sort: '-seen',
      filters: [
        { id: 'match', label: 'Show', all: 'All', options: Object.entries(MATCH), scope: true },
        { id: 'finding', label: 'Filter by problem', all: 'All problems', options: Object.entries(FINDINGS) },
        { id: 'expiry', label: 'Filter by end', all: 'All end dates', options: EXPIRY },
      ],
      columns: [
        { id: 'name', label: 'Certificate', sort: true, locked: true, cell: (x) => html`<div class="two-lines"><div><a class="break" href="${foundHref(x.id)}" data-entry="${x.id}" aria-haspopup="dialog"><strong>${V.parts.wrapped(itemName(x))}</strong></a>${V.parts.copyButton(itemName(x), 'name', x.id)}</div><div class="muted">${sshFile(x) ? fileState(x) : network(x) ? 'Seen on the network' : 'Public log'}</div></div>` },
        { id: 'place', label: 'Where', sort: true, fit: !items.some(sshFile), cell: (x) => html`<span class="break">${observedAt(x, names)}</span>` },
        { id: 'seen', label: 'Last seen', sort: true, fit: true, type: 'date', cell: (x) => V.parts.moment(x.lastSeen) },
        { id: 'expires', label: 'Until', sort: true, fit: true, type: 'date', first: 'asc', cell: (x) => date(x.notAfter) },
        { id: 'match', label: 'State', sort: true, type: 'severity', words: ['managed first', 'not managed first'], cell: (x) => html`<div class="two-lines">${matchState(x.match.status)}${x.findings.length > 0 && html`<div class="muted">${sightingFinding(x)}${x.findings.length > 1 && ` and ${x.findings.length - 1} more`}</div>`}</div>` },
        { id: 'next', label: 'Next', cell: (x) => V.parts.next(sshFile(x) ? { words: 'Watched services', href: '#discovery/monitored-endpoints' } : V.takeover.canManage(x) && may('manage') ? { words: 'Let VERNIMP manage it…', href: foundHref(x.id) } : {}) },
        { id: 'findings', label: 'Problems', sort: true, optional: true, type: 'number', words: ['fewest first', 'most first'], first: 'desc', cell: (x) => (x.findings.length ? html`<ul class="plain">${x.findings.map((f) => html`<li>${findingName(f.code)}</li>`)}</ul>` : V.parts.none) },
        { id: 'issuer', label: 'Issuer', sort: true, optional: true, cell: (x) => issuer(x.issuer) },
        { id: 'key', label: 'Key', sort: true, optional: true, cell: (x) => `${x.keyType || 'Unknown'}${x.keyBits ? ` · ${x.keyBits} bits` : ''}${x.curve ? ` · ${x.curve}` : ''}` },
        { id: 'serial', label: 'Serial number', optional: true, cell: (x) => html`<code class="break">${x.serial || 'Unknown'}</code>` },
        { id: 'sans', label: 'Names', optional: true, cell: (x) => html`<span class="break">${x.names?.join(', ') || 'None recorded'}</span>` },
        { id: 'first', label: 'First seen', sort: true, optional: true, fit: true, type: 'date', cell: (x) => when(x.firstSeen) },
      ],
      remote: { total, all, unstable: data.unstable, load: readSightings, more: () => readSightings(data.unstable ? undefined : data), spec: (next) => [next.items, sightingSpec(next)] },
    };
  }
  async function readSightings(previous) {
    let expiresBy = previous?.expiresBy;
    const asked = V.tables.asked(), token = V.current?.token;
    const read = prior => V.tables.readPages('discovery', sightingSpec(), ({ expiry, ...query }) => {
      // An address can name an expiry the list does not offer.
      if (EXPIRY.some(([value]) => value && value === expiry)) {
        expiresBy ??= new Date(clock.now() + Number(expiry) * day).toISOString();
        query.expiresBy = expiresBy;
      }
      if (!Object.hasOwn(MATCH, query.match)) delete query.match;
      return api.call('discoverySightings', { query });
    }, 'items', undefined, prior);
    // A rescan can move a sighting across the cursor. Rebuild the prefix once.
    let page = await read(previous);
    for (let attempt = 0; ; attempt++) {
      const unique = new Map(page.items.map(row => [row.id, row]));
      const complete = page.total == null || (page.next ? unique.size < page.total : unique.size === page.total);
      if (unique.size === page.items.length && complete) break;
      if (attempt || token !== V.current?.token || asked !== V.tables.asked()) {
        page = { ...page, items: [...unique.values()], unstable: true };
        break;
      }
      page = await read();
    }
    const names = page.items.some(x => !network(x) && !previous?.names[x.sourceId]) ? await sourceNames() : previous?.names || {};
    return { ...page, names, expiresBy };
  }

  views.discovery = {
    detail: {
      title: 'Certificate details', href: foundHref, pageActions: true, local: () => true,
      load: (id, read) => read('discoverySighting', { params: { id } }),
      describe(x) {
        const matches = x.match.certificates || [];
        return { name: itemName(x), sub: observedAt(x, V.current.data.names || {}),
          state: inArchive(x) ? V.parts.state('grey', 'In the archive') : matchState(x.match.status),
          end: x.notAfter && html`<span>Until ${date(x.notAfter)}</span>`,
          next: x.findings.length === 1 && html`<p>${sightingFinding(x)}</p>`,
          facts: [['Last seen', when(x.lastSeen)],
            ['File', sshFile(x) ? fileState(x) : ''], ['Issuer', x.issuer], ['Names', x.names?.join(', ')],
            ['Serial number', x.serial], ['SHA-256 fingerprint', x.fingerprint && fingerprint(x.fingerprint)],
            ['Findings', x.findings.length > 1 ? x.findings.map(f => findingName(f.code)).join(', ') : '']],
          actions: html`${sshFile(x) ? liveService() : may('manage') && V.takeover.canManage(x) && V.takeover.button(x)}
            ${matches.map(c => linkButton(c.name, certPath(c.certificateId)))}` };
      },
    },
    section: 'discovery',
    title: 'Found certificates',
    load: () => readSightings(),
    render(data) {
      const { items, all = items.length } = data;
      const asked = V.tables.params('discovery', sightingSpec());
      const firstVisit = !all && !data.unstable && !asked.q && !asked.match && !asked.finding && !asked.expiry;
      const scan = linkButton(may('manage') ? 'Scan your networks…' : 'Open scans', '#discovery/scan-jobs', 'primary'), limits = access() && html`<p class="muted">${access()}</p>`;
      if (firstVisit) return html`${heading('')}
        <section class="panel" aria-label="Start">${empty('Find certificates that VERNIMP does not manage yet', 'A scan connects to the addresses you allow and lists every certificate it sees there. It changes nothing.', scan)}${limits}</section>
        ${panel('Other ways to find them', otherWays())}`;
      return html`${heading('', '', scan)}${limits}
        <section class="panel compact-list" aria-label="Found certificates">${V.tables.list('discovery', items, sightingSpec(data))}</section>
        <section class="panel panel-flush folds">${V.parts.fold('discovery-tasks', 'Other ways to find them', '', otherWays())}</section>`;
    },
  };

  const canMonitor = (x) => network(x) && x.presentedCerts > 0;
  const inArchive = (x) => x.match.status === 'matched' && x.match.certificates?.length > 0 && x.match.certificates.every((c) => c.archived);
  /** The choices that keep this certificate quiet. A choice for one computer says nothing about the network. */
  const quietBy = (x, choices) => (choices || []).filter((c) => !c.hostId && (c.covers === 'certificate' ? c.value === x.fingerprint : c.covers === 'issuer' && c.value === x.issuerName));
  const matchHelp = {
    unmanaged: 'VERNIMP does not know this certificate.',
    candidate: 'A certificate in VERNIMP has the same names. Whether it is the same certificate is not confirmed.',
    matched: 'VERNIMP holds a matching version. Open it to see where it is used. Chain trust is a separate check.',
  };

  function monitorStatus(e) {
    if (e.paused) return 'Paused';
    const status = e.latest?.status || e.lastStatus;
    if (!status) return 'Not checked yet';
    return { observed: 'Certificate observed', unreachable: 'Unreachable', needs_attention: V.parts.NEEDS_YOU, not_checked: 'Not checked' }[status] || 'See the last checks';
  }

  function nextSteps(x, monitors, quiet) {
    const manage = may('manage');
    const claim = x.claim && !x.claim.archived ? x.claim : null;
    const draft = claim?.draft;
    const matches = x.match.certificates || [];
    const cert = claim?.certificateId || (matches.length === 1 && matches[0].certificateId);
    // Certificate rotation can create a new sighting for the same service.
    // A monitor of a different virtual host on that port is a separate check.
    const saved = monitors?.filter((e) => e.host === x.host && e.port === x.port && e.protocol === x.protocol &&
      (!e.sni || e.sni === x.host || e.sightingId === x.id));
    const choices = [];
    if (canMonitor(x)) {
      if (saved?.length) {
        choices.push(['Review monitoring', 'Check the last probe, alerts and fingerprint history.',
          html`<div class="actions">${saved.map((e) => html`<a class="break" href="${idPath('#discovery/monitored-endpoints', e.id)}">
            ${e.name}<small>${monitorStatus(e)}</small>${e.sni && e.sni !== x.host && html`<small>TLS name ${e.sni}</small>`}</a>`)}</div>`]);
      } else {
        choices.push(['Monitor only', html`${draft?.mode === 'monitor_only' && 'A monitor-only draft does not schedule checks. '}Schedule read-only checks and expiry alerts. The service keeps its key and renewal process.`,
          manage && monitors ? action('Watch this service…', 'monitor-claim', { id: x.id })
            : linkButton('Watched services', '#discovery/monitored-endpoints')]);
      }
    } else {
      choices.push(['Check a live service', network(x)
        ? 'No certificate was served here. See the result of the last scan.'
        : 'Public logs show issuance. Check a known host and port to see what the service actually presents.',
        network(x) ? linkButton('Open scans', '#discovery/scan-jobs') : linkButton('Watched services', '#discovery/monitored-endpoints')]);
    }
    if (V.takeover.canManage(x)) {
      choices.unshift(['Renew it with VERNIMP', 'VERNIMP orders a new certificate, installs it and renews it from then on. You choose the names and the certificate authority.',
        manage ? V.takeover.button(x) : 'Administrator required']);
    } else if (claim && x.match.status !== 'matched') {
      const [label, href] = V.takeover.nextStep(x);
      choices.unshift([html`Install the new certificate`, html`This server still uses its old certificate. ${draft?.consumerId ? 'Review where the new one goes.' : 'Choose the system that receives the new one.'}`,
        manage ? linkButton(label, href, 'primary') : linkButton('Open certificate', certPath(cert))]);
    } else if (x.match.status === 'candidate') {
      choices.push([x.precertificate ? 'Confirm the final certificate' : 'Compare fingerprints',
        x.precertificate ? 'A precertificate and the final certificate have different fingerprints. Confirm the final certificate with the issuer or service owner.'
          : 'Compare the observed leaf fingerprint with the versions on each candidate before choosing a service.',
        cert ? linkButton('Open candidate', certPath(cert)) : 'Review the candidates above']);
    } else if (inArchive(x)) {
      choices.push(['Renew it again', 'VERNIMP has this certificate in the archive and does not renew it. Restore it first.', cert ? linkButton('Open certificate', certPath(cert)) : 'Review the matching certificates below']);
    } else {
      choices.push(['Review delivery', 'Open the certificate to see its destinations and check what each service presented. A new place requires permission to pair the certificate.',
        cert ? linkButton('Open certificate', certPath(cert)) : 'Review the matching certificates above']);
    }
    const chosen = quietBy(x, quiet);
    for (const choice of chosen) {
      const about = choice.covers === 'issuer' ? html`certificates from <strong class="break">${choice.value}</strong>` : 'this certificate';
      choices.push(['Handled elsewhere', html`<div>VERNIMP does not warn about ${about}. Chosen by ${choice.by}, ${when(choice.at)}.</div>`,
        manage && button(html`Warn again<span class="visually-hidden"> about ${about}</span>`, { action: 'host-certificate-watch', data: { id: '', covers: choice.covers, value: choice.value } })]);
    }
    if (!chosen.length && manage && network(x) && quiet && (x.match.status !== 'matched' || inArchive(x))) {
      choices.push(['Leave it to somebody else', 'If somebody else renews this certificate, turn off the warning before it ends.', action('Handled elsewhere…', 'found-certificate-elsewhere', { id: x.id })]);
    }
    return panel('Next steps', html`
      ${!manage && html`<p>${access()}</p>`}
      ${canMonitor(x) && !monitors && html`<p class="notice">We could not check for existing monitors. Review watched services before adding one.</p>`}
      ${table(['Goal', 'What happens', ''], choices, 'Choose how to handle this certificate')}
      <p>To check a server’s local bindings, open <a href="#agents">Agents</a> and select the computer.
        For a device or cloud service, review its <a href="#consumers/connections">connection</a>.</p>`);
  }

  views['discovery-sighting'] = {
    section: 'discovery', parent: ['discovery', 'Discovery'],
    title: ({ sighting }) => itemName(sighting),
    async load({ id }) {
      const [sighting, names] = await Promise.all([load('discoverySighting', { id }), sourceNames()]);
      const [{ certificates }, monitors, quiet] = await Promise.all([
        !sshFile(sighting) && sighting.match.status === 'candidate' && may('manage') ? load('certificates') : { certificates: [] },
        canMonitor(sighting) ? load('monitorEndpoints').then((r) => r.endpoints, () => null) : [],
        network(sighting) ? load('certificatesElsewhere').then((r) => r.choices, () => null) : null,
      ]);
      // The system a draft plans to deliver to, by name.
      const planned = sighting.claim?.draft?.consumerId
        ? await load('consumer', { id: sighting.claim.draft.consumerId }).catch(() => null) : null;
      return { sighting, names, certificates, monitors, planned, quiet };
    },
    render({ sighting: x, names = {}, certificates, monitors, planned, quiet }, route) {
      const chain = V.pieces.CHAIN[x.chainResult] || ['neutral', 'No served chain observed'];
      const matches = x.match.certificates || [];
      const claim = x.claim;
      const pemLabel = sshFile(x) || network(x) ? 'Public certificate chain (PEM)' : x.precertificate ? 'Logged precertificate (PEM)' : 'Logged certificate (PEM)';
      const place = html`<span class="break">${observedAt(x, names)}</span> · ${sshFile(x)
        ? html`<a href="${filePlace(x) ? sshHref(filePlace(x)[1]) : sshList}">Review SSH host</a>` : network(x)
        ? html`<a href="#discovery/scan-jobs">Review scan runs</a>`
        : html`<a href="#discovery/ct-watches">Review domain watches</a>`}`;
      return html`${title(itemName(x), place, linkButton('All found certificates', inventoryHref(route)))}
        ${facts([['State', inArchive(x) ? V.parts.state('grey', 'In the archive') : matchState(x.match.status), MATCH_RULE[x.match.rule]],
          ['Last seen', when(x.lastSeen), sshFile(x) ? 'On disk' : network(x) ? 'At this endpoint' : 'In public logs'], ['Expires', when(x.notAfter)],
          sshFile(x) ? ['File', fileState(x)] : ['Chain result', chip(...chain)]])}
        ${x.findings.length ? panel('Findings', html`${ipMismatch(x) && html`<p>The scan checked <strong>${x.host}</strong>. A DNS name or wildcard cannot cover an IP address.
          To check what users see, use the service’s DNS name in <a href="#discovery/monitored-endpoints">Watched services</a>.
          An inventory match identifies the certificate independently of this check.</p>`}${x.findings.map(causeBlock)}`, { count: x.findings.length })
          : html`<p class="muted">No findings in the recorded evidence.</p>`}
        ${sshFile(x) ? panel('File on disk', html`<p>${{ current: 'This certificate was in the file at the last successful check.', stale: 'This is the last known certificate. The file needs another successful check.', history: 'This earlier observation is no longer current.' }[x.fileState]} ${liveService()}</p>`) : nextSteps(x, monitors, quiet)}
        ${panel('Certificate management', html`${!claim && html`<p>${inArchive(x) ? 'VERNIMP holds this certificate in the archive. It is not renewed.' : sshFile(x) && x.match.status === 'matched' ? 'VERNIMP holds a matching version of the certificate in this file.' : matchHelp[x.match.status]}</p>`}
          ${matches.length > 0 && (!claim || x.match.status === 'matched' || certificates.some((c) => c.currentVersion === 0 && x.match.rule !== 'claim')) && html`<ul class="plain spaced">
            ${matches.map((m) => {
              const cert = certificates.find((c) => c.id === m.certificateId);
              return html`<li><a href="${certPath(m.certificateId)}">${m.name}</a>
                ${cert?.currentVersion === 0 && x.match.rule !== 'claim' && html`<div class="actions">
                  ${action('Import with key…', 'discovery-import', { id: cert.id })}
                </div>`}
              </li>`;
            })}
          </ul>`}
          ${claim && html`<p>Taken over as <a class="break" href="${certPath(claim.certificateId)}">${claim.certificateName}</a> ${when(claim.claimedAt)}.${claim.archived && ' That certificate is archived now, so this one can be taken over again.'}</p>
            ${claim.draft && html`<div class="admin-zone-row"><p class="break">${claim.draft.consumerId
                ? html`Draft: deliver to <a href="${idPath('#consumers', claim.draft.consumerId)}">${planned?.name || 'the chosen system'}</a>. The draft keeps this system from being removed.`
                : 'Draft: only watch it. It schedules no checks.'}</p>
              ${action('Remove draft…', 'discovery-remove-draft', { id: x.id })}</div>`}`}`)}
        ${panel('Certificate evidence', facts([
          ['Names', x.names?.length ? html`<span class="break">${x.names.join(', ')}</span>` : 'None recorded'],
          ['Issuer', html`<span class="break">${x.issuer}</span>`], ['Serial number', html`<code class="break">${x.serial || 'Unknown'}</code>`],
          ['Valid from', when(x.notBefore)], ['Expires', when(x.notAfter)],
          ['Key', `${x.keyType}${x.keyBits ? ` · ${x.keyBits} bits` : ''}${x.curve ? ` · ${x.curve}` : ''}`],
          ['Signature', x.signatureAlgorithm], ['Leaf fingerprint', fingerprint(x.fingerprint)],
          ['Public key fingerprint', fingerprint(x.spkiFingerprint)],
          ['Source', sshFile(x) ? 'SSH certificate files' : names[x.sourceId] || x.sourceId], ['First seen', when(x.firstSeen)], ['Last seen', when(x.lastSeen)],
          ...(x.tlsVersion ? [['Negotiated TLS', html`${x.tlsVersion} ${x.tlsWeak && chip('warning', 'Weak transport')}`],
            ['Cipher suite', html`<code class="break">${x.tlsCipherSuite}</code>`]] : []),
          ...(x.precertificate ? [['CT record', 'Precertificate']] : []),
          ...(x.ctIssueMatch ? [['VERNIMP issuance matched by', MATCH_RULE[x.ctIssueMatch] || x.ctIssueMatch]] : []),
        ]))}
        ${panel(sshFile(x) ? 'Public certificate file' : 'Chain and trust', html`${sshFile(x) ? 'The file alone cannot establish the chain or name a client sees.' : network(x) ? facts([
          ['Chain result', chip(...chain)],
          ['Root sets used', x.trustRoots?.map((key) => ROOTS[key] || key).join(', ') || 'None recorded'],
          ['Certificates presented', x.presentedCerts],
          ['Covers the observed host name', x.nameMatches == null ? 'Not checked' : x.nameMatches ? 'Yes' : 'No'],
        ]) : html`<p>A public log can’t show the served chain or check the service’s name and trust.
          See the last check under <a href="#discovery/monitored-endpoints">Watched services</a>.</p>`}
        ${x.chainPem && html`<details data-detail="discovery-public-chain"><summary>${pemLabel}</summary>
          <textarea aria-label="${pemLabel}" readonly rows="6" spellcheck="false">${x.chainPem}</textarea>
        </details>`}`)}
      `;
    },
  };

  V.actions.register('found-certificate-elsewhere', () => {
    const { sighting: x } = V.current.data;
    const options = [{ covers: 'certificate', value: x.fingerprint, name: itemName(x) }, ...(x.issuerName ? [{ covers: 'issuer', value: x.issuerName }] : [])];
    const effect = (v) => `${options[Number(v.what)].covers === 'certificate' ? 'Its replacement is another certificate, so VERNIMP warns about that one again.'
      : 'Later ones are quiet too, also when nobody renews them.'} The choice counts for every scan and all computers.`;
    const root = openModal(html`<h2 id="modal-title">Handled elsewhere</h2>
      <p>Choose what somebody else renews. VERNIMP stops warning about it.</p><div id="elsewhere-form"></div>`);
    V.forms.mount($('#elsewhere-form', root), { id: 'found-elsewhere', labelledBy: 'modal-title', submit: 'Stop warning', onCancel: closeModal,
      fields: [
        { name: 'what', label: 'Certificates', type: 'radio', required: true, flag: false, value: '0', options: options.map((o, i) => ({ value: String(i), label: V.hostCertificates.choiceWords(o) })) },
        { name: 'effect', label: 'What changes', type: 'display', flag: false, value: effect({ what: 0 }) },
      ],
      onChange: (v) => put(root.querySelector('#found-elsewhere-effect'), effect(v)),
      onSubmit: (v) => { const { covers, value } = options[Number(v.what)]; return api.call('setCertificatesElsewhere', { body: { covers, value, elsewhere: true } }); },
      onSuccess: () => { closeModal(); toast('Warnings stopped. Settings, Renewal policy lists what is quiet.'); return V.app.reload(); } });
  });

  const PROTOCOLS = {
    tls: 'TLS', ldaps: 'LDAPS', smtp_starttls: 'SMTP STARTTLS', imap_starttls: 'IMAP STARTTLS',
    pop3_starttls: 'POP3 STARTTLS', ftp_starttls: 'FTP STARTTLS', ldap_starttls: 'LDAP StartTLS', rdp: 'RDP TLS',
  };
  const JOB_STATES = {
    queued: 'Queued', running: 'Running', retry_wait: 'Waiting to retry',
    succeeded: 'Completed', failed: 'Failed', needs_attention: 'Needs attention', cancelled: 'Cancelled',
  };
  const ENDPOINT_OUTCOMES = {
    observed: 'Certificate observed', refused: 'Refused by policy', unreachable: 'Unreachable',
    unavailable: 'Unavailable', no_answer: 'No answer', unknown: 'Outcome unknown', intended: 'In progress',
  };
  const statusText = (state) => JOB_STATES[state] || state?.replaceAll('_', ' ') || 'No run yet';
  // Discovery runs are jobs. A queued job may be waiting for its retry time.
  const activeRun = (state) => ['queued', 'running', 'retry_wait'].includes(state);
  const shortList = (items) => html`<span class="break">${items.slice(0, 3).join(', ')}</span>
    ${items.length > 3 && html`<small>${items.length - 3} more</small>`}`;
  const portList = (job) => job.ports.map(({ port, protocol }) => `${port} ${PROTOCOLS[protocol] || protocol}`);
  const lastRun = (job, path, none = 'No run yet') => job.lastRunId
    ? html`<a href="${path(job.lastRunId)}">${statusText(job.lastRunState)}</a>` : none;
  const schedule = (job) => job.paused ? chip('neutral', 'Paused')
    : job.intervalSeconds ? when(job.nextRun, { none: 'Waiting' }) : 'Manual only';
  const runReason = (job) => job.paused ? (may('manage') ? 'Resume the schedule first.' : 'Ask an administrator to resume the schedule.')
    : activeRun(job.lastRunState) ? 'A run is already in progress.' : '';

  function deleteSchedule(item, watch = false) {
    if (!may('manage')) return '';
    return action('Delete…', watch ? 'discovery-delete-watch' : 'discovery-delete-scan', { id: item.id,
      reason: item.lastRunState === 'running' ? (item.paused ? 'Wait for the current check to stop.' : 'Wait for this check to finish or pause it in Edit.') : '' });
  }

  for (const watch of [false, true]) {
    const kind = watch ? 'Domain watch' : 'scan';
    const collection = watch ? '#discovery/ct-watches' : '#discovery/scan-jobs';
    V.actions.register(watch ? 'discovery-delete-watch' : 'discovery-delete-scan', (el) => {
      if (!may('manage')) return;
      const { id } = el.dataset;
      const { data } = V.current;
      const item = data.watch || data.items.find((row) => row.id === id);
      if (!item || item.id !== id) return;
      return V.pieces.confirmAction({
        heading: `Delete ${kind}?`,
        body: html`<p>Remove <strong class="break">${watch ? item.domain : item.name}</strong> from Discovery and stop future checks.
          Any queued checks and retries will be cancelled. Related alerts will close.</p>
          <p>Past runs, the certificates that were found and the history stay available.
          ${watch && 'If you watch this domain again, you’ll review its certificates from the beginning.'}</p>`,
        confirm: watch ? 'Delete watch' : 'Delete scan', tone: 'danger', hasKey: false,
        request: () => [watch ? 'deleteDiscoveryCTWatch' : 'deleteDiscoveryScan', { params: { id } }],
        done: watch ? 'Domain watch deleted.' : 'Scan deleted.',
        after: () => {
          if (data.watch) location.hash = collection;
          else return V.app.reload();
        },
      });
    });
  }

  function scanRestriction(allowlist) {
    if (!Array.isArray(allowlist)) return {
      label: 'Unknown',
      notice: html`<p class="notice" role="status"><strong>Could not check the approved network ranges.</strong>
        Refresh the page to check again. Saved schedules may still run.</p>`,
    };
    if (!allowlist.length) return {
      label: 'Blocked',
      notice: html`<p class="notice" role="status"><strong>Scans are blocked.</strong>
        No network ranges are approved. Saved schedules can still record attempts, but they can’t connect.
        <a href="#discovery/sources">${may('manage') ? 'Add approved network ranges' : 'Review ranges with a console administrator'}</a></p>`,
    };
    return null;
  }

  const menuActions = ([visible, ...more]) => [visible, more];
  const scanActions = (job, run, manage) => [
    run && action('Run now', 'discovery-run-scan', { id: job.id, level: 'deploy', reason: runReason(job) }),
    manage && action('Edit…', 'discovery-edit-scan', { id: job.id }), deleteSchedule(job),
  ];
  views['discovery-scan-jobs'] = {
    detail: {
      title: 'Scan details',
      describe(job) {
        const restriction = scanRestriction(V.current.data.allowlist);
        return { name: job.name, sub: 'Network scan', state: restriction && !job.paused ? restriction.label : schedule(job),
          facts: [['Targets', job.targets.join(', ')], ['Ports', portList(job).join(', ')], ['Last run', lastRun(job, runPath)]],
          actions: scanActions(job, may('deploy') && !restriction, may('manage')) };
      },
    },
    section: 'discovery', title: 'Scans',
    async load() {
      const [{ items }, sources] = await Promise.all([list('discoveryScanJobs'), sourceList().catch(() => null)]);
      return { items, allowlist: sources?.scanAllowlist };
    },
    busy: ({ items }) => items.some((job) => activeRun(job.lastRunState)),
    render({ items, allowlist }) {
      const restriction = scanRestriction(allowlist);
      const manage = may('manage');
      const run = may('deploy') && !restriction;
      const description = restriction ? 'Review saved jobs and past results.'
        : 'Scans read certificates from approved endpoints without changing the service. Open the last run to review results and gaps.';
      return html`${heading('scan-jobs', description,
        manage && !restriction && action('New scan…', 'discovery-edit-scan', { tone: 'primary' }))}
        ${!manage && !restriction && html`<p>${access()}</p>`}
        ${restriction?.notice || html`<p><a href="#discovery/sources">Review allowed ranges</a></p>`}
        ${panel('Saved jobs', items.length ? V.tables.list('scan-job', items, {
          inventory: true, caption: 'Network scans', noun: 'scans', placeholder: 'Search job, target or port', sort: 'name', quiet: true,
          search: (job) => [job.name, job.targets, portList(job), statusText(job.lastRunState)],
          columns: [
            { id: 'name', label: 'Job', locked: true, value: (job) => job.name, cell: (job) => html`<button type="button" class="link break" data-entry="${job.id}" aria-haspopup="dialog">${job.name}</button>${V.parts.copyButton(job.name, 'name', job.id)}` },
            { id: 'targets', label: 'Targets and ports', type: 'ip', value: (job) => job.targets[0], cell: (job) => html`${shortList(job.targets)}<small>${shortList(portList(job))}</small>` },
            { id: 'next', label: restriction ? 'Schedule' : 'Next run', fit: true, type: 'date', first: 'asc', value: (job) => job.paused || !job.intervalSeconds ? '' : job.nextRun,
              cell: (job) => restriction && !job.paused ? html`${chip('warning', restriction.label)}<small>${job.intervalSeconds ? 'Scheduled' : 'Manual only'}</small>` : schedule(job) },
            { id: 'last', label: 'Last run', fit: true, value: (job) => job.lastRunId && statusText(job.lastRunState), cell: (job) => lastRun(job, runPath) },
            ...(manage || run ? [{ id: 'actions', label: '', locked: true, fit: true, cell: (job) => V.ui.rowActions(`scan-actions-${job.id}`, job.name || 'this scan', ...menuActions(scanActions(job, run, manage))) }] : []),
          ],
        })
          : empty('No scans', restriction ? 'Administrators can save job settings for later.'
            : manage ? 'Start with one computer and service. Save a manual job, then choose Run now when the range is allowed.'
              : 'Ask an administrator to set up a job for the computers and services you need to check.'),
        { actions: manage && restriction && action('Prepare a scan…', 'discovery-edit-scan') })}`;
    },
  };

  // Keep the filters on this route while a running job refreshes. Start with
  // certificates as soon as the first one arrives unless the operator chose a view.
  const scanFilter = ({ counts, job }, route) => route.outcome ?? (activeRun(job.state) || counts.observed ? 'observed' : '');
  const scanOutcome = (outcome, active) => outcome === 'intended' && !active ? 'No final outcome' : ENDPOINT_OUTCOMES[outcome] || outcome;
  const scanOrder = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });
  const scanAddress = (x) => `${x.host.includes(':') ? '[' + x.host + ']' : x.host}:${x.port}`;

  function scanRows(data, route) {
    const { job, items } = data;
    const active = activeRun(job.state);
    const filter = scanFilter(data, route);
    const query = (route.query || '').trim().toLowerCase();
    const matches = items.filter((x) => {
      if (filter === 'gap' ? x.outcome === 'observed' || (active && x.outcome === 'intended')
        : filter && filter !== x.outcome) return false;
      const cert = x.certificate;
      return !query || [scanAddress(x), x.protocol, cert?.issuer, cert?.fingerprint, ...(cert?.names || [])]
        .some((value) => value?.toLowerCase().includes(query));
    }).sort((a, b) => Number(b.outcome === 'observed') - Number(a.outcome === 'observed')
      || (Date.parse(a.certificate?.notAfter) || Infinity) - (Date.parse(b.certificate?.notAfter) || Infinity)
      || scanOrder.compare(a.host, b.host) || a.port - b.port || scanOrder.compare(a.protocol, b.protocol));
    if (!matches.length && !query && filter === 'observed' && active)
      return html`<p role="status">No certificate recorded yet. Choose All endpoints to see checks in progress and gaps.</p>`;
    if (!matches.length) return html`<p role="status">No results match. Change the outcome or clear the search.</p>`;
    const start = Math.min(route.offset || 0, Math.floor((matches.length - 1) / pageSize) * pageSize);
    const end = Math.min(start + pageSize, matches.length);
    const allCerts = filter === 'observed', showIssuer = V.ui.issuers(items.map((x) => x.certificate?.issuer));
    return html`${table(['Endpoint', allCerts ? 'Certificate' : 'Result', allCerts ? 'Issuer' : 'Details',
      ...(allCerts ? [fit('Expires')] : []), fit('Checked')],
      matches.slice(start, end).map((x) => {
        const observed = x.outcome === 'observed';
        const cert = observed && x.certificate;
        const names = cert?.names || [];
        const name = names.includes(x.host) && !/^[\d.]+$|:/.test(x.host) ? x.host
          : names.find((n) => !/^[\d.]+$|:/.test(n)) || names[0] || 'Open certificate';
        const issuer = cert?.issuer || '';
        const expires = cert?.notAfter && html`${date(cert.notAfter)}${Date.parse(cert.notAfter) <= clock.now() && html`<small>${chip('error', 'Expired')}</small>`}`;
        const evidence = x.cause && V.causes.sentence(x.cause);
        return [
          html`<strong class="break">${scanAddress(x)}</strong> <small class="scan-protocol">${PROTOCOLS[x.protocol] || x.protocol}</small>`,
          observed && x.sightingId ? html`<a class="break" href="${sightingPath(x.sightingId)}">${name}</a>
            ${names.length > 1 && html`<small>+${names.length - 1} more</small>`}` : x.cause?.code === 'discovery_scan_internal_error' ? 'Not checked' : scanOutcome(x.outcome, active),
          observed ? html`${showIssuer(issuer, '—')}${!allCerts && expires && html`<small>Expires ${expires}</small>`}`
            : html`<span class="break">${evidence || '—'}</span>`,
          ...(allCerts ? [expires || '—'] : []),
          html`${!x.outcomeAt && 'Started '}${when(x.outcomeAt || x.intentAt)}
            ${x.attempts > 1 && html`<small>${x.attempts} attempts</small>`}`,
        ];
      }), 'Scan endpoint outcomes')}
      ${(matches.length > pageSize || query) && html`<div class="actions">
        ${start > 0 && html`<button type="button" id="scan-prev" data-offset="${start - pageSize}">Previous page</button>`}
        <span role="status">${start + 1}–${end} of ${matches.length}</span>
        ${end < matches.length && html`<button type="button" id="scan-next" data-offset="${end}">Next page</button>`}
      </div>`}`;
  }

  views['discovery-scan-run'] = {
    section: 'discovery', parent: ['discovery/scan-jobs', 'Scans'], title: 'Scan results',
    load(route) {
      // A history entry can outlive a switch, even for the same operator and run ID.
      const saved = window.history?.state?.scan;
      if (saved && saved.id === route.id && saved.user === V.app.session.user.id &&
          saved.tenant === V.app.session.activeTenantId && route.outcome === undefined)
        Object.assign(route, { outcome: saved.outcome, query: saved.query, offset: saved.offset });
      return load('discoveryScanRun', { id: route.id });
    },
    holdRefresh: (route) => route.paused,
    busy: ({ job }) => activeRun(job.state),
    render(data, route = {}) {
      const { job, items, counts } = data;
      const active = activeRun(job.state);
      const found = counts.observed || 0;
      const pending = active ? counts.intended || 0 : 0;
      const gaps = items.length - found - pending;
      const outcomes = Object.keys(ENDPOINT_OUTCOMES).filter((k) => counts[k]);
      const state = html`${statusText(job.state)}${job.updatedAt && html` · Job updated ${when(job.updatedAt)}`}`;
      const filters = [['', `All endpoints (${items.length})`], ['observed', `With a certificate (${found})`],
        ['gap', `Gaps (${gaps})`], ...outcomes.filter((k) => k !== 'observed').map((k) => [k, `${scanOutcome(k, active)} (${counts[k]})`])];
      // A filter for a transient outcome may outlive that outcome during a refresh.
      if (route.outcome && !filters.some(([k]) => k === route.outcome)) filters.push([route.outcome, `${scanOutcome(route.outcome, active)} (0)`]);
      const live = active && items.length > 0;
      const status = html`${state}${live && html` · <span id="scan-live-status" role="status">${route.paused
        ? 'Updates paused. The scan continues.' : 'Counts cover checks so far.'}</span>`}`;
      return html`${title('Scan results', status, html`${live && html`<button type="button" id="scan-live">${route.paused ? 'Resume live updates' : 'Pause live updates'}</button>`}
        ${linkButton('Open job', jobPath(job.id))}`)}
        ${job.cause && causeBlock(job.cause)}
        ${items.length > 0 && html`${facts(outcomes.map((k) => [scanOutcome(k, active), counts[k]]))}
          ${!active && !found && html`<p><strong>No certificate was recorded.</strong> Review the reasons below.</p>`}
          ${gaps > 0 && html`<p>Choose <strong>Gaps</strong> to review missed checks. They leave Last seen unchanged in <a href="#discovery">Inventory</a>.
            ${counts.refused > 0 && html`Review <a href="#discovery/sources">allowed ranges</a> for policy refusals.`}</p>`}`}
        ${panel('Endpoints', items.length ? html`
          <div class="filter-row scan-filters">
            <label>Show <select id="scan-outcome">${filterOptions(filters, scanFilter(data, route))}</select></label>
            <label>Search <input id="scan-search" type="search" placeholder="Name, issuer or host" value="${route.query || ''}"></label>
          </div>
          <div id="scan-rows">${scanRows(data, route)}</div>`
          : active ? empty('No endpoint results yet', 'Results appear here as endpoints are checked.')
            : empty('No endpoint results recorded', 'Open the job to review why the run ended.', linkButton('Scans', '#discovery/scan-jobs')))}`;
    },
    bind(root, data, route) {
      const live = $('#scan-live', root);
      const setPaused = (paused) => {
        route.paused = paused;
        live.textContent = paused ? 'Resume live updates' : 'Pause live updates';
        $('#scan-live-status', root).textContent = paused ? 'Updates paused. The scan continues.' : 'Updating results…';
      };
      if (live) live.onclick = () => {
        setPaused(!route.paused);
        if (!route.paused) V.app.reload();
      };
      const filter = $('#scan-outcome', root);
      if (!filter) return;
      const search = $('#scan-search', root);
      const rows = $('#scan-rows', root);
      const update = (offset = 0) => {
        Object.assign(route, { outcome: filter.value, query: search.value, offset });
        window.history.replaceState({ ...window.history.state, scan: {
          id: route.id, user: V.app.session.user.id, tenant: V.app.session.activeTenantId,
          outcome: route.outcome, query: route.query, offset,
        } }, '');
        put(rows, scanRows(data, route));
      };
      filter.onchange = search.oninput = () => update();
      rows.onclick = (event) => {
        const page = event.target.closest('button[data-offset]');
        if (!page) return;
        if (live) setPaused(true);
        update(Number(page.dataset.offset));
        filter.focus();
      };
    },
  };

  const missingRoots = (source) => source?.tlsRootStatus === 'missing';
  const watchSource = (source, id) => html`<a class="break" href="#discovery/sources">${source?.name || id}</a>
    ${missingRoots(source) && html`<small>${chip('warning', 'TLS roots missing')}</small>`}`;
  const ctSourceName = (sources, id) => sources.find((s) => s.id === id)?.name || id;
  const ctSourceOptions = (sources) => sources.map((s) => ({
    value: s.id, label: s.settings?.baseUrl ? `${s.name} — ${s.settings.baseUrl}` : s.name,
  }));
  function watchSources(watch, source, sources) {
    return html`${watchSource(source, watch.sourceId)}
      ${watch.fallbackSourceId && html`<small>Fallback · ${watchSource(sources.find((s) => s.id === watch.fallbackSourceId), watch.fallbackSourceId)}</small>`}`;
  }
  function ctPollSource(watch, sources) {
    const reason = { server_error: 'The primary source returned a server error.', rate_limit: 'The primary source requested a pause.',
      timeout: 'The primary source timed out.' }[watch.lastFallbackReason];
    if (reason) {
      const fallback = ctSourceName(sources, watch.lastPollSourceId || watch.lastFallbackSourceId);
      return html`<small class="break">${reason}
        ${watch.lastPollSourceId ? `Fallback results from ${fallback}.` : `Fallback selected for retry · ${fallback}`}</small>`;
    }
    return watch.lastPollSourceId && (watch.fallbackSourceId || watch.lastPollSourceId !== watch.sourceId) && html`<small class="break">Results from ${ctSourceName(sources, watch.lastPollSourceId)}</small>`;
  }
  const pollReason = (watch, source) => runReason(watch) || (missingRoots(source)
    ? may('manage') ? 'Add TLS roots under Networks and logs.' : 'Ask an administrator to add TLS roots.'
    : '');

  const watchActions = (watch, source) => [
    may('deploy') && action('Poll now', 'discovery-poll-ct', { id: watch.id, level: 'deploy', reason: pollReason(watch, source) }),
    may('manage') && action('Edit…', 'discovery-edit-watch', { id: watch.id }), deleteSchedule(watch, true),
  ];
  views['discovery-ct-watches'] = {
    detail: {
      title: 'Domain watch', href: id => ctWatchHref(id),
      describe(watch) {
        const { sources } = V.current.data, source = sources.find(s => s.id === watch.sourceId);
        return { name: watch.domain, sub: ctSourceName(sources, watch.sourceId), state: schedule(watch),
          facts: [['Source', watchSources(watch, source, sources)], ['Last poll', lastRun(watch, jobPath, 'No poll yet')],
            ['Results', watch.lastPollPartial ? 'Partial results' : '']], actions: watchActions(watch, source) };
      },
    },
    section: 'discovery', title: 'Public logs',
    async load() {
      const [{ items }, { items: sources }] = await Promise.all([list('discoveryCTWatches'), sourceList()]);
      return { items, sources: ctSources(sources) };
    },
    busy: ({ items }) => items.some((watch) => activeRun(watch.lastRunState)),
    render({ items, sources }) {
      const sourceOf = (watch) => sources.find((s) => s.id === watch.sourceId);
      return html`${heading('ct-watches', 'Find certificates publicly logged for your domain and its subdomains, including certificates issued outside VERNIMP.',
        may('manage') && (sources.length ? action('New domain watch…', 'discovery-edit-watch', { tone: 'primary' })
          : linkButton('Set up a log source', '#discovery/sources', 'primary')))}
        ${!may('manage') && html`<p>${access()}</p>`}
        ${panel('Domain watches', html`<p>Certificate Transparency (CT) is a public record of certificate issuance.
          A watch sends the domain to its primary source at regular intervals. Open <strong>View issuances</strong> to review unfamiliar certificates.</p>
          ${may('manage') && html`<p>Add crt.sh or Cert Spotter here. Each watch starts with its primary source. You can choose a second source for retries when you create or edit the watch.</p>
            <div class="actions">${action('New log source…', 'discovery-edit-source')}${linkButton('Networks and logs', '#discovery/sources')}</div>`}
          <p class="hint">Private certificates may be absent and logs can lag. For the certificate a service actually presents, use
            <a href="#discovery/monitored-endpoints">Watched services</a>.</p>${items.length ? V.tables.list('ct-watch', items, {
            inventory: true, caption: 'Certificate Transparency watches', noun: 'watches', placeholder: 'Search domain or source', sort: 'domain', quiet: true,
            search: (watch) => [watch.domain, ctSourceName(sources, watch.sourceId), statusText(watch.lastRunState)],
            columns: [
              { id: 'domain', label: 'Domain', locked: true, value: (watch) => watch.domain,
                cell: (watch) => html`<button type="button" class="link break" data-entry="${watch.id}" aria-haspopup="dialog">${watch.domain}</button>${V.parts.copyButton(watch.domain, 'name', watch.id)}<small><a href="${ctWatchHref(watch.id)}">View issuances</a></small>` },
              { id: 'source', label: 'Source', value: (watch) => ctSourceName(sources, watch.sourceId), cell: (watch) => watchSources(watch, sourceOf(watch), sources) },
              { id: 'next', label: 'Next poll', fit: true, type: 'date', first: 'asc', value: (watch) => watch.paused || !watch.intervalSeconds ? '' : watch.nextRun, cell: schedule },
              { id: 'last', label: 'Last poll', value: (watch) => watch.lastRunId && statusText(watch.lastRunState), cell: (watch) => html`${lastRun(watch, jobPath, 'No poll yet')}${ctPollSource(watch, sources)}
                ${watch.lastPollPartial && html`<small>${chip('warning', 'Partial results')}</small>`}` },
              { id: 'actions', label: '', locked: true, fit: true, cell: (watch) => V.ui.rowActions(`watch-actions-${watch.id}`, watch.domain, ...menuActions(watchActions(watch, sourceOf(watch)))) },
            ],
          }) : empty('No domain watches', !may('manage')
            ? 'Ask an administrator to add the domain and choose a public log source.'
            : sources.length ? 'Add a domain without a wildcard. Its subdomains are included.' : 'Add a log source under Networks and logs, then return here to choose a domain.')}`)}`;
    },
  };

  const ctClasses = {
    ours: ['success', 'Held by VERNIMP'],
    acknowledged: ['neutral', 'Acknowledged'],
    unknown: ['warning', 'Unknown'],
  };
  const ctOrigins = { issued: 'Issued by VERNIMP', discovery_import: 'Imported (claimed in Discovery)' };
  const ctProblems = { unparseable: 'Could not be parsed', fingerprint_mismatch: 'Fingerprint mismatch' };
  const ctProviders = { crtsh: 'crt.sh', cert_spotter: 'Cert Spotter' };
  const ctWatchHref = (id) => `${discovery}/ct-watches/${encodeURIComponent(id)}`;

  function pollFeedback(watch, job) {
    const state = watch.lastRunState;
    return html`
      ${watch.lastPollPartial && html`<p class="notice">${chip('warning', 'Partial results')} The last poll reached its limit. More issuances may exist.</p>`}
      ${state === 'queued' && job?.nextRunAt && job.cause?.code === 'discovery_ct_poll_failed' ? html`<p class="notice" role="status">The last check didn’t finish.
        ${job.cause.evidence?.status === 429 ? 'The provider asked us to slow down.' : job.cause.evidence?.status >= 500 ? `The provider returned HTTP ${job.cause.evidence.status}.` : ''}
        VERNIMP will try again at ${when(job.nextRunAt)}. Any results below are from an earlier check.
        <a href="${jobPath(watch.lastRunId)}">View attempt</a></p>`
        : state === 'queued' ? html`<p role="status">Check queued${job?.nextRunAt && html` for ${when(job.nextRunAt)}`}. Results may be from an earlier check.
          <a href="${jobPath(watch.lastRunId)}">View job</a></p>`
        : activeRun(state) ? html`<p role="status">Poll in progress. Results may still be from an earlier poll.</p>`
        : job?.cause?.code === 'discovery_ct_poll_stopped' ? html`<p class="notice">This check was queued with earlier settings.
          ${watch.paused ? 'Resume the watch before checking again.' : 'Run a new check with the current source and settings.'}
          <a href="${jobPath(watch.lastRunId)}">View attempt</a></p>`
        : watch.lastRunId && state !== 'succeeded' && html`<p class="notice">The last poll didn’t finish successfully. Results may be out of date.
          <a href="${jobPath(watch.lastRunId)}">Review the poll job</a></p>`}`;
  }

  function noIssuances(watch) {
    if (watch.lastRunState === 'succeeded' && !watch.lastPollPartial)
      return empty('No current issuances', 'Public log indexes can lag. Check a known service separately.', linkButton('Watched services', '#discovery/monitored-endpoints'));
    if (activeRun(watch.lastRunState)) return empty('Waiting for results', 'This list updates when the poll finishes.');
    return empty('No issuances recorded', watch.lastRunId ? 'Review the last poll and the source for gaps.'
      : 'Review the watch schedule. The first poll can run once the source is ready.', linkButton('Review watches', '#discovery/ct-watches'));
  }

  // What is selected on the open page. Another visit starts without a selection.
  let ctChoice = { token: null, ids: new Set() };
  function ctSelected() {
    if (ctChoice.token !== V.current?.token) ctChoice = { token: V.current?.token, ids: new Set() };
    return ctChoice.ids;
  }
  const selectableCT = (row) => row.class === 'unknown' && !row.problem && !row.acknowledgement &&
    !!row.sighting && !!row.fingerprint && row.names?.length > 0;

  const issuanceAction = row => row.class !== 'ours' && may('manage') && (row.class === 'acknowledged'
    ? action('Undo', 'discovery-undo-ct', { id: row.sighting })
    : action('Acknowledge…', 'discovery-ack-ct', { id: row.sighting }));
  views['discovery-ct-watch'] = {
    detail: {
      title: 'Issuance details', href: (id, row) => row && !row.problem && sightingPath(id),
      describe: row => ({ name: row.problem ? ctProblems[row.problem] : row.names.join(', '), sub: row.issuer,
        state: chip(ctClasses[row.class][0], ctOrigins[row.origin] || ctClasses[row.class][1]),
        facts: [['Issuance', row.issuanceId], ['Not before', row.notBefore && date(row.notBefore)], ['Not after', row.notAfter && date(row.notAfter)],
          ['SHA-256 fingerprint', row.fingerprint && fingerprint(row.fingerprint)], ['Reason', row.acknowledgement]],
        actions: issuanceAction(row) }),
    },
    section: 'discovery', parent: ['discovery/ct-watches', 'Domain watches'],
    title: ({ watch }) => watch.domain,
    async load({ id }) {
      const [{ items: watches }, { items }, sources] = await Promise.all([
        list('discoveryCTWatches'), list('ctIssuances', { id }), optionalSources(),
      ]);
      const watch = watches.find((row) => row.id === id);
      if (!watch) throw new api.ApiError('This watch could not be found.', { status: 404 });
      const job = watch.lastRunId ? await load('job', { id: watch.lastRunId }).catch(() => null) : null;
      return { watch, items, sources, updatedAt: job?.updatedAt, job, source: sources.find((s) => s.id === watch.sourceId) };
    },
    busy: ({ watch }) => activeRun(watch.lastRunState),
    holdRefresh: () => ctSelected().size > 0,
    render({ watch, items, updatedAt, job, source, sources = [] }) {
      const batch = may('manage') && !api.isSample() && items.some(selectableCT);
      const chosen = ctSelected();
      const showIssuer = V.ui.issuers(items.map((row) => row.issuer));
      const actions = batch && html`<div class="filter-row"><span id="ct-selection" role="status">0 selected</span>
            <button type="button" id="ct-clear" hidden>Clear selection</button>
            <button type="button" id="ct-review" disabled aria-describedby="ct-selection">Review selected…</button>
        </div>`;
      return html`${heading('ct-watches', html`<strong class="break">${watch.domain}</strong> and its subdomains · Public logs don’t confirm live use.`, deleteSchedule(watch, true))}
        ${facts([
          ['Source', watchSources(watch, source, sources), missingRoots(source) && !watch.paused && !activeRun(watch.lastRunState) && pollReason(watch, source)],
          ['Last poll', html`${lastRun(watch, jobPath, 'No poll yet')}${ctPollSource(watch, sources)}`, updatedAt && html`Job updated ${when(updatedAt)}`],
          ['Next poll', schedule(watch), watch.paused && runReason(watch)],
        ])}
        ${pollFeedback(watch, job)}
        ${items.some((row) => row.class === 'unknown') && html`<p>Check unknown issuances with the domain owner.
          An administrator can acknowledge an expected entry without importing it or changing trust.
          ${batch && 'Select only certificates you’ve checked and expect. Use Review selected to give them one reason.'}</p>`}
        ${panel('Found issuances', items.length ? V.tables.list('ct-issuance', items.map(row => ({ ...row, id: row.sighting })), {
          inventory: true, caption: 'Certificates found by this watch', noun: 'issuances', placeholder: 'Search name or issuer', sort: '-class',
          search: (row) => [row.names, row.issuer, row.acknowledgement, ctClasses[row.class][1]], ids: (row) => [row.fingerprint, row.issuanceId],
          filters: [{ id: 'class', label: 'Filter by class', all: 'All classes', value: (row) => row.class, options: Object.entries(ctClasses).map(([key, [, label]]) => [key, label]) }],
          columns: [
            { id: 'names', label: 'Names', locked: true, value: (row) => row.names?.[0], cell: (row) => row.problem ? html`<button type="button" class="link break" data-entry="${row.sighting}" aria-haspopup="dialog">${ctProblems[row.problem]}</button><small class="break">Issuance ${row.issuanceId}</small>
              ${row.fingerprint && html`<small><code class="break">${row.fingerprint}</code></small>`}`
              : html`<a class="break" href="${discovery}/sightings/${encodeURIComponent(row.sighting)}" data-entry="${row.sighting}" aria-haspopup="dialog">${row.names.join(', ')}</a>${V.parts.copyButton(row.names.join(', '), 'name', row.id)}` },
            V.tables.issuerColumn(items, (row) => row.issuer, { cell: (row) => html`${showIssuer(row.issuer, '—')}
              ${row.sourceId && html`<small class="break">Reported by ${(row.sourceIds || [row.sourceId]).map((id) => ctSourceName(sources, id)).join(', ')}</small>`}` }),
            { id: 'before', label: 'Not before', fit: true, type: 'date', value: (row) => row.problem ? '' : row.notBefore, cell: (row) => row.problem ? '—' : V.ui.date(row.notBefore) },
            { id: 'after', label: 'Not after', fit: true, type: 'date', value: (row) => row.problem ? '' : row.notAfter, cell: (row) => row.problem ? '—' : V.ui.date(row.notAfter) },
            { id: 'class', label: 'Class', fit: true, type: 'severity', words: ['known first', 'unknown first'], value: (row) => ['ours', 'acknowledged', 'unknown'].indexOf(row.class),
              cell: (row) => html`${chip(ctClasses[row.class][0], ctOrigins[row.origin] || ctClasses[row.class][1])}
              ${row.acknowledgement && html`<small class="break">${row.acknowledgement}</small>`}` },
            { id: 'actions', label: 'Actions', locked: true, cell: (row) => html`${batch && selectableCT(row) && html`<label class="check">
                  <input type="checkbox" data-ct-select value="${row.sighting}" autocomplete="off" ${chosen.has(row.sighting) && html`checked`}
                    aria-label="Select ${row.names.join(', ')} · SHA-256 ${row.fingerprint}">
                  <span class="break">Select <code>${row.fingerprint.slice(0, 8)}…</code></span></label>`}
                ${issuanceAction(row)}` },
          ],
        }) : noIssuances(watch), { actions, count: items.length })}`;
    },
    bind(root, { watch, items }) {
      const review = $('#ct-review', root);
      if (!review) return;
      const clear = $('#ct-clear', root);
      // A search or a sort draws the rows again. The selection is kept here and the review lists all of it.
      const chosen = ctSelected();
      for (const id of chosen) if (!items.some((row) => row.sighting === id && selectableCT(row))) chosen.delete(id);
      const boxes = () => [...root.querySelectorAll('[data-ct-select]')];
      const update = () => {
        const count = chosen.size;
        review.disabled = !count;
        clear.hidden = !count;
        $('#ct-selection', root).textContent = count ? `${count} selected · Auto-refresh paused` : '0 selected';
      };
      const reset = () => {
        chosen.clear();
        for (const box of boxes()) box.checked = false;
        update();
      };
      $('#ct-issuance-rows', root).addEventListener('change', ({ target }) => {
        if (!target.matches('[data-ct-select]')) return;
        chosen[target.checked ? 'add' : 'delete'](target.value);
        update();
      });
      update();
      clear.onclick = () => { reset(); (boxes()[0] || $('#ct-issuance-filter', root)).focus(); };
      review.onclick = () => {
        const ids = new Set(chosen);
        const rows = items.filter((row) => ids.has(row.sighting) && selectableCT(row));
        if (may('manage') && !api.isSample() && rows.length && rows.length === ids.size)
          reviewCTSelection(watch, structuredClone(rows), reset);
      };
    },
  };

  views['discovery-sources'] = {
    section: 'discovery', title: 'Networks and logs',
    async load() {
      const [sources, policy] = await Promise.all([sourceList(), list('discoveryPolicy', {}, { expiringDays: 14 })]);
      return { ...sources, policy };
    },
    render({ items, scanAllowlist, networkRevision, networkOverride, networkPolicyChanged, policy }) {
      const sources = ctSources(items);
      const manage = may('manage');
      return html`${heading('sources', 'Manage network ranges, public log sources and expiry warnings.')}
        ${panel('Networks that VERNIMP may check', html`<p><a href="#discovery/scan-jobs">Scans</a> check only these ranges.
          <a href="#discovery/monitored-endpoints">Watched services</a> and <a href="#discovery/ssh-hosts">SSH hosts</a> need them for private addresses and can also check public ones.</p>
          ${networkPolicyChanged ? html`<p class="notice">Installation limits changed. Review the allowed networks or restore defaults to resume checks.</p>`
            : networkOverride && html`<p class="hint">Using the ranges selected in this console.</p>`}
          ${!Array.isArray(scanAllowlist) ? scanRestriction(scanAllowlist).notice : scanAllowlist.length ? html`<ul class="plain">
          ${scanAllowlist.map((prefix) => html`<li><code class="break">${prefix}</code></li>`)}
        </ul>` : empty('No approved network ranges', `${networkOverride ? 'Scans and all endpoint checks are stopped.' : 'Scans are blocked, and watched services and SSH hosts check public addresses only.'} A console administrator can add approved networks here.`)}`,
          { actions: manage && !api.isSample() && networkRevision && Array.isArray(scanAllowlist) && action(scanAllowlist.length ? 'Edit network ranges…' : 'Add network ranges…', 'edit-network-ranges') })}
        ${panel('Log sources', html`<p>Choose a provider under <a href="#discovery/ct-watches">Public logs</a>.
          Each watch sends its domain to its primary source. A retry can send it to a second source only if you select one on that watch.</p>
          ${sources.length ? table(['Source', 'Provider', 'HTTPS endpoint', ...(manage ? [''] : [])],
          sources.map((source) => [
            html`<span class="break">${source.name}</span>`,
            html`${ctProviders[source.settings.provider || 'crtsh']}
              ${source.settings.provider === 'cert_spotter' && html`<small>${source.tokenConfigured ? 'Token stored' : 'No token stored'}</small>`}`,
            html`<code class="break">${source.settings.baseUrl}</code>
              ${missingRoots(source) && html`<small>${chip('warning', 'TLS roots missing')}
                ${manage ? 'Add public TLS roots before polling.' : 'Ask an administrator to add TLS roots.'}</small>`}`,
            ...(manage ? [action('Edit…', 'discovery-edit-source', { id: source.id })] : []),
          ]), 'Log sources') : empty('No log sources', manage ? 'Add a crt.sh or Cert Spotter source to create a domain watch.'
            : 'Ask an administrator to add a public log source.')}`,
          { actions: manage && action('New log source…', 'discovery-edit-source', { tone: 'primary' }) })}
        ${panel('Expiry warning', html`<p>Discovery flags certificates that expire within ${policy.expiringDays} days. Short-lived certificates are flagged when a third of their lifetime is left. The renewal policy uses the same number of days for managed certificates.</p>`,
          { actions: manage && action('Edit warning window…', 'discovery-edit-policy') })}`;
    },
  };

  function editor(heading, submit, fields, onSubmit, done, { intro = '', redrawOn = [], clearAfterAttempt = [], onChange, reload = () => V.app.reload() } = {}) {
    const root = openModal(html`<h2 id="modal-title">${heading}</h2><div id="discovery-editor"></div>`);
    const host = $('#discovery-editor', root);
    V.forms.mount(host, {
      id: 'discovery-edit', labelledBy: 'modal-title', onCancel: closeModal, submit, fields, redrawOn, intro, clearAfterAttempt, onChange,
      async onSubmit(values, context) {
        try {
          return await onSubmit(values, context);
        } catch (error) {
          if (error.unreachable) throw new api.ApiError('The server did not answer. Check whether the change was saved before submitting again.');
          throw error;
        }
      },
      onSuccess(result) {
        if (!host.isConnected || !root.closest('dialog').open) return;
        closeModal();
        toast(done);
        reload(result);
      },
    });
    $('input, select, textarea', host)?.focus();
  }

  const required = (name, label, value, type = 'text') => ({ name, label, type, value, required: true });
  const numbers = (name, label, value, min, max) => ({ ...required(name, label, value, 'number'), min, max });
  const save = (create, update, id) => (body) => api.call(id ? update : create, { params: { id }, body });
  const paramsOf = (lines) => lines.map((line) => {
    const [port, protocol] = line.split('/');
    return { port: Number(port), protocol };
  });
  const secondsMax = 30 * 24 * 60 * 60;
  const nameInput = (value) => ({ ...required('name', 'Name', value), validate: (v) => v.length <= 80 ? '' : 'Use at most 80 characters.' });

  V.actions.register('discovery-edit-scan', (el) => {
    const { id } = el.dataset;
    const context = V.actions.context(el);
    const data = context?.data || V.current.data;
    const job = (data.scans || data.items).find((row) => row.id === id);
    const restriction = scanRestriction(data.allowlist);
    const fields = [
      nameInput(job?.name),
      { ...required('targets', 'Targets', job?.targets, 'list'), rows: 3, hint: 'Enter one DNS name, IP address or CIDR range per line.',
        validate: (v) => v.length <= 128 ? '' : 'Enter at most 128 targets.' },
      { ...required('ports', 'Ports and protocols', job?.ports.map((p) => `${p.port}/${p.protocol}`) || ['443/tls'], 'list'), rows: 3,
        hint: `Enter one port/protocol per line. Protocols are ${Object.keys(PROTOCOLS).join(', ')}.`,
        validate: (v) => v.length <= 32 && v.every((line) => /^\d+\/[a-z0-9_]+$/.test(line)) &&
          paramsOf(v).every((p) => p.port > 0 && p.port <= 65535 && Object.hasOwn(PROTOCOLS, p.protocol))
          ? '' : 'Enter up to 32 pairs with a port from 1 to 65535 and a supported protocol.' },
      { ...numbers('intervalSeconds', 'Run every (seconds)', job?.intervalSeconds ?? 0, 0, secondsMax),
        hint: 'Use 0 for manual runs or at least 60 seconds for a schedule.',
        validate: (v) => v === 0 || v >= 60 ? '' : 'Use 0 or an interval of at least 60 seconds.' },
      numbers('concurrency', 'Concurrent connections', job?.concurrency ?? 4, 1, 16),
      numbers('ratePerSecond', 'Endpoints per second', job?.ratePerSecond ?? 5, 1, 50),
      { name: 'paused', label: 'Paused', type: 'checkbox', value: !!job?.paused },
    ];
    const checked = V.forms.editRevision(job, async () => (await list('discoveryScanJobs')).items.find((j) => j.id === id),
      fields.map((f) => f.name === 'ports' ? { ...f, show: (row) => row.ports.map((p) => `${p.port}/${p.protocol}`) } : f));
    const send = save('createDiscoveryScan', 'updateDiscoveryScan', id);
    editor(job ? 'Edit scan' : restriction ? 'Prepare a scan' : 'New scan', job || restriction ? 'Save scan' : 'Create scan', fields,
      (v) => checked((revision) => send({ ...v, revision, ports: paramsOf(v.ports) })), 'Scan saved.', {
        reload: context?.reload,
        intro: restriction ? html`${restriction.notice}<p>Saving a job does not approve its targets.
          An unpaused schedule can run automatically when its targets are approved.</p>`
          : html`<p>The default job runs only when you choose Run now. A scheduled job repeats automatically within the server’s allowed ranges.</p>`,
      });
  });

  V.actions.register('discovery-edit-watch', ({ dataset: { id } }) => {
    const { items, sources } = V.current.data;
    const watch = items.find((row) => row.id === id);
    editor(watch ? 'Edit domain watch' : 'New domain watch', watch ? 'Save domain watch' : 'Create domain watch', [
      { ...required('domain', 'Domain', watch?.domain), hint: 'For example, enter example.org to include example.org and its subdomains.' },
      { ...required('sourceId', 'Primary log source', watch?.sourceId || (sources.length === 1 ? sources[0].id : ''), 'select'),
        options: ctSourceOptions(sources) },
      { name: 'fallbackSourceId', label: 'Fallback log source', type: 'select', value: watch?.fallbackSourceId || '', noPlaceholder: true,
        options: [{ value: '', label: 'Off' }, ...ctSourceOptions(sources.length > 1 ? sources : [])],
        hint: sources.length > 1 ? 'After a timeout, rate limit or temporary server error, the next retry sends the domain to this provider. Choose only a provider authorized to receive it.'
          : 'To enable fallback, add a second log source first.',
        validate: (v, all) => v && v === all.sourceId ? 'Choose a different source or turn fallback off.' : '' },
      numbers('intervalSeconds', 'Poll every (seconds)', watch?.intervalSeconds || 3600, 60, secondsMax),
      { name: 'expectedIssuers', label: 'Expected issuers', type: 'list', value: watch?.expectedIssuers || [], rows: 3,
        hint: 'Optional. Enter one full issuer distinguished name per line. Leave empty if you are unsure.' },
      { name: 'paused', label: 'Paused', type: 'checkbox', value: !!watch?.paused },
    ], save('createDiscoveryCTWatch', 'updateDiscoveryCTWatch', id), 'Domain watch saved.', {
      intro: html`<p>Each poll sends the domain to the primary source. Check that you can share it with each selected provider.</p>`,
    });
  });

  V.actions.register('discovery-edit-source', ({ dataset: { id } }) => {
    const source = !id ? undefined : ctSources(V.current.data.items).find((row) => row.id === id);
    if (id && !source) return;
    const provider = source?.settings.provider || 'crtsh';
    const send = save('createDiscoveryCTSource', 'updateDiscoveryCTSource', id);
    editor(source ? 'Edit log source' : 'New log source', source ? 'Save log source' : 'Create log source', [
      nameInput(source?.name),
      { ...required('provider', 'Provider', provider, 'select'), noPlaceholder: true,
        options: [{ value: 'crtsh', label: 'crt.sh' }, { value: 'cert_spotter', label: 'Cert Spotter' }] },
      { name: 'baseUrl', label: 'HTTPS endpoint', type: 'text', value: source?.settings.baseUrl,
        hint: 'Leave blank to use the provider’s public endpoint.',
        validate: (v) => !v || /^https:\/\//i.test(v) ? '' : 'Use an HTTPS URL.' },
      { name: 'tlsRootsPem', label: 'Public TLS roots', type: 'textarea', rows: 4, mono: true, value: source?.settings.tlsRootsPem,
        hint: 'Paste public root certificates in PEM format for a source with a private CA.' },
      { name: 'token', label: 'Cert Spotter API token', type: 'secret', showWhen: (v) => v.provider === 'cert_spotter' && !v.clearToken,
        hint: source?.tokenConfigured ? 'Leave blank to retain the token for this endpoint.' : 'Optional. Cert Spotter limits anonymous requests.' },
      ...(source?.tokenConfigured ? [{ name: 'clearToken', label: 'Remove stored API token', type: 'checkbox' }] : []),
    ], (v) => send({
      name: v.name, provider: v.provider,
      baseUrl: v.provider !== provider && v.baseUrl === source?.settings.baseUrl ? '' : v.baseUrl,
      tlsRootsPem: v.tlsRootsPem,
      ...(v.clearToken ? { clearToken: true } : v.provider === 'cert_spotter' && v.token ? { token: v.token } : {}),
    }), 'Log source saved.', { redrawOn: ['provider', 'clearToken'], clearAfterAttempt: ['token'] });
  });

  const ctReason = (label) => ({
    ...required('note', label, ''), live: true,
    requiredText: 'Enter a reason for acknowledging the issuance.',
    validate: (v) => /\p{Cc}/u.test(v) ? 'Remove control characters.'
      : new TextEncoder().encode(v.trim()).length > 500 ? 'Use at most 500 bytes.' : '',
  });

  // The endpoint can replace a note. Read immediately before each PUT and
  // never substitute a newer sighting, even if its names or fingerprint match.
  async function acknowledgeSelection(id, rows, note, active, progress) {
    const results = [];
    for (const row of rows) {
      if (!active()) break;
      progress(results.length + 1);
      let writing = false;
      try {
        const { items } = await load('ctIssuances', { id });
        if (!active()) break;
        const matches = items.filter((item) => item.sighting === row.sighting);
        if (matches.length !== 1 || JSON.stringify(matches[0]) !== JSON.stringify(row)) {
          results.push('Skipped. This entry changed or is no longer listed.');
          continue;
        }
        writing = true;
        const answer = await api.call('acknowledgeCT', { params: { id, sightingId: row.sighting }, body: { note, expectedFingerprint: row.fingerprint } });
        if (answer != null) {
          results.push('Outcome unknown. The server returned an unexpected answer.');
          break;
        }
        results.push('Acknowledged');
      } catch (error) {
        const status = error?.status;
        if (writing && (status === 404 || status === 409)) {
          results.push(status === 404 ? 'Not found. Check the latest list.' : 'Conflict. Review the current entry.');
          continue;
        }
        if (status === 401 || status === 403) results.push('Access denied. Check your sign-in and permissions.');
        else if (status === 429) results.push('Rate limit reached. Wait before reviewing again.');
        else if (!writing) results.push('Not sent. Could not check the current entry.');
        else if (status === 400 || status === 422) results.push('Request rejected. Check the reason.');
        else results.push('Outcome unknown. Check the entry and History before trying again.');
        break;
      }
    }
    return results;
  }

  function reviewCTSelection(watch, rows, reset) {
    const session = V.app.session;
    let finished = false;
    const root = ui.openEditor('Acknowledge selected issuances', {
      wide: true, owner: null,
      description: html`<span class="break">${watch.domain}</span> · ${rows.length} selected`,
      onClose(destination) {
        if (destination) location.hash = destination;
        else if (finished) V.app.reload();
      },
    });
    const editorState = ui.activeEditor();
    const host = $('#form-host', root);
    const identities = (results) => html`<ol>${rows.map((row, i) => html`<li>
      <strong>${row.names.join(', ')}</strong> · ${row.issuer || 'Unknown issuer'}<br>
      SHA-256 ${fingerprint(row.fingerprint)}<br>Entry <code class="break">${row.sighting}</code>
      ${results && html`<p><strong>${results[i] || 'Not attempted'}</strong></p>`}
    </li>`)}</ol>`;
    V.forms.mount(host, {
      id: 'ct-batch', labelledBy: 'modal-title', submit: `Acknowledge ${rows.length} selected`,
      onCancel: () => ui.requestModalClose(),
      intro: html`<p>Check each fingerprint. The same reason goes into History for every acknowledgement.
        No certificates are imported and trust stays the same.</p>
        <div class="editor-summary">${identities()}</div>
        <p id="ct-progress" role="status" tabindex="-1"></p>
        <button type="button" id="ct-stop" hidden>Stop after this request</button>`,
      fields: [{ ...ctReason('Why do you expect these certificates?'), hint: 'Use at most 500 bytes. Leave out secrets.' }],
      async onSubmit({ note }) {
        const progress = $('#ct-progress', root);
        const stop = $('#ct-stop', root);
        $('#ct-batch-note', root).readOnly = true;
        stop.hidden = false;
        stop.onclick = () => {
          stop.disabled = true;
          progress.textContent = 'Stopping after this request…';
        };
        const active = () => !stop.disabled && ui.activeEditor() === editorState && !V.app.expired &&
          V.app.session === session && may('manage') && !api.isSample();
        return acknowledgeSelection(watch.id, rows, note, active, (n) => {
          progress.textContent = `Checking issuance ${n} of ${rows.length}…`;
          if (n === 1) progress.focus();
        });
      },
      onSuccess(results) {
        finished = true;
        editorState.dirty = false;
        reset();
        const count = results.filter((result) => result === 'Acknowledged').length;
        put(host, html`<div class="form">
          <div class="editor-fields">
            <h3 id="ct-result" role="status" tabindex="-1">${count} of ${rows.length} acknowledged</h3>
            ${results.length < rows.length && html`<p>Stopped with ${rows.length - results.length} not attempted.</p>`}
            ${count !== rows.length && html`<p>Review the other entries in the refreshed list and History. No requests will be retried.</p>`}
            <div class="editor-summary">${identities(results)}</div>
          </div>
          <div class="form-actions"><button type="button" class="primary" data-action="cancel-editor">Done</button></div>
        </div>`);
        $('#ct-result', root).focus();
      },
    });
    $('#modal-title', root).focus();
  }

  V.actions.register('discovery-ack-ct', ({ dataset: { id: sightingId } }) => {
    const { watch } = V.current.data;
    editor('Acknowledge issuance', 'Acknowledge', [
      ctReason('Why do you expect this certificate?'),
    ], (body) => api.call('acknowledgeCT', { params: { id: watch.id, sightingId }, body }), 'Issuance acknowledged.');
  });

  V.actions.register('discovery-undo-ct', async ({ dataset: { id: sightingId } }) => {
    try {
      await api.call('undoCTAcknowledgement', { params: { id: V.current.data.watch.id, sightingId } });
      toast('Acknowledgement removed.');
      await V.app.reload();
    } catch (error) {
      toast(V.forms.explain(error), { tone: 'error' });
    }
  });

  V.actions.register('discovery-edit-policy', () => editor('Edit expiry warning', 'Save warning window',
    [{ ...numbers('expiringDays', 'Warn before expiry (days)', V.current.data.policy.expiringDays, 1, 365), hint: 'Also applies to the expiry alerts of managed certificates.' }],
    (body) => api.call('setDiscoveryPolicy', { body }), 'Expiry warning updated.'));

  // A file records only what was on disk at the last successful read.
  const sshList = '#discovery/ssh-hosts';
  const sshHref = (id) => idPath(sshList, id);
  const sshAdmin = () => may('manage') && !api.isSample();
  const liveService = () => html`To check the live service, use <a href="#discovery/monitored-endpoints">Watched services</a>.`;
  const hostCommand = 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256';
  const fileHelp = {
    pending: 'Awaiting a check.',
    check_failed: 'VERNIMP could not run the check. Review the job and the login key. Scheduled checks stop until an administrator edits the host or a manual check succeeds.',
    observed: 'Review the certificate names and expiry.',
    host_key_changed: 'The host key changed. Sign-in stopped. Verify the key on the host’s own console before editing the saved fingerprint.',
    weak_host_key: 'The server signs with its RSA host key only in SHA-1, which VERNIMP does not accept. Nobody can tell whether the key changed. Update the SSH server or save the fingerprint of its Ed25519 or ECDSA key.',
    off: 'Checks are off. Review the scan allowlist and tenant networks.',
    review: 'Network settings changed. Review the approved ranges before resuming checks.',
    refused: 'The address is outside the allowed networks. Check the scan allowlist and tenant networks.',
    unavailable: 'The host could not be reached. Check the address, SSH port and connectivity.',
    disconnected: 'The connection ended early. Check connectivity and the SSH server log.',
    login_failed: 'Sign-in failed. Check the account and its authorized_keys line.',
    subsystem_failed: 'SFTP did not start. Enable the OpenSSH SFTP subsystem and check the account restrictions.',
    missing: 'The file was not found. Check the path and any symlink target.',
    permission_denied: 'Permission denied. Check directory traversal and read access to the target.',
    refused_path: 'The path or link target is excluded. Choose a safe path to a public certificate.',
    not_regular: 'The target is not a regular file. Choose the certificate file itself.',
    too_large: 'The file exceeds 256 KiB. Use a smaller public certificate chain.',
    changed: 'The file changed during the read. Check again after renewal finishes.',
    invalid_response: 'SFTP returned an unexpected response. Check the SFTP service and logs.',
    eof: 'SFTP ended the read early. Check the SFTP service and file size.',
    read_failed: 'The file could not be read. Check the SFTP service and permissions.',
    contains_private_key: 'The file contains a private key. Remove the account’s access and choose a public-only copy.',
    not_a_certificate: 'No usable certificate was found. Choose a public DER certificate or a PEM chain with the leaf first.',
  };
  const fileStatus = (f) => f.stale ? ['warning', 'Stale'] : f.outcome === 'observed' ? ['success', 'Observed']
    : f.outcome === 'pending' ? ['neutral', 'Pending'] : f.outcome === 'host_key_changed' ? ['error', 'Host key changed']
    : ['refused', 'refused_path', 'contains_private_key'].includes(f.outcome) ? ['error', 'Refused'] : ['warning', 'Not read'];
  const sshSchedule = (h) => !h.paused && h.intervalSeconds && !h.nextRun && h.files.some((f) => f.outcome === 'check_failed')
    ? chip('warning', 'Stopped') : schedule(h);
  const fileResult = (f) => html`${chip(...fileStatus(f))}
    ${f.sightingId && html`<div><a href="${sightingPath(f.sightingId)}">${f.stale ? 'Last known certificate' : 'Current certificate'}</a></div>`}
    ${f.stale && f.lastSuccess && html`<small>Last read ${when(f.lastSuccess)}</small>`}`;
  const fileReason = (h, f) => html`${fileHelp[f.outcome] || 'No result. Review the last job and check again.'}
    ${f.outcome === 'pending' && (h.paused ? ' An administrator must activate this host first.' : h.intervalSeconds ? ' Run a check now or wait for the next scheduled check.' : ' Ask an operator to check now.')}
    ${['off', 'review', 'refused'].includes(f.outcome) && html` <a href="#discovery/sources">Review networks</a>`}`;
  const sshAddress = (h) => html`<span class="break">${h.username}@${scanAddress(h)}</span>`;
  const sshPath = (f) => html`<code class="break">${f.path}</code>`;
  views['discovery-ssh-hosts'] = {
    detail: {
      title: 'Certificate file', href: (_, row) => row && sshHref(row.h.id),
      describe: ({ h, f }) => ({ name: h.name, sub: sshAddress(h), state: fileResult(f), next: html`<p>${fileReason(h, f)}</p>`,
        facts: [['File', sshPath(f)], ['Last check', f.checked && when(f.checked)], ['Last success', f.lastSuccess && when(f.lastSuccess)],
          ['Next check', sshSchedule(h)]] }),
    },
    section: 'discovery', title: 'SSH hosts',
    load: () => load('discoverySSHHosts'),
    render({ items }) {
      const rows = items.flatMap((h) => h.files.map((f, index) => ({ id: `${h.id}_${h.revision}_${index}`, h, f })));
      return html`${heading('ssh-hosts', html`Read public certificate files over SFTP. ${liveService()}`,
        sshAdmin() && action('Add SSH host…', 'ssh-edit', { tone: 'primary' }))}
        ${!api.isSample() && !sshAdmin() && html`<p class="muted">${access()}</p>`}
        ${panel('SSH hosts', rows.length ? V.tables.list('ssh-files', rows, {
          inventory: true, caption: 'SSH certificate files', noun: 'files', placeholder: 'Search host or file', sort: 'host',
          search: ({ h, f }) => [h.name, h.host, h.username, f.path, fileStatus(f)[1], fileHelp[f.outcome]],
          columns: [
            { id: 'host', label: 'Host', locked: true, value: ({ h }) => h.name, cell: ({ id, h }) => html`<a class="break" href="${sshHref(h.id)}" data-entry="${id}" aria-haspopup="dialog"><strong>${h.name}</strong></a>${V.parts.copyButton(h.name, 'name', id)}<small>${sshAddress(h)}</small>` },
            { id: 'path', label: 'File', value: ({ f }) => f.path, cell: ({ f }) => sshPath(f) },
            { id: 'result', label: 'Result', value: ({ f }) => fileStatus(f)[1], cell: ({ f }) => fileResult(f) },
            { id: 'reason', label: 'What to do', cell: ({ h, f }) => fileReason(h, f) },
            { id: 'next', label: 'Next check', cell: ({ h }) => sshSchedule(h) },
          ],
        }) : empty('No SSH hosts yet', 'An administrator can add a host with a dedicated read-only account and a list of public certificate files.'), { count: items.length })}`;
    },
  };

  function sshSetup(h) {
    return html`<ol class="spaced-list">
      <li>Enable SFTP. Give <strong class="break">${h.username}</strong> no password login, sudo rights or access to private keys. Allow directory traversal and read access only to the public files and their link targets.</li>
      <li>Put this single line in the account’s <code class="break">.ssh/authorized_keys</code>. Keep both restrictions for read-only SFTP. Remove any previous line for this entry.</li>
    </ol>${V.parts.copy(h.authorizedKey, 'authorized_keys line')}`;
  }

  views['discovery-ssh-host'] = {
    section: 'discovery', parent: ['discovery/ssh-hosts', 'SSH hosts'],
    title: ({ host }) => host?.name || 'SSH host not found or removed',
    async load({ id }) {
      const { items } = await load('discoverySSHHosts');
      return { host: items.find((h) => h.id === id) };
    },
    busy: ({ host }) => activeRun(host?.lastJobState),
    render({ host: h }, { install } = {}) {
      if (!h) return empty('SSH host not found or removed', 'Check the address or look for earlier certificates in Discovery history.', linkButton('SSH hosts', sshList));
      const admin = sshAdmin(), checking = activeRun(h.lastJobState);
      const changed = h.presented || h.files.some((f) => f.outcome === 'host_key_changed');
      const activate = admin && h.paused && action('Activate and check now', 'ssh-activate', { tone: 'primary' });
      return html`${title(h.name, sshAddress(h), [
        !h.paused && may('deploy') && !api.isSample() && !checking && action('Check now', 'ssh-check', { level: 'deploy', tone: 'primary' }),
        admin && action('Edit…', 'ssh-edit'), admin && !h.paused && action('Pause…', 'ssh-pause'),
      ])}
      ${changed && html`<div class="notice" role="alert"><strong>Host key changed. Sign-in stopped.</strong>
        <p>Check for an unexpected host or key change. On the host’s own console run ${V.parts.copy(hostCommand, 'fingerprint command')}.
        For an ECDSA or RSA key, use that file instead. Only change the saved key after checking it there. An unverified connection could lead to an impostor.</p>
        ${facts([['Saved fingerprint', html`<code class="break">${h.hostKey}</code>`], ['Presented fingerprint', html`<code class="break">${h.presented || 'Not recorded'}</code>`]])}</div>`}
      ${facts([['Next check', sshSchedule(h)], ['Interval', h.intervalSeconds ? `${h.intervalSeconds} seconds` : 'Manual only'],
        ['Last job', h.lastJob ? html`<a href="${jobPath(h.lastJob)}">${h.lastJobState ? statusText(h.lastJobState) : 'Open job'}</a>` : 'No check yet'],
        ...(!changed ? [['Saved host key', html`<code class="break">${h.hostKey}</code>`]] : [])])}
      ${checking && html`<p class="notice" role="status">Check in progress. The files below show the previous results.</p>`}
      ${h.files.some((f) => f.outcome === 'check_failed') && html`<p class="notice" role="alert">The latest check failed. Any certificate results below are older than this failed check. Review the last job before trying again.</p>`}
      ${admin && h.paused && panel('Set up the login key', html`${sshSetup(h)}
        ${changed && html`<p class="notice">Verify the host key on the host’s own console before activating.</p>`}<div class="actions">${activate}</div>`)}
      ${panel('Certificate files', html`<p>${liveService()}</p>${table(['File', 'Result', 'Last checked', 'What to do'],
        h.files.map((f) => [sshPath(f), fileResult(f), f.checked ? when(f.checked) : 'Never', fileReason(h, f)]), 'Certificate files on this host')}`)}
      ${admin && panel('Manage host', html`${!h.paused && html`<details data-detail="ssh-login-key" ${install && html`open`}><summary>Install the login key</summary>${sshSetup(h)}</details>`}
        <div class="actions">${action('Replace login key…', 'ssh-replace')}${action('Delete…', 'ssh-delete', { tone: 'danger' })}</div>`)}`;
    },
  };

  const sshInput = ({ name, host, port, username, hostKey, paths, intervalSeconds, paused, revision }) =>
    ({ name, host, port, username, hostKey, paths, intervalSeconds, paused, revision });
  const sshConflict = 'The host changed or a check is still running. Refresh the host and review its settings before trying again.';
  const sshKeyHint = () => html`On the host’s own console, run ${V.parts.copy(hostCommand, 'fingerprint command')}.
    For an ECDSA or RSA key, use that file instead. Copy only the part that starts with SHA256: or enter the full OpenSSH public key line. Never copy a key from an unverified connection. An impostor could supply its own key.`;

  const byteLength = (v) => new TextEncoder().encode(v).length;
  function sshPathsProblem(paths) {
    if (paths.length > 32) return 'Enter at most 32 paths.';
    for (const [i, path] of paths.entries()) {
      const problem = (why) => `Path ${i + 1} (${path}): ${why}`;
      if (!path.startsWith('/') || path === '/') return problem('Enter an absolute file path.');
      if (byteLength(path) > 448) return problem('Use at most 448 bytes.');
      if (paths.indexOf(path) !== i) return problem('Remove this duplicate.');
      if (/\/(?:\.{0,2})(?:\/|$)/.test(path)) return problem('Remove empty, . or .. path components.');
      if (/[*?[\]{}\\\p{Cc}]/u.test(path)) return problem('Remove patterns, backslashes and control characters.');
      if (/^\/(?:proc|sys|dev)(?:\/|$)/i.test(path)) return problem('Device and kernel files are excluded.');
      if (/\/(?:privkey|id_|ssh_host_)/i.test(path)) return problem('Names starting with privkey, id_ or ssh_host_ are excluded.');
      if (/(?:\.(?:key|pfx|p12|jks|p8|ppk|keystore)|[-._/]key\.pem)(?:\/|$)/i.test(path)) return problem('Private key and keystore file names are excluded.');
    }
    return '';
  }

  V.actions.register('ssh-edit', () => {
    if (!sshAdmin()) return;
    let saved = V.current.data.host;
    const h = saved || { port: 22, intervalSeconds: 0, paused: true };
    const fields = [
      { ...nameInput(h.name), validate: (v) => byteLength(v) > 80 ? 'Use at most 80 bytes for the name.' : '' },
      { ...required('host', 'Address', h.host), validate: (v) => /[@\[\]%/\s]/.test(v) || (v.includes(':') && !URL.canParse(`https://[${v}]/`))
        ? 'Enter a host name or IP address without an account, port, brackets or zone.' : '' },
      numbers('port', 'SSH port', h.port, 1, 65535),
      { ...required('username', 'Account', h.username), validate: (v) => byteLength(v) > 128 ? 'Use at most 128 bytes for the account.' : '' },
      { ...required('hostKey', 'Host key', h.hostKey, 'textarea'), rows: 2, mono: true, hint: sshKeyHint(),
        validate: (v) => /^(SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]|(?:ssh-|ecdsa-|sk-)[\w@.-]+[ \t]+[A-Za-z0-9+/]+=*(?:[ \t]+.*)?)$/.test(v)
          ? '' : 'Enter a SHA256 fingerprint or one OpenSSH public key line.' },
      { type: 'checkbox', name: 'confirmed', label: 'I checked this key on the host’s own console.',
        validate: (v, all) => !v && (!saved || all.hostKey !== saved.hostKey || all.host !== saved.host || all.port !== saved.port)
          ? 'Check the key on the host before saving this address or fingerprint.' : '' },
      { ...required('paths', 'Public certificate files', h.paths, 'list'), rows: 4, hint: 'Enter 1 to 32 absolute paths, one per line. Use public files only, up to 256 KiB each. No patterns, parent directories, /proc, /sys or /dev. Avoid names starting with privkey, id_ or ssh_host_ and files ending in key.pem, .key, .p8, .ppk, .pfx, .p12, .jks or .keystore.',
        validate: sshPathsProblem },
      { ...numbers('intervalSeconds', 'Interval in seconds', h.intervalSeconds, 0, 2592000), hint: 'Use 0 for manual checks only, or 60 to 2,592,000 seconds (30 days).',
        validate: (n) => n && n < 60 ? 'Use 0 or at least 60 seconds.' : '' }];
    editor(saved ? 'Edit SSH host' : 'Add SSH host', saved ? 'Save changes' : 'Save paused host', fields, async (values) => {
      const review = $('#ssh-review input');
      if (review && !review.checked) throw new api.ApiError('Review the current settings and confirm the changes before saving.');
      const body = sshInput({ ...values, hostKey: values.hostKey.replace(/[ \t]+/, ' '), paused: saved?.paused ?? true, revision: saved?.revision });
      try {
        return await save('createSSHHost', 'updateSSHHost', saved?.id)(body);
      } catch (error) {
        const removed = 'This host was removed. Your entries are still here to copy.';
        if (saved && error.status === 404) throw new api.ApiError(removed);
        if (!saved || error.status !== 409) throw error;
        const box = $('#ssh-review');
        const latest = await load('discoverySSHHosts').then(({ items }) => items.find((x) => x.id === saved.id), () => {
          throw new api.ApiError('Conflict. Nothing was saved. The current settings could not be loaded. Your entries are still here. Try again to review the changes.');
        });
        if (!latest) throw new api.ApiError(removed);
        if (latest.revision === saved.revision) throw new api.ApiError(sshConflict);
        if (!box?.isConnected) throw error;
        saved = latest;
        $('#discovery-edit-confirmed').checked = false;
        put(box, html`<div class="notice"><strong>Current settings on the server</strong>
          ${facts([['Name', latest.name], ['Account and address', sshAddress(latest)], ['Host key', html`<code class="break">${latest.hostKey}</code>`],
            ['Files', latest.paths.map((path) => html`<div class="break">${path}</div>`)], ['Interval', latest.intervalSeconds ? `${latest.intervalSeconds} seconds` : 'Manual only'], ['Next check', schedule(latest)]])}
          <label class="check"><input type="checkbox"><span>I reviewed these settings and want to save my entries below.</span></label></div>`);
        requestAnimationFrame(() => box.scrollIntoView({ block: 'start' }));
        throw new api.ApiError('Someone changed this host. Your entries are still here. Review the current settings above before saving again.');
      }
    }, saved ? 'SSH host updated.' : 'Host saved. Install the login key before activating.', {
      intro: html`<p>${saved ? 'The login key and history stay. The schedule restarts with the saved interval. Changing the address or port starts a new file list. Removed files stay in history.' : 'New hosts start paused. After saving, install the login key on the host.'}</p><div id="ssh-review"></div>`,
      onChange: (_, name) => {
        if (['host', 'hostKey', 'port'].includes(name)) $('#discovery-edit-confirmed').checked = false;
      },
      reload: (result) => saved ? V.app.reload() : location.hash = sshHref(result.id),
    });
  });

  const sshChanges = {
    pause: ['Pause checks', 'Stop automatic and manual checks. The login key, interval and history stay. Previous readings become stale until the next successful check.', 'updateSSHHost'],
    replace: ['Replace login key', 'VERNIMP deletes the old encrypted login key. The interval, pause setting and history stay. An active schedule starts its interval again. Previous readings become stale. Remove the old line on the host and install the new one before the next check.', 'replaceSSHKey'],
    delete: ['Delete SSH host', 'Wait for any running check to finish. VERNIMP removes the encrypted login key, file list and schedule. Discovery history stays. Remove this entry’s authorized_keys line on the host yourself.', 'deleteSSHHost'],
  };
  for (const [kind, [label, explanation, endpoint]] of Object.entries(sshChanges)) {
    V.actions.register(`ssh-${kind}`, () => {
      const h = V.current.data.host;
      if (!sshAdmin() || !h) return;
      editor(`${label}?`, label, [], async () => {
        const revision = { revision: h.revision };
        try {
          return await api.call(endpoint, { params: { id: h.id }, ...(kind === 'delete' ? { query: revision } :
            { body: kind === 'pause' ? { ...sshInput(h), paused: true } : revision }) });
        } catch (error) {
          if (error.status === 409) throw new api.ApiError(sshConflict);
          throw error;
        }
      }, { pause: 'Checks paused.', replace: 'Login key replaced. Install the new line.', delete: 'SSH host deleted.' }[kind], {
        intro: html`<p class="break"><strong>${h.name}</strong> · ${sshAddress(h)}</p><p>${explanation}</p>
          ${kind !== 'pause' && V.parts.copy(h.authorizedKey, 'old authorized_keys line')}`,
        reload: () => {
          if (kind === 'delete') location.hash = sshList;
          else if (kind === 'replace' && !h.paused && location.hash !== sshHref(h.id) + '?install=1') location.hash = sshHref(h.id) + '?install=1';
          else return V.app.reload();
        },
      });
    });
  }

  for (const cmd of ['ssh-check', 'ssh-activate']) {
    V.actions.register(cmd, async (el) => {
      const h = V.current.data.host;
      if (!h || api.isSample() || !may('deploy') || (h.paused && !sshAdmin()) || h.paused !== (cmd === 'ssh-activate')) return;
      const params = { id: h.id }, endpoint = 'runSSHHost';
      el.disabled = true;
      let activated = false;
      try {
        if (h.paused) {
          await api.call('updateSSHHost', { params, body: { ...sshInput(h), paused: false } });
          activated = true;
        }
        const job = await api.call(endpoint, { params, idempotencyKey: keyForRun(params, endpoint) });
        keyForRun.forget(params, endpoint);
        toast(activated ? 'Host activated. Check requested.' : 'Check requested.', { carry: true });
        if (el.isConnected) location.hash = sshHref(h.id) + '?job=' + encodeURIComponent(job.id);
      } catch (error) {
        toast((activated ? 'Host activated. ' : '') + (error.status === 409 ? sshConflict : V.forms.explain(error)), { tone: 'error' });
        el.disabled = false;
        if (el.isConnected && (activated || error.status === 409)) await V.app.reload();
      }
    });
  }

  const keyForRun = api.keyed();
  for (const [actionName, endpoint, path] of [
    ['discovery-run-scan', 'runDiscoveryScan', runPath], ['discovery-poll-ct', 'pollDiscoveryCT', (_, id) => ctWatchHref(id)],
  ]) {
    V.actions.register(actionName, async (el) => {
      const params = { id: el.dataset.id };
      const context = V.actions.context(el);
      el.disabled = true;
      try {
        const job = await api.call(endpoint, { params, idempotencyKey: keyForRun(params, endpoint) });
        keyForRun.forget(params, endpoint);
        const destination = path(job.id, params.id);
        if (context?.scanned) await context.scanned(params.id, destination);
        else location.hash = destination;
      } catch (error) {
        toast(V.forms.explain(error), { tone: 'error' });
        el.disabled = false;
      }
    });
  }

  const importLimit = 512 * 1024;
  async function encodePfx(file) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let binary = '';
    try {
      for (let at = 0; at < bytes.length; at += 8192) binary += String.fromCharCode(...bytes.subarray(at, at + 8192));
      return btoa(binary);
    } finally {
      bytes.fill(0);
    }
  }

  function uploadDialog(x, certificate) {
    const root = openModal(html`<form class="form" id="discovery-upload" aria-labelledby="modal-title">
      <h2 id="modal-title">Import with key</h2>
      <p>Store the observed certificate and private key as version 1 of <strong>${certificate.name}</strong>.</p>
      <div class="field"><label for="discovery-format">File format</label>
        <select id="discovery-format" autofocus><option value="pfx">PFX / PKCS#12</option><option value="pem">PEM key and chain</option></select>
      </div>
      <div id="discovery-pfx-fields">
        <div class="field"><label for="discovery-pfx">PFX file</label>
          <input type="file" id="discovery-pfx" accept=".pfx,.p12,application/x-pkcs12" aria-describedby="discovery-size" required />
        </div>
        <div class="field"><label for="discovery-password">PFX password</label>
          <input type="password" id="discovery-password" autocomplete="new-password" spellcheck="false" aria-describedby="discovery-password-hint" />
          <p id="discovery-password-hint" class="hint">Leave blank if the file has an empty password.</p>
        </div>
      </div>
      <div id="discovery-pem-fields" hidden>
        <div class="field"><label for="discovery-key">Private key file (PEM)</label>
          <input type="file" id="discovery-key" accept=".pem,.key" aria-describedby="discovery-size" disabled required />
        </div>
        <div class="field"><label for="discovery-chain">Certificate chain file (PEM)</label>
          <input type="file" id="discovery-chain" accept=".pem,.crt,.cer" aria-describedby="discovery-size" disabled required />
        </div>
      </div>
      <p id="discovery-size" class="hint">Maximum total file size 512 KiB. Put the leaf first in a PEM chain.</p>
      <div id="discovery-import-error" class="form-error" role="alert" tabindex="-1"></div>
      <div class="dialog-footer">
        <button type="button" id="discovery-import-cancel">Cancel</button>
        <button type="submit" class="primary" id="discovery-import-submit">Import version 1</button>
      </div>
    </form>`);
    const form = $('#discovery-upload', root);
    const dialog = root.closest('dialog');
    const format = $('#discovery-format', form);
    const pfx = $('#discovery-pfx', form);
    const password = $('#discovery-password', form);
    const key = $('#discovery-key', form);
    const chain = $('#discovery-chain', form);
    const errorBox = $('#discovery-import-error', form);
    const submit = $('#discovery-import-submit', form);
    const clearFiles = () => {
      for (const control of [pfx, password, key, chain]) control.value = '';
    };
    let stopped = false;
    dialog.addEventListener('close', clearFiles, { once: true });
    $('#discovery-import-cancel', form).onclick = closeModal;
    format.onchange = () => {
      const pem = format.value === 'pem';
      clearFiles();
      pfx.disabled = password.disabled = pem;
      key.disabled = chain.disabled = !pem;
      $('#discovery-pfx-fields', form).hidden = pem;
      $('#discovery-pem-fields', form).hidden = !pem;
      put(errorBox, '');
    };
    const stillOpen = () => form.isConnected && dialog.open;
    const showError = (text, cause) => {
      put(errorBox, cause ? causeBlock(cause) : html`<p>${text}</p>`);
      errorBox.focus();
    };
    form.onsubmit = async (event) => {
      event.preventDefault();
      if (stopped || submit.disabled) return;
      const pem = format.value === 'pem';
      const first = (pem ? key : pfx).files[0];
      const second = pem ? chain.files[0] : null;
      if (!first || (pem && !second)) {
        showError('Choose the required files to import.');
        return;
      }
      if (first.size + (second?.size || 0) > importLimit) {
        showError('The upload exceeds 512 KiB. Choose smaller files.');
        return;
      }
      put(errorBox, '');
      submit.disabled = true;
      submit.textContent = 'Importing…';
      format.disabled = true;
      let body;
      try {
        const pass = password.value;
        clearFiles();
        body = pem ? { keyPem: await first.text(), chainPem: await second.text() } : { pfx: await encodePfx(first), password: pass };
        if (!stillOpen()) return;
        await api.call('importDiscoveryKey', { params: { id: x.id }, body: { ...body, certificateId: certificate.id } });
        if (!stillOpen()) return;
        closeModal();
        toast('Imported version 1.');
        V.app.reload();
      } catch (error) {
        clearFiles();
        if (!stillOpen()) return;
        stopped = !!(error.unreachable || error.status === 401);
        const message = error.unreachable ? 'The import outcome is unknown. Close this dialog and check the certificate’s versions before trying again.'
          : error.status === 401 ? 'Your session ended. Sign in again and check the certificate’s versions.'
          : error instanceof api.ApiError ? V.forms.explain(error) : 'The selected files could not be read.';
        showError(message, error.cause);
      } finally {
        body = null;
        submit.textContent = 'Import version 1';
        submit.disabled = stopped;
        format.disabled = stopped;
      }
    };
  }

  V.actions.register('discovery-import', async (el) => {
    const { sighting, certificates } = V.current.data;
    const certificate = certificates.find((c) => c.id === el.dataset.id);
    if (!certificate || certificate.currentVersion !== 0) return;
    const token = V.current.token;
    el.disabled = true;
    try {
      const result = await V.approvals.perform({
        heading: 'Import with key', confirm: 'Choose files', prepareOnly: true, silentWhenFree: true,
        body: html`<p>Review the import of version 1 for <strong>${certificate.name}</strong>. You choose the certificate and key files after this step.</p>`,
        question: { action: 'import_existing', certificateId: certificate.id },
        subjects: [{ type: 'certificate', id: certificate.id, name: certificate.name, environment: certificate.environment }],
        confirmObject: { type: 'certificate', id: certificate.id },
      });
      if (result === V.forms.CANCELLED || V.current.token !== token || V.app.expired) return;
      uploadDialog(sighting, certificate);
    } catch (error) {
      toast(V.forms.explain(error, { write: false }), { tone: 'error' });
    } finally {
      el.disabled = false;
    }
  });
})();
