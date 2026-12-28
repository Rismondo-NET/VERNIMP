// Worker hosts: identity is reviewed against the fingerprint on the host, never prefilled. A host is
// read-only until an administrator switches it to deliver; what it reports is shown as reported.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, $, put, title, panel, chip, table, fit, empty, when, dateTime, button, linkButton, may, roleReason, openModal, closeModal, toast } = ui;
  const adminButton = (label, action, id, tone) => button(label, { action, data: { id }, tone, allowed: may('manage'), reason: roleReason('manage') });
  // A host action can start from another page (a certificate, a consumer, a request): the host is then
  // the one that page already read, never a guess.
  const hostOnPage = (data, id) => [data?.worker, data?.admin?.machine, ...(data?.rows || []).map((r) => r.consumer?.worker)]
    .find((h) => h?.id === id && h.hostname) || null;
  const getHost = (id) => V.current.data?.hosts?.find((h) => h.id === id) || (V.current.data?.host?.id === id && V.current.data.host.hostname ? V.current.data.host : null) || hostOnPage(V.current.data, id);
  // The setup dialog keeps what arrived since it opened. Its buttons act on that, and it ends with the dialog.
  const hostOf = (el) => V.actions.context(el)?.hosts?.find((h) => h.id === el.dataset.id) || getHost(el.dataset.id);
  const hostNameOK = (s) => s.length <= 253 && s.split('.').every((part) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part));

  const providerLabels = { personal_store: 'Machine personal store', iis: 'IIS', http_sys: 'HTTP.sys', rdgw: 'RD Gateway',
    rdp_listener: 'RDP listener', winrm_https: 'WinRM HTTPS', sstp: 'SSTP', ldaps: 'LDAPS', rds_role: 'RDS deployment roles',
    http_sys_app: 'HTTP.sys application', reporting_services: 'Report server', sql_server: 'SQL Server', sql_server_restart: 'Restart SQL Server', wmsvc: 'IIS Management Service', wap: 'Web Application Proxy', tomcat: 'Tomcat snapshot', exchange: 'Exchange', nps: 'Network Policy Server', adfs: 'AD FS' };
  // The Windows service catalogue: a name, and how its certificate is renewed. The keys are the ones
  // the agent reports (worker/windows/Services.ps1). iis: the site's own IIS binding carries it.
  const throughIIS = 'Renews with the IIS binding of the same site.';
  const storeThen = (step) => `Detected only. VERNIMP can install the certificate in the Windows certificate store. Then ${step}`;
  const catalogue = {
    iis_ftp: ['IIS FTP', storeThen('select it under FTP SSL Settings in IIS Manager.')],
    iis_ccs: ['IIS central certificate store', 'Detected only. IIS reads these certificates as files from a share. Replace the file there.'],
    wmsvc: ['IIS Management Service', 'Renews when the management service is a place in VERNIMP.'],
    wsus: ['WSUS', throughIIS],
    mecm: ['Configuration Manager site system', throughIIS],
    rd_web: ['RD Web Access', throughIIS],
    adcs_web: ['AD CS web services', throughIIS],
    storefront: ['Citrix StoreFront', throughIIS],
    reporting_services: ['SQL Server Reporting Services', 'Renews when this report server is a place in VERNIMP.'],
    wap: ['Web Application Proxy', 'The sign-in certificate renews when every proxy server has a place for Web Application Proxy. Published applications keep their own selection: assign the new certificate with Set-WebApplicationProxyApplication.'],
    direct_access: ['DirectAccess (IP-HTTPS)', storeThen('select it in the Remote Access Management console.')],
    http_sys_app: ['HTTP.sys application', 'Renews when this registration is a place in VERNIMP. If the application sets its certificate again when it starts, change it there too.'],
    nps: ['Network Policy Server', 'A network policy with Protected EAP (PEAP) renews when it is a place in VERNIMP. For any other policy, select the certificate in nps.msc.'],
    sql_server: ['SQL Server', 'Renews when this instance is a place in VERNIMP. The instance serves the new certificate after a restart.'],
    hyperv_replica: ['Hyper-V Replica', storeThen('select it in the replication settings of the computer and of each replicated virtual machine.')],
    smb_quic: ['SMB over QUIC', storeThen('map it to the server name with Set-SmbServerCertificateMapping.')],
    ikev2: ['Routing and Remote Access (IKEv2)', 'Detected only. The agent does not read which certificate IKEv2 uses. Check it on the computer.'],
    admin_center: ['Windows Admin Center', 'Detected only. The agent does not read its certificate. Change it with the Windows Admin Center setup.'],
    entra_connector: ['Microsoft Entra private network connector', 'Renewed by the service itself.'],
    entra_connect: ['Microsoft Entra Connect', 'Detected only. The agent does not read its certificates.'],
    prtg: ['PRTG', 'Detected only. PRTG reads certificate files from its program folder. Replace them there.'],
    horizon: ['Horizon Connection Server', storeThen('give it the friendly name vdm, remove that name from the old one and restart the service.')],
    veeam: ['Veeam Backup & Replication', 'Detected only. The agent does not read its certificate. Change it in the Veeam console.'],
    citrix_broker: ['Citrix Delivery Controller', 'Detected only. An HTTPS registration of this service appears as an HTTP.sys application.'],
    web_hosting_store: ['Certificate store Web Hosting', 'An IIS binding that uses this store is listed under IIS.'],
    exchange: ['Exchange', 'Renews when the mail services of this server are a place in VERNIMP.'],
    service_stores: ['Certificate store of a service', 'Detected only. Replace the certificate in the store of that service.'],
  };
  const catalogueNotes = { automatic: 'No certificate selected. The service chooses or creates one itself.', missing: 'The agent could not read the selected certificate, so VERNIMP cannot tell when it ends.',
    no_tls: 'No certificate configured.', central_store: 'From the IIS central certificate store.' };
  // The agent asks the mail ports of Exchange, so an answer that is missing says something else there.
  const exchangeNotes = { '': 'The agent could not read a certificate.', no_tls: 'STARTTLS was not advertised to this agent.', automatic: 'The connector names no certificate, and the agent cannot ask its port.' };
  /** Uses of one leaf in the service catalogue, in the shape of the discovery uses. */
  const catalogueUses = (discovery, fp) => (discovery?.services || []).flatMap((s) => (s.uses || [])
    .filter((u) => u.fingerprint && sameFingerprint(u.fingerprint, fp)).map((u) => ({ ...u, provider: s.service, place: usePlace(u), label: u.place })));
  /** The uses beside the service catalogue. The website of Exchange is listed under IIS, and not again under Exchange. */
  const sameSite = (iis, u) => iis.provider === 'iis' && u.provider === 'exchange' && 'IIS ' + iis.place === u.place && sameFingerprint(iis.fingerprint, u.fingerprint);
  const localUses = (discovery) => (discovery?.uses || []).filter((u) => !discovery.uses.some((o) => sameSite(o, u)));
  const siteNote = (discovery, u) => !discovery.uses.some((o) => sameSite(u, o)) ? '' : /^Exchange Back End /i.test(u.place) ? 'Exchange servers use this website between each other. Normally it keeps its own certificate.' : 'Website of Exchange';
  const CONNECTOR = /^Receive connector (between servers )?on port (\d+): (.*)$/s, SEND = /^Send connector: /;
  /** What a connector names in Exchange where the agent saw no certificate: <I>issuer<S>subject. */
  const connectorNames = (u) => { const [, issuer, subject] = /^<I>(.*)<S>(.*)$/s.exec(u.names) || [, '', u.names]; return `Names ${subject || 'a certificate without a subject'}${issuer && ` of issuer ${issuer}`}${SEND.test(u.place) ? '.' : '; its port cannot be asked.'}`; };
  /** A place as a person knows it. The agent gives the exact name of a network policy or connector beside a label, in which different names can look the same. */
  const usePlace = (u) => CONNECTOR.test(u.place) ? String(u.place).replace(CONNECTOR, (_, between, port, label) => `SMTP${between ? ' between servers' : ''}, connector ${u.policy || label}, port ${port}`) : SEND.test(u.place) && u.policy ? `Send connector: ${u.policy}` : u.policy ? `${NETWORK_POLICY.test(u.place) ? 'Network policy' : 'Policy'} ${u.policy}` : String(u.place);
  const NETWORK_POLICY = /^Network policy /;
  /** One mail service: from the plan of Exchange, or from what the inspection saw at a place. */
  function mailOf(u) {
    if (u.kind) return u;
    const [, between, port, label] = CONNECTOR.exec(u.place) || [];
    return port ? { kind: between ? 'hub' : 'front', name: u.policy || label, ports: [Number(port)] } : SEND.test(u.place) ? { kind: 'send', name: u.policy || u.place.replace(SEND, ''), ports: [] } : { kind: 'mail', name: String(u.place), ports: [] };
  }
  /** A mail service in a list of several: "Default Frontend EX1 (port 25)". */
  const mailWords = (u) => { const { kind, name, ports } = mailOf(u); return kind === 'send' ? `send connector ${name}` : ports.length ? `${name} (port${ports.length > 1 ? 's' : ''} ${ports.join(', ')}${kind === 'hub' ? ', between servers' : ''})` : name; };
  const isMail = (u) => CONNECTOR.test(u.place) || SEND.test(u.place) || ['IMAP', 'POP'].includes(u.place);
  /** The port of these services that shows the certificate to clients. Nothing shows the one of a send connector. */
  function mailPort(uses) {
    const services = uses.map(mailOf);
    const at = (kind) => services.filter((s) => s.kind === kind).flatMap((s) => s.ports.map(String));
    const [client, own, has] = [at('front'), at('hub'), (name) => services.some((s) => s.kind === 'mail' && s.name === name)];
    return ['25', '587'].find((p) => client.includes(p)) || client[0] || has('IMAP') && '993' || has('POP') && '995' || own[0] || '';
  }
  const mailReason = (h) => knowsRole(h, 'exchange') ? '' : 'Update the Windows agent to 1.1.48 or later and inspect the computer again. VERNIMP can then renew this certificate.';
  /** Why the certificate of a policy of Network Policy Server cannot be changed, or ''. */
  const policyReason = (h, u) => !knowsRole(h, 'nps') ? 'Update the Windows agent to 1.1.46 or later and inspect the computer again. VERNIMP can then renew this certificate.'
    : u.manual === 'name' ? 'VERNIMP cannot use the name of this policy: it is longer than 256 characters, has hidden characters or ends with a space. Rename the policy in nps.msc, then inspect the computer again.'
      : u.manual || !NETWORK_POLICY.test(u.label || u.place) ? 'VERNIMP can change a network policy with one certificate for Protected EAP (PEAP). Select the certificate of this policy in nps.msc.'
        : !u.policy ? 'The last inspection does not have the exact name of this policy. Inspect the computer again.' : '';
  V.hostServiceRenewal = (key) => catalogue[key]?.[1] || '';
  const catalogueLabel = (key) => providerLabels[key] || catalogue[key]?.[0] || key;
  // Warnings about certificates that services use and VERNIMP does not manage.
  const elsewhereOf = (h, covers = 'computer', value = '') => (h?.certificatesElsewhere || []).find((c) => !c.watched && c.covers === covers && c.value === value);
  const watchSwitch = (h) => ['active', 'suspended'].includes(h?.state) && may('manage') && !api.isSample();
  /** Every read of the inspection succeeded, or only services with a delivery of their own could not be read. */
  const readApartFromHeld = (job) => job.state === 'succeeded' || (job.steps?.length > 1 && job.steps.at(-1).name === 'read_services' && job.steps.slice(0, -1).every((s) => s.state === 'succeeded'));
  /** Services that the last inspection could not read. Everything else on the page was read. */
  const heldNote = (h) => h?.observations?.held?.length > 0 && html`<p class="notice" id="host-held">Could not read ${h.observations.held.map(({ binding, held }) => `${V.causes?.serviceName(binding.kind, binding.params) || binding.kind} (${V.causes?.CODES[held.reason]?.short || held.reason})`).join(', ')}. The other services are not affected.</p>`;
  const watchAgain = (h, covers, value, what) => button(html`Warn again${what && html`<span class="visually-hidden"> for ${what}</span>`}`,
    { action: 'host-certificate-watch', data: { id: h.id, covers, value }, tone: 'link' });
  const handledBy = (c, words = 'Handled elsewhere.') => html`<small>${words} ${c.by}, ${when(c.at)}</small>`;
  const certificateState = (h, fp) => (h?.certificateStates || []).find((s) => sameFingerprint(s.fingerprint, fp));
  // The agent names a certificate this way that the connector had: its settings name another.
  const REPLACED = 'Replaced certificate', NOT_USED = 'The connector does not use it any more.';
  /** The end of a certificate that a service uses. Red stands only beside an end that matters. */
  function expiryNote(h, fp, end) {
    const state = certificateState(h, fp), expiry = ui.expiryState(end);
    return expiry.tone !== 'success' && html` ${chip(state ? 'muted' : expiry.tone, expiry.label === 'Renewal due' ? 'Expiring soon' : expiry.label)}`;
  }
  /** The choice for one certificate, beside where the page shows it. `keys` are the services that use it. */
  function certificateWatch(h, fp, name, keys = [], issuer = '') {
    const state = certificateState(h, fp);
    if (state?.state === 'unsure') return html`<small>${(h.windows_payload_version || '0').localeCompare('1.1.44', 'en', { numeric: true }) < 0 ? 'Unknown whether it is still used. Update the agent, then choose Inspect now.' : 'Unknown whether it is still used. The agent could not read everything about the service.'}</small>`;
    if (state?.state === 'renews_itself') return html`<small>The service renews it by itself.</small>`;
    if (!Array.isArray(h?.certificatesElsewhere) || elsewhereOf(h)) return '';
    const choice = elsewhereOf(h, 'certificate', String(fp).toLowerCase());
    if (choice?.hostId) return html`<div>${handledBy(choice)} ${watchSwitch(h) && watchAgain(h, 'certificate', choice.value, name)}</div>`;
    const wider = choice || keys.map((key) => elsewhereOf(h, 'service', key)).find(Boolean) || issuer && elsewhereOf(h, 'issuer', issuer);
    if (wider) return html`<div>${handledBy(wider)} <a href="#settings/policy">See what is quiet</a></div>`;
    return watchSwitch(h) && html`<div>${V.hostCertificates.elsewhereButton(h, fp, name, 'link')}</div>`;
  }
  /** The choice for the whole host, above its certificates. */
  function hostWatch(h) {
    if (!Array.isArray(h?.certificatesElsewhere)) return '';
    const choice = elsewhereOf(h);
    return choice ? html`<p class="notice" id="host-certificate-watch">No warnings about certificates that VERNIMP does not manage on this computer. ${handledBy(choice, 'Turned off.')} ${watchSwitch(h) && watchAgain(h, 'computer', '')}</p>`
      : html`<p id="host-certificate-watch">VERNIMP warns before a certificate expires that a service here uses and VERNIMP does not manage, unless the service renews it by itself. ${watchSwitch(h) && button('Turn off for this computer…',
        { action: 'host-certificate-elsewhere', data: { id: h.id, host: h.hostname, fingerprint: '', name: '' }, tone: 'link' })}</p>`;
  }
  const setElsewhere = (body) => api.call('setCertificatesElsewhere', { body });

  V.actions.register('host-certificate-elsewhere', async (el) => {
    const { many, choiceWords } = V.hostCertificates;
    const { id, host, fingerprint } = el.dataset;
    const done = (text) => { closeModal(); toast(text); return V.app.reload(); };
    if (!fingerprint) {
      const root = openModal(html`<h2 class="break" id="modal-title">Turn off warnings for ${host}?</h2>
        <p>VERNIMP stops warning about every certificate on ${host} that it does not manage, new ones included. Certificates that VERNIMP manages keep their warnings.</p><div id="elsewhere-form"></div>`);
      return V.forms.mount($('#elsewhere-form', root), { id: 'host-elsewhere', labelledBy: 'modal-title', submit: 'Turn off warnings', onCancel: closeModal, fields: [],
        onSubmit: () => setElsewhere({ hostId: id, covers: 'computer', value: '', elsewhere: true }), onSuccess: () => done(`Warnings turned off for ${host}.`) });
    }
    const { options } = await api.call('hostCertificateElsewhereOptions', { params: { id }, query: { fingerprint } });
    if (!options.length) { toast('There is nothing to turn off. VERNIMP does not warn about this certificate.'); return V.app.reload(); }
    const chosen = (v) => ({ o: options[Number(v.what)], everywhere: v.where === 'all' });
    // Somebody turned on warnings about the service for this computer alone, and the choice for all leaves that.
    const keepsOwn = (v) => { const { o, everywhere } = chosen(v); return everywhere && o.covers === 'service' && !!o.everywhere.remains?.includes(o.name); };
    // What changes, before anything is saved.
    const names = (list) => new Intl.ListFormat('en-GB').format(list);
    const effect = (v) => {
      const { o, everywhere } = chosen(v);
      const { ends, services = [] } = everywhere ? o.everywhere : o.here, own = keepsOwn(v);
      const remains = ((everywhere ? o.everywhere : o.here).remains || []).filter((x) => !own || x !== o.name), where = everywhere ? 'on all computers' : `on ${host}`;
      return [ends ? `${ends === 1 ? 'One warning ends' : `${ends} warnings end`} ${where}.` : 'No open warning ends.',
        remains.length > 0 && `${names(remains)} on ${host} ${remains.length === 1 ? 'uses' : 'use'} the same certificate and still ${remains.length === 1 ? 'warns' : 'warn'} about it.`,
        own ? `${host} has its own choice and still warns, also about later certificates. To stop that, choose Only ${host}.` : everywhere && o.covers === 'service' && 'A computer with a choice of its own keeps it.',
        services.length > 0 && `Quiet ${where}: ${names(services)}.`,
        !own && (o.covers === 'certificate' ? 'Its replacement is another certificate, so VERNIMP warns about that one again.' : 'Later ones are quiet too, also when nobody renews them.')].filter(Boolean).join(' ');
    };
    const root = openModal(html`<h2 id="modal-title">Handled elsewhere</h2>
      <p>Choose what somebody else renews. VERNIMP stops warning about it.</p><div id="elsewhere-form"></div>`);
    // The first choice about a service that ends the warning here, otherwise only this certificate.
    const ending = options.findIndex((o) => o.covers === 'service' && !o.here.remains?.length);
    const first = { what: String(ending < 0 ? options.length - 1 : ending), where: 'here' };
    V.forms.mount($('#elsewhere-form', root), { id: 'host-elsewhere', labelledBy: 'modal-title', submit: 'Stop warning', onCancel: closeModal,
      fields: [
        { name: 'what', label: 'Certificates', type: 'radio', required: true, flag: false, value: first.what, options: options.map((o, i) => ({ value: String(i), label: choiceWords(o) })) },
        { name: 'where', label: 'Computers', type: 'radio', required: true, flag: false, value: first.where, options: [{ value: 'here', label: `Only ${host}` }, { value: 'all', label: 'All computers' }] },
        { name: 'effect', label: 'What changes', type: 'display', flag: false, value: effect(first) },
      ],
      onChange: (v) => ui.put(root.querySelector('#host-elsewhere-effect'), effect(v)),
      onSubmit: (v) => { const { o, everywhere } = chosen(v); return setElsewhere({ ...(!everywhere && { hostId: id }), covers: o.covers, value: o.value, elsewhere: true }); },
      onSuccess: (_answer, v) => done(v && keepsOwn(v) ? `Warnings are off where a computer has no choice of its own. ${host} still warns.` : 'Warnings stopped. Settings, Renewal policy lists what is quiet.') });
  });
  V.actions.register('host-certificate-watch', async (el) => {
    const { id, covers, value } = el.dataset;
    await setElsewhere({ ...(id && { hostId: id }), covers, value, elsewhere: false });
    toast('Choice removed.');
    return V.app.reload();
  });
  const updateAgentLabel = (h) => h.agent_updates?.available_version ? `Update the agent to ${h.agent_updates.available_version}…` : 'Update the agent…';
  // ---- services that renew their certificate by themselves --------------------------------------
  // The server says which these are (`selfRenewing`), what the last inspection knows, and whether somebody watches them.
  /** Why nobody knows whether such a service has renewed its certificate, and what helps: { text, control }, or null. */
  function renewalUnknown(h, x) {
    if (x.state === 'read') return null;
    const version = h.windows_payload_version || '', old = x.state === 'unsure' && version.localeCompare('1.1.44', 'en', { numeric: true }) < 0;
    const reported = h.observations?.inventory?.result?.discovery?.services?.some((s) => s.service === x.service);
    const update = old && h.agent_updates?.available_version && h.agent_update_supported && watchSwitch(h);
    return { text: `Not known whether it was renewed since. ${old ? `${version ? `Agent ${version}` : 'The agent'} cannot read which certificate the service uses. Version 1.1.44 or later can.`
      : x.state === 'unread' ? 'The agent could not read the certificate that the service uses.' : reported ? 'The agent could not read the settings of the service.' : 'The last inspection says nothing about the service.'}`,
    control: old ? update && button(updateAgentLabel(h), { action: 'update-host-agent', data: { id: h.id } }) : inspectRow(h) };
  }
  function selfRenewingRow(h, x) {
    const last = x.last, unknown = renewalUnknown(h, x), inspected = h.observations?.inventory?.observed_at;
    const choices = (h.certificatesElsewhere || []).filter((c) => c.watched && c.value === x.service), choice = choices.find((c) => c.hostId) || choices[0];
    const data = { id: h.id, host: h.hostname, service: x.service, name: x.name };
    const hidden = html`<span class="visually-hidden">: ${x.name}</span>`;
    const seen = last?.leftover ? 'Found in the certificate store' : 'Last seen in use';
    const status = x.warns ? 'Warnings on.'
      : x.watched && x.blockedBy?.length ? html`Warnings on, but none come: ${V.hostCertificates.blockWords(x.blockedBy)}. <a href="#settings/policy">See what is quiet</a></p><p>`
        : 'VERNIMP does not warn about it.';
    return [html`${x.name}`, x.state === 'read' ? 'In use' : last ? html`${seen}${last.seenAt && html` ${when(last.seenAt)}`}` : html`<span class="muted">Not known</span>`,
      last ? ui.leafIdentity(last.fingerprint, [], null, h) : 'No certificate seen yet',
      last ? html`${when(last.notAfter)}${x.warns && expiryNote(h, last.fingerprint, last.notAfter)}` : html`<span class="muted">Not known</span>`,
      html`<div class="self-renewing"><p>The service renews its certificate by itself.</p>
        <p>${status}
          ${watchSwitch(h) && (x.watched ? button(html`Stop warning${hidden}`, { action: 'service-unwatch', tone: 'link', data }) : button(html`Warn about this service…${hidden}`, { action: 'service-watch', tone: 'link', data }))}
          ${x.watched && choice && html`<small>Chosen by ${choice.by}, ${when(choice.at)}${!choice.hostId && html`, <a href="#settings/policy">for all computers</a>`}</small>`}</p>
        <p class="muted">Computer inspected ${when(inspected)}.</p>
        ${unknown && html`<p>${unknown.text}</p>`}${unknown?.control && html`<div class="actions">${unknown.control}</div>`}</div>`];
  }
  /** Warn about a service that renews its certificate by itself: on one computer, or on all. Without `id` it is on all. */
  V.actions.register('service-watch', async (el) => {
    const { id, host, service, name } = el.dataset, { blockWords, quietComputers } = V.hostCertificates;
    const { choices = [], selfRenewing = [] } = await api.call('certificatesElsewhere');
    const quiet = selfRenewing.find((x) => x.id === service)?.quietOn || [];
    const globalWatched = choices.some((c) => c.watched && !c.hostId && c.covers === 'service' && c.value === service);
    // A choice about the service on this computer is the one that this dialog replaces.
    const here = (quiet.find((q) => q.hostId === id)?.blockedBy || []).filter((c) => c.covers !== 'service');
    const first = id ? 'here' : 'all', all = (v) => (v?.where || first) === 'all';
    const note = (v) => {
      if (all(v)) {
        if (!quiet.length) return '';
        const single = quiet.length === 1 && quiet[0].blockedBy.length === 1;
        return `None come yet on ${quietComputers(quiet)}. To be warned there too, take ${single ? 'that choice' : 'those choices'} back in Renewal policy.`;
      }
      return here.length ? `None come yet: ${blockWords(here)}. To be warned, take ${here.length === 1 ? 'that choice' : 'those choices'} back in Renewal policy.` : '';
    };
    const effect = (v) => [
      `Turns on warnings ${all(v) ? 'for every computer with this service, also for later ones' : `for ${host}`}. They appear in Systems and in mails.`,
      note(v),
    ].filter(Boolean).join(' ');
    const heading = id && globalWatched ? `Warn about this service on ${host}` : id ? 'Warn about this service' : 'Warn about this service on all computers';
    const root = openModal(html`<h2 class="break" id="modal-title">${heading}</h2>
      <p>${name} renews its certificate by itself. With warnings on, VERNIMP tells you when the certificate ends soon, or when its renewal cannot be seen.</p><div id="service-watch-form"></div>`);
    V.forms.mount($('#service-watch-form', root), { id: 'service-watch', labelledBy: 'modal-title', submit: 'Turn on warnings', onCancel: closeModal,
      fields: [
        ...(id && !globalWatched ? [{ name: 'where', label: 'Computers', type: 'radio', required: true, flag: false, value: first, options: [{ value: 'here', label: `Only ${host}` }, { value: 'all', label: 'All computers' }] }] : []),
        { name: 'effect', label: 'What changes', type: 'display', flag: false, value: effect() },
      ],
      onChange: (v) => ui.put(root.querySelector('#service-watch-effect'), effect(v)),
      onSubmit: (v) => setElsewhere({ ...(!all(v) && { hostId: id }), covers: 'service', value: service, elsewhere: false }),
      onSuccess: (_answer, v) => { closeModal(); const extra = note(v); toast(`Warnings about ${name} are on ${all(v) ? 'for all computers' : `for ${host}`}.${extra ? ` ${extra}` : ''}`); return V.app.reload(); } });
  });
  V.actions.register('service-unwatch', async (el) => {
    const { id, host, service, name } = el.dataset;
    await setElsewhere({ ...(id && { hostId: id }), covers: 'service', value: service, elsewhere: true });
    toast(id ? `VERNIMP does not warn about ${name} any more on ${host}.` : `Warnings about ${name} are off. A computer with a choice of its own keeps it.`);
    return V.app.reload();
  });

  function serviceCatalogue(discovery, h, services = []) {
    const installed = h?.observations?.inventory?.result?.certificates || [];
    const states = { present: 'Installed · certificate not read', unavailable: 'Could not read', partial: 'Partly read', truncated: 'More entries than shown' };
    const own = h?.selfRenewing || [];
    const named = (discovery?.services || []).filter((s) => s.state !== 'absent');
    // What an earlier inspection found stays until one proves that it is gone.
    const rows = [...named, ...own.filter((x) => !named.some((s) => s.service === x.service))].flatMap((s) => {
      const self = own.find((x) => x.service === s.service);
      if (self) return [{ at: Date.parse(self.last?.notAfter) || Infinity, cells: selfRenewingRow(h, self) }, ...rowsOf({ ...s, uses: (s.uses || []).filter((u) => u.place === REPLACED) }, true)];
      return rowsOf(s);
    }).sort((a, b) => a.at - b.at);
    function rowsOf(s, rest) {
      const service = html`${catalogueLabel(s.service)}${states[s.state] && html`<small>${states[s.state]}</small>`}`;
      const words = catalogue[s.service]?.[1] || 'Detected only.';
      const renews = (u) => s.service === 'exchange' ? u.fingerprint && mailReason(h) || words : s.service !== 'nps' ? words : policyReason(h, u) || 'Renews when this policy is a place in VERNIMP.';
      const setup = (u) => V.model.CATALOGUE_KINDS.includes(s.service) && u.fingerprint && serviceActions(h, { ...u, provider: s.service }, services);
      if (!s.uses?.length) return rest ? [] : [{ at: Infinity, cells: [service, html`<span class="muted">No location reported</span>`, html`<span class="muted">Unknown</span>`, html`<span class="muted">Not reported</span>`, words] }];
      return s.uses.map((u) => {
        const renewal = renews(u);
        const replaced = u.place === REPLACED && NOT_USED;
        return { at: Date.parse(u.not_after) || Infinity, cells: [service, html`<span class="break">${u.policy ? usePlace(u) : usePlace(u).replace(/(:\d+):$/, '$1')}</span>`,
          u.fingerprint ? ui.leafIdentity(u.fingerprint, [], null, h) : u.names ? html`<span class="break">${connectorNames(u)}</span>` : s.service === 'exchange' && exchangeNotes[u.note || ''] || catalogueNotes[u.note] || 'No certificate identified',
          u.not_after ? html`${when(u.not_after)}${!replaced && expiryNote(h, u.fingerprint, u.not_after)}` : html`<span class="muted">Not reported</span>`, html`${replaced ? replaced : setup(u) ? html`<p>${renewal}</p>${setup(u)}` : renewal}${u.fingerprint && !replaced && !installed.some((c) => sameFingerprint(c.fingerprint, u.fingerprint)) && certificateWatch(h, u.fingerprint, catalogueLabel(s.service), [s.service])}`] };
      });
    }
    return html`<h3>Other services with certificates</h3>
      ${!discovery?.services && html`<p>The last inspection did not report them. Windows agent 1.1.40 or later also looks for SQL Server, NPS, Web Application Proxy, FTP and other services. Update the agent, then choose Inspect now.</p>`}
      ${rows.length ? html`<p>Read from the local configuration, soonest expiry first. Only a live check shows what a service presents.</p>
        ${table(['Service', 'Location', 'Certificate', fit('Expires'), 'Renewal'], rows.map((r) => r.cells), 'Other services with certificates')}`
        : discovery?.services && html`<p>The agent found none of the other services it knows.</p>`}`;
  }
  const roleKeys = ['adfs', 'exchange', 'http_sys_app', 'iis', 'ldaps', 'nps', 'rdgw', 'rdp_listener', 'rds_role', 'reporting_services', 'sql_server', 'sql_server_restart', 'sstp', 'wap', 'winrm_https', 'wmsvc'];
  // A restart is allowed separately from the change of the certificate. What it does to users is said where it is chosen.
  const restartNotes = { sql_server_restart: 'Lets the agent restart the instance after it changed the certificate. Every connection to its databases ends.' };
  // What a role reaches beyond this computer.
  const roleNotes = { ...restartNotes, adfs: 'Lets the agent on the primary server change the certificate on every server of the farm. The settings of each place name them.',
    nps: 'Lets the agent change the certificate of network policies. Windows can only export and import the whole configuration for that, with the shared secrets of the RADIUS clients. The agent keeps the export where only SYSTEM can read it and deletes it at once.',
    exchange: 'Lets the agent change the certificate of the connectors, IMAP and POP, give Exchange read access to its key and hide the old one. It does not change the settings of Exchange.' };
  // The agent has to know a role before it can be allowed. Older agents do not know these.
  const roleVersions = { adfs: '1.1.43', exchange: '1.1.48', nps: '1.1.46', wap: '1.1.41', http_sys_app: '1.1.40', reporting_services: '1.1.41', sql_server: '1.1.41', sql_server_restart: '1.1.41', wmsvc: '1.1.41' };
  // The settings on the computer never allow these. The agent refuses them without a choice made here.
  const consoleOnly = roleKeys.filter((k) => roleVersions[k] && k !== 'http_sys_app' && !restartNotes[k]);
  const newServices = (h) => ['1.1.41', '1.1.43', '1.1.46', '1.1.48'].map((version) => {
    const names = consoleOnly.filter((k) => roleVersions[k] === version && !knowsRole(h, k)).map((k) => providerLabels[k]).join(', ');
    return names && ` Windows agent ${version} or later is needed for: ${names}.`;
  }).join('');
  const knowsRole = (h, k) => !roleVersions[k] || (/^\d+\.\d+\.\d+$/.test(h.windows_payload_version || '') &&
    h.windows_payload_version.localeCompare(roleVersions[k], 'en', { numeric: true }) >= 0);
  V.windowsRoleName = (k) => providerLabels[k];
  const roleNames = (value) => roleKeys.filter((k) => value?.split('+').includes(k)).map((k) => providerLabels[k]).join(', ') || 'None';
  const destinationLabels = (p) => ({
    inherit: `Use ${p.groupId ? 'group default · ' + p.groupName : 'system default'} (${(p.groupChoice || p.default) === 'host' ? 'suggestions allowed' : 'console administrator chooses'})`,
    admin: 'Console administrator chooses',
    host: 'Local Windows administrator can suggest a destination',
  });
  function destinationPolicy(h) {
    const p = h.destinationPolicy;
    if (!p || h.linux || h.state !== 'active' || !may('manage') || api.isSample()) return '';
    const labels = destinationLabels(p);
    const effective = p.choice === 'inherit' ? p.groupChoice || p.default : p.choice;
    const state = p.locked ? 'Paused' : effective === 'host' ? 'Tray suggestions allowed' : labels.admin;
    return html`<details class="destination" id="host-request-policy">
      <summary>Certificate requests · ${state}</summary>
      ${p.groupId && html`<p>Windows computer group · <strong>${p.groupName}</strong>. ${p.choice === 'inherit' ? 'This computer follows the group.' : 'The setting of this computer takes precedence.'}</p>`}
      <p>Use the current Windows service and tray for suggestions. Scheduled tasks cannot offer this choice. If a service is missing, choose Inspect now. A console administrator still reviews each request and authorizes delivery separately.</p>
      ${p.locked ? html`<p>Certificate requests are off. Saved setting · ${labels[p.choice]}</p>`
        : html`<fieldset><legend>Destination for new requests on ${h.hostname}</legend>
          ${Object.entries(labels).map(([value, label]) => html`<label class="check">
            <input type="radio" name="request-destination-policy" value="${value}" ${value === p.choice && html`checked`} /><span>${label}</span>
          </label>`)}
          ${button('Review setting…', { action: 'host-destination-policy', data: { id: h.id } })}
        </fieldset>`}
      <p><a href="#settings/users">Manage Windows computer groups and system settings</a></p>
    </details>`;
  }

  V.actions.register('host-destination-policy', (el) => {
    const h = getHost(el.dataset.id);
    const p = h?.destinationPolicy;
    if (!p || p.locked || h.linux || h.state !== 'active' || !may('manage') || api.isSample()) return;
    const choice = el.closest('fieldset').querySelector('input[name="request-destination-policy"]:checked')?.value;
    if (!['inherit', 'admin', 'host'].includes(choice)) return;
    if (choice === p.choice) return toast('This setting is already saved.');
    const labels = destinationLabels(p);
    const policy = { feature: 'hostDestination', hostId: h.id, choice, revision: p.revision };
    return V.confirm.dialog({
      heading: `Change certificate requests on ${h.hostname}?`,
      body: html`<p>Current setting · ${labels[p.choice]}</p><p>New setting · <strong>${labels[choice]}</strong></p>
        <p>Applies to new requests. Pending requests, service roles and delivery permissions stay the same.</p>`,
      confirm: 'Save setting',
      change: { action: 'access.configure', policy },
      send: (proof) => api.call('changeAccessPolicy', { body: { ...policy, ...proof } }),
      done() {
        toast('Setting saved. Compatible agents receive it at the next check-in.');
        V.app.reload();
      },
    });
  });

  // The host detail has already loaded each visible consumer with its saved bindings.
  function roleImpact(before, after, services) {
    const removed = roleKeys.filter((k) => before?.split('+').includes(k) && !after.split('+').includes(k));
    if (!removed.length) return '';
    const affected = [];
    for (const c of services || []) for (const b of c.bindings || []) {
      const needs = [b.kind];
      if ((b.kind === 'sstp' && b.params?.['option.sstp_owner'] === 'IIS wildcard') ||
          (b.kind === 'rds_role' && b.params?.role === 'RDWebAccess')) needs.push('iis');
      if (b.kind === 'rds_role' && b.params?.role === 'RDRedirector') needs.push('rdp_listener');
      const lost = removed.filter((k) => needs.includes(k));
      if (lost.length) affected.push(html`<li class="break"><strong>${c.name}</strong> · ${b.label}
        <small>${b.certificateName} · Requires ${roleNames(lost.join('+'))}</small></li>`);
    }
    return html`<div class="notice"><strong>Removing ${roleNames(removed.join('+'))}</strong>
      ${affected.length ? html`<p>These places need the roles you are removing. Later deliveries and rollbacks can stop here.</p>
        <ul class="spaced-list">${affected}</ul>` : html`<p>No place that you can see needs these roles.</p>`}
      <p>Installed certificates stay in place. Check for changes made since you opened this page.</p></div>`;
  }

  function windowsRoles(h) {
    if (h.linux || !h.agent_version || h.state !== 'active') return '';
    const report = h.windows_role_report;
    const saved = h.windows_roles;
    const pending = report && report !== 'blocked' && saved && report !== 'managed:' + saved;
    const current = report?.split(':')[1];
    const selected = (saved || current || '-').split('+');
    // A saved service can always be kept or removed, also if the agent cannot take a new one or does not know it.
    const offered = roleKeys.filter((k) => (current && knowsRole(h, k)) || (saved && selected.includes(k)));
    return panel('Windows service roles', html`
      ${!report ? html`<p>Roles not reported. Use the Windows agent service of version 1.1.35 or later. A scheduled task cannot receive role changes.</p>`
        : report === 'blocked' ? html`<p class="notice">Delivery to Windows services is stopped on this computer. To allow it again, a local administrator runs <code>VERNIMP-Setup.exe</code> there.</p>`
        : html`<p>${report.startsWith('local:') ? 'Local settings' : 'Agent confirmed'} · <strong>${roleNames(current)}</strong></p>`}
      ${!current && saved && html`<p>Saved in the console · <strong>${roleNames(saved)}</strong>. This selection applies again when the agent can accept it.</p>`}
      ${pending && html`<p class="notice" role="status">Saved in the console · ${roleNames(saved)}. Waiting for the agent to confirm.</p>`}
      ${h.mode !== 'deliver' ? html`<p>Inspect only is on. Allow delivery before changing service roles.</p>`
        : may('manage') && offered.length > 0 && !api.isSample() && html`<details class="destination" id="host-service-roles">
          <summary>Edit service roles</summary>
          <fieldset><legend>Allow certificate changes on ${h.hostname}</legend>
          ${offered.map((k) => html`<label class="${restartNotes[k] ? 'check dependent' : 'check'}"><input type="checkbox" name="service-role" value="${k}" ${selected.includes(k) && html`checked`} /><span>${providerLabels[k]}${roleNotes[k] && html`<small>${roleNotes[k]}</small>`}</span></label>`)}
          ${!current ? html`<p>You can only remove services until the agent can accept a new selection.</p>` : html`<p>A shared SSTP certificate and RD Web Access also need IIS. RD Redirector also needs RDP listener.${!knowsRole(h, 'http_sys_app') && ' HTTP.sys applications need Windows agent 1.1.40 or later.'}${newServices(h)}</p>
          ${knowsRole(h, 'sql_server') && html`<p>Only this selection can allow ${consoleOnly.filter((k) => knowsRole(h, k)).map((k) => providerLabels[k]).join(', ')}. The local settings of the computer never do.</p>`}`}
          <p>Uncheck a service to stop future changes. Installed certificates stay in place. Store-only delivery is separate.</p>
          ${button('Review changes…', { action: 'review-host-roles', data: { id: h.id } })}
          </fieldset></details>`}`, { id: 'windows-service-roles' });
  }

  V.actions.register('review-host-roles', (el) => {
    const h = getHost(el.dataset.id);
    const now = !!h?.windows_role_report?.includes(':');
    if (!may('manage') || h?.mode !== 'deliver' || (!now && !h.windows_roles) || h.linux) return;
    const selected = [...el.closest('fieldset').querySelectorAll('input[name="service-role"]:checked')].map((e) => e.value);
    const roles = roleKeys.filter((k) => selected.includes(k) && (!restartNotes[k] || selected.includes(k.replace(/_restart$/, '')))).join('+') || '-';
    const previous = h.windows_roles || '';
    if (roles === previous) return toast('The selected roles are already saved.');
    const report = h.windows_role_report || '';
    const named = { type: 'worker_host', id: h.id };
    V.approvals.perform({
      heading: `Change service roles on ${h.hostname}`, confirm: 'Save roles', hasKey: false, noDefault: true,
      subjects: [{ ...named, name: h.hostname, environment: h.environment }], confirmObject: named,
      question: { action: 'enable_worker_delivery', workerHostId: h.id, windowsRoles: roles },
      body: html`<p>Current selection · ${roleNames(previous || report.split(':')[1])}</p>
        <p>Allow changes to <strong>${roleNames(roles)}</strong></p>
        ${!previous && report.startsWith('local:') && html`<p class="notice">Older agents did not distinguish a local refusal from permission that was never set. Confirm that this computer should accept the selected roles. A local block set of version 1.1.35 or later still takes priority.</p>`}
        ${roleImpact(previous || report.split(':')[1], roles, V.current.data.services)}
        <p>${now ? 'The console will control these service roles. A previously approved delivery may use them on the next check-in.'
          : roles === '-' ? 'No service role comes back when the agent can accept the selection again.'
          : 'The remaining services apply again when the agent can accept the selection.'} This does not approve any new delivery.</p>`,
      request: () => ['setHostRoles', { params: { id: h.id }, body: { roles, previous, report } }],
      done: !now ? 'Roles saved. Installed certificates stay in place.' : 'Roles saved. Refresh this computer after the next agent check-in to confirm.', after: () => V.app.reload(),
    });
  });

  function usageReport(discovery, h, services = []) {
    if (!discovery) return html`<p>Service discovery was not reported. Check the Windows agent version and run Inspect now. A certificate without a reported use can still be in use.</p>${h?.selfRenewing?.length > 0 && serviceCatalogue(null, h, services)}`;
    const coverage = Object.entries(discovery.coverage);
    const scope = {
      exchange: 'Local IIS settings plus service assignments from the Exchange snapshot. SMTP connector matches there are candidates. What the mail ports present is under Other services with certificates.',
      adfs: 'One place for the AD FS farm renews the TLS certificate of every server. Set it up on the primary one. Listed are the local TLS settings and public service, token signing and decryption certificates, including rollover identities.',
      ldaps: 'NTDS candidates and local listener observations are separate. A server-side probe is still required.',
      tomcat: 'Local snapshot of configured connectors. Refresh the snapshot after any change. An alias candidate may never be served.',
      rds_role: 'Role assignments from the local broker snapshot. Check other deployments separately.',
    };
    const incomplete = coverage.filter(([,state]) => !['read', 'absent'].includes(state));
    const uses = localUses(discovery).sort((a, b) => a.provider.localeCompare(b.provider) || a.place.localeCompare(b.place));
    const stateWords = { absent: 'Not installed', unavailable: 'Could not read', partial: 'Partly read', truncated: 'Result limit reached', unsupported: 'Not supported' };
    const stateText = (k, v) => v === 'read' ? ((discovery.uses || []).some((u) => u.provider === k) || k === 'personal_store' ? 'Read' : 'Read · no references') : stateWords[v] || v;
    const noUses = h?.linux
      ? discovery.coverage.tomcat === 'read' ? 'No certificate references in the Tomcat snapshot.' : 'The Tomcat snapshot is unavailable or incomplete.'
      : 'No service references reported.';
    return html`<h3>${h?.linux ? 'Tomcat snapshot' : 'Certificate use on this computer'}</h3>
      <p>Only a separate server probe verifies the endpoint. A missing reference does not prove that a certificate is unused.</p>
      ${incomplete.length > 0 && html`<p class="notice">Incomplete inspection · ${incomplete.map(([k, v]) => `${providerLabels[k] || k} (${v})`).join(', ')}</p>`}
      <details><summary>Inspection coverage</summary>
        ${table(['Source', 'Result', 'Scope'], coverage.map(([k, v]) => [providerLabels[k] || k, stateText(k, v), scope[k] || 'Local configuration']), 'Inspection coverage')}</details>
      ${uses.length ? table(['Service', 'Location or observation', 'Certificate', 'Actions'], uses.map((u) => [
        providerLabels[u.provider] || u.provider, html`<span class="break">${String(u.place).replace(/(:\d+):$/, '$1')}</span>${siteNote(discovery, u) && html`<small>${siteNote(discovery, u)}</small>`}${u.shared && html`<small>Shared registration</small>`}`,
        u.fingerprint ? ui.leafIdentity(u.fingerprint, [], null, h) : 'No leaf identified',
        serviceActions(h, u, services),
      ]), 'Discovered service settings') : html`<p>${noUses}</p>`}
      ${!h?.linux && serviceCatalogue(discovery, h, services)}`;
  }

  // ---- Linux services -------------------------------------------------------------------------
  // The agent reads which certificate files the services on a host use. The
  // report grants nothing: paths and units are allowed on the host only.
  const linuxReasons = {
    variable: 'a value uses a variable', include_missing: 'an included file is missing', file_unreadable: 'a configuration file cannot be read',
    syntax: 'a file has an unexpected syntax', limit: 'a size, count or time limit was reached', relative_path: 'a relative path has no known directory',
    included_command: 'part of the configuration comes from a command', other_format: 'TLS can also be set in a file of another format',
    config_not_found: 'the service runs, but its configuration was not found', key_unmatched: 'the private key of a certificate is not clear',
    home_directory: 'the agent has no access to home directories', external_source: 'a certificate comes from another source',
    path_characters: 'a path contains characters that cannot be shown',
  };
  const linuxBlockers = {
    path_not_allowed: 'The directory is not allowed on this computer.', unit_not_allowed: 'The service is not allowed on this computer.',
    owner_not_allowed: 'The owner of the files is not allowed for this directory.',
    shared_directory: 'The directory is reserved. Move the files to a directory for this service.',
    symbolic_link: 'The path contains a symbolic link. Set the path of the file itself in the service configuration.',
    directory_access: 'The directory or file must belong to root, without write access for others.',
    path_characters: 'The path contains characters that a delivery refuses.',
    file_extension: 'The file name needs the extension .pem, .crt, .cer, .cert or .key, or .p12 or .pfx for PKCS#12.',
    java_keystore: 'The agent does not write JKS keystores. Convert it to PKCS#12.', nss_database: 'The certificate is in an NSS database, which the agent neither reads nor changes. Monitor the LDAPS port to see which certificate it uses and to get expiry warnings.',
    key_unknown: 'The configuration does not name a private key file.', key_order: 'This service needs the key before the certificate in the same file. Use separate files.',
    acme_client: 'An ACME client on this computer manages these files. The service needs other paths first.',
    unit_missing: 'No single systemd unit was found for this service.', separate_adapter: 'Add this system under Systems with its own type.',
    own_ca: 'The service renews this certificate from its own CA.', container: 'Containers use this file. The agent does not restart containers here.',
    container_name: 'The name of this container does not fit a grant.', container_managed: 'Swarm or Kubernetes manages this container and replaces it. Deliver the certificate there.',
    container_stopped: 'This container does not run, and a delivery does not start it.', container_changed: 'Another container has this name now. Check it, then allow it again on the computer.',
    container_copy: 'Harbor writes this file itself. Use the certificate that harbor.yml names.',
    container_stop_timeout: 'This container has a stop timeout above 15 seconds. The agent cannot wait that long.',
    unit_not_supported: 'The agent has no verified test and activation for this unit.',
    no_live_check: 'VERNIMP cannot check this certificate over the network, so it cannot confirm a delivery that restarts the service. To install only the files, choose “Linux PEM certificate and key files” for the place, then restart the service yourself.',
    no_unit_reload: 'This service needs a command other than systemd to load a certificate.', unresolved: 'The path of the certificate is not known.',
  };
  // Zabbix has a live check, but not every setup presents the certificate.
  const linuxByHand = ' To install only the files, choose “Linux PEM certificate and key files” for the place, then restart the service yourself.';
  const zabbixAgentNote = 'With its current settings, the agent does not present this certificate on its port. A live check needs an address in Server and cert in TLSAccept.' + linuxByHand;
  const linuxCheckNotes = {
    'zabbix-server': 'VERNIMP cannot check this server. It is part of a high-availability cluster, where only the active node answers, or it has no trappers.' + linuxByHand,
    'zabbix-proxy': 'This proxy has no trappers, so VERNIMP cannot check its certificate.' + linuxByHand,
    'zabbix-agent': zabbixAgentNote, 'zabbix-agent2': zabbixAgentNote,
  };
  // strongSwan finds the key by its content, so no setting can name it.
  const swanKeyNote = 'strongSwan finds the private key by its content, and the agent does not open keys. It names a key only if there is exactly one key file without a password and one certificate. Otherwise, enter the path of the key in the settings of the place yourself.';
  // What a restart does to the users. The host administrator has to name it in the command.
  const linuxInterrupts = { openvpn: 'ends the connections of all users', freeradius: 'stops sign-ins to the network for a moment' };
  const linuxUncheckedNotes = {
    strongswan: ' Existing tunnels keep running with the previous certificate until they authenticate again. The reload also succeeds if strongSwan cannot use the certificate or key.',
    freeradius: ' Devices check the issuer and the name of this certificate when they sign in. If they do not trust the new one, they lose access to the network.',
  };
  const linuxFileStates = {
    missing: 'The file does not exist', unreadable: 'The file cannot be read', password_required: 'The file needs a password', unsupported: 'The format is not supported',
    no_certificate: 'The file contains no certificate', issuer_first: 'The first certificate in the file is an issuer', unresolved: 'The path is not known',
  };
  const linuxStates = { running: 'Running', stopped: 'Stopped', absent: 'No unit loaded', unknown: 'State unknown' };
  const linuxProtocols = { smtp_starttls: 'SMTP STARTTLS', postgresql_starttls: 'PostgreSQL', ftp_starttls: 'FTP with TLS', zabbix_tls: 'Zabbix TLS' };
  const linuxServicesOf = (h) => {
    const report = h?.linux && h.observations?.inventory?.result?.linux_services;
    return report && Array.isArray(report.services) ? report : null;
  };
  const linuxUses = (h, fp) => (linuxServicesOf(h)?.services || []).flatMap((s) => (s.uses || [])
    .filter((u) => sameFingerprint(u.fingerprint, fp)).map((u) => ({ s, u })));
  // Shown only for a path that needs no quoting in a shell.
  const plainPath = (s) => /^\/[a-zA-Z0-9._/-]{1,252}$/.test(s || '');
  // These go away when the service reads its files from a directory of its own.
  const linuxMoves = ['symbolic_link', 'acme_client', 'shared_directory', 'directory_access', 'path_characters', 'file_extension', 'java_keystore'];
  const needsHostSteps = (u) => !!u.certificate && !!u.blockers?.some((b) => linuxMoves.includes(b));
  // Harbor always needs a person, also when its files stay where they are.
  const hasHostSteps = (s, u) => needsHostSteps(u) || s.id === 'harbor' && !!u.certificate;
  const linuxBlocker = (s, b) => (b === 'no_live_check' && linuxCheckNotes[s.id]) || (b === 'key_unknown' && s.id === 'strongswan' && swanKeyNote) || (b === 'container' && s.id === 'harbor'
    && 'Harbor copies this certificate with its own script and must be restarted as a whole. VERNIMP can deliver the files. Then run the script on the computer.') || linuxBlockers[b] || b;
  const plainList = (items) => items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`;
  /** Whether the files of a directory are allowed already. The closest rule counts, as on the computer (ScopeDirectory). */
  function linuxDirectoryAllowed(scope, dir) {
    const [rule] = scope.paths.filter((p) => dir === p || dir.startsWith(p + '/')).sort((a, b) => b.length - a.length);
    return !!rule && (rule === dir || !scope.direct_paths?.includes(rule));
  }
  const LINUX_STATUS = 'sudo vernimp-agent status';
  /**
   * What an administrator does on the computer for one place.
   *  commands  allow what is not allowed yet. "allow" replaces a rule with its owners and subdirectories without a word,
   *            so nothing that is allowed already ever gets one.
   *  wide      how far these commands reach
   *  review    what does not fit about a permission that is there already. LINUX_STATUS only shows it.
   *  reported  the agent reports the change, so a page can wait for it
   *  silent    a change that the agent does not report
   */
  function linuxAccess(h, s, u) {
    const commands = [], directories = [], held = [], scope = h.linux, blocked = (b) => !!u.blockers?.includes(b);
    const none = { commands, wide: '', review: '', reported: false, silent: false };
    // The steps for the host already contain the commands, in their order.
    if (s.check === 'unsupported' || blocked('no_live_check') || needsHostSteps(u)) return none;
    const owners = { uids: new Set(), gids: new Set() };
    // Every distinct owner, because the agent refuses any other one.
    const ids = (set) => [...set].sort((a, b) => a - b).join(',');
    if (blocked('path_not_allowed') || blocked('owner_not_allowed')) {
      const dirs = new Map();
      for (const [name, file] of [[u.certificate, u.certificate_file], [u.key, u.key_file], [u.chain, null]]) {
        if (!plainPath(name)) continue;
        const dir = name.slice(0, name.lastIndexOf('/')) || '/';
        if (!dirs.has(dir)) dirs.set(dir, { uids: new Set([0]), gids: new Set([0]) });
        for (const [all, id] of [['uids', file?.uid], ['gids', file?.gid]]) {
          dirs.get(dir)[all].add(Number(id) || 0);
          if (file) owners[all].add(Number(id) || 0);
        }
      }
      for (const [dir, { uids, gids }] of dirs) {
        if (linuxDirectoryAllowed(scope, dir)) { held.push(dir); continue; }
        directories.push(dir);
        commands.push(`sudo vernimp-agent allow --path ${dir}${ids(uids) !== '0' || ids(gids) !== '0' ? ` --uids ${ids(uids)} --gids ${ids(gids)}` : ''}`);
      }
      // A directory that is allowed already is no question as long as another one is missing.
      if (directories.length && !blocked('owner_not_allowed')) held.length = 0;
    }
    let renewed = false;
    if (u.container) {
      const docker = /^vernimp-container@([a-zA-Z0-9][a-zA-Z0-9_.-]{0,82})\.service$/.exec(u.unit || '');
      const allow = docker ? `--container ${docker[1]}` : /^[a-zA-Z0-9][a-zA-Z0-9:_.-]*\.service$/.test(u.unit || '') && `--quadlet ${u.unit}`;
      renewed = !!allow && blocked('container_changed');
      if (renewed) commands.push('sudo vernimp-agent allow ' + allow);
      else if (allow && blocked('unit_not_allowed')) {
        if (scope.units?.includes(u.unit)) held.push(u.unit);
        else commands.push('sudo vernimp-agent allow ' + allow);
      }
    } else if (blocked('unit_not_allowed') && /^[a-z0-9_-]+$/.test(s.id) && /^[a-zA-Z0-9:_.@-]+\.service$/.test(u.unit || s.unit || '')) {
      const unit = u.unit || s.unit;
      if (scope.units?.includes(unit)) held.push(unit);
      else commands.push(`sudo vernimp-agent allow --service ${s.id} --unit ${unit}${u.kind === 'pkcs12_unit' ? ' --profile pkcs12_unit' : ''}${linuxInterrupts[s.id] ? ' --action restart' : ''}`);
    }
    return { commands, reported: commands.length > (renewed ? 1 : 0), silent: held.length > 0 || renewed,
      wide: directories.length > 1 ? `The whole directories ${plainList(directories)} are then allowed, not only these files.` : directories.length ? `The whole directory ${directories[0]} is then allowed, not only this file.` : '',
      review: !held.length ? '' : `${plainList(held)} ${held.length > 1 ? 'are' : 'is'} already allowed, but not for ${blocked('owner_not_allowed') && owners.uids.size ? `every owner of these files (UID ${ids(owners.uids).replaceAll(',', ', ')}; GID ${ids(owners.gids).replaceAll(',', ', ')})` : 'this use'}. A new permission replaces the present one, so look at that first:` };
  }
  /** The steps for the computer administrator. The server fills them in from the latest inspection. */
  function hostStepsView(plan) {
    const commands = [];
    const command = (text) => {
      commands.push(text);
      return html`<div class="host-command"><pre class="update-command">${text}</pre>${button('Copy', { data: { copy: commands.length - 1 } })}</div>`;
    };
    const line = (l) => [
      html`<span class="break">${l.file || 'Unit'}</span>${l.line > 0 ? html`<small>Line ${l.line}</small>` : l.file?.startsWith('/') && html`<small>The search above shows the line</small>`}`,
      html`<code class="break">${l.current}</code>`,
      html`<code class="break">${l.new}</code>${l.written && html`<small>Whole setting: <code class="break">${l.written}</code></small>`}`,
    ];
    const step = (s) => html`<li><h3>${s.title}</h3><p>${s.text}</p>
      ${(s.commands || []).map((c) => html`${c.text && html`<p>${c.text}</p>`}${command(c.command)}`)}
      ${s.lines?.length > 0 && table(['File', 'Replace', 'With'], s.lines.map(line), 'Paths to replace')}
      ${s.undo && html`<details><summary>Undo this step</summary><p>${s.undo.text}</p>${(s.undo.commands || []).map(command)}</details>`}</li>`;
    const markup = html`<h2 id="modal-title">${plan.convert ? 'Convert the keystore of' : plan.directory || plan.unavailable ? 'Move the certificate files of' : 'Deliver the certificate files of'} ${plan.label}</h2>
      ${plan.unavailable ? html`<p class="notice">${plan.unavailable}</p><p>The file is <code class="break">${plan.certificate}</code>.</p>`
        : html`<p>A root administrator does these steps on the computer, in this order. VERNIMP does not run them. The service keeps its certificate until VERNIMP delivers a new one.</p>
      <dl class="definition">${plan.containers ? html`<div><dt>Restarted by a delivery</dt><dd class="break">${plan.containers}</dd></div>` : plan.unit && html`<div><dt>Service</dt><dd class="break">${plan.unit}</dd></div>`}
        <div><dt>Current file</dt><dd class="break">${plan.certificate}</dd></div>
        ${plan.directory && html`<div><dt>New directory</dt><dd class="break">${plan.directory}</dd></div>`}
        ${plan.not_after && html`<div><dt>Certificate expires</dt><dd>${dateTime(plan.not_after)}</dd></div>`}</dl>
      <ol class="host-steps">${plan.steps.map(step)}</ol>`}
      <div class="dialog-footer"><button type="button" id="host-steps-close">Close</button></div>`;
    return { markup, commands };
  }

  V.actions.register('linux-host-steps', async (el) => {
    if (!may('read') || api.isSample()) return;
    const { id, service, certificate, key = '', chain = '', unit = '' } = el.dataset;
    const root = openModal(html`<h2 id="modal-title">Steps for the computer</h2><p role="status">Loading the steps…</p>`, { wide: true });
    const dialog = root.closest('dialog');
    const heading = $('#modal-title', root);
    let view;
    try {
      const host = await api.call('hostServiceSteps', { params: { id } });
      const plan = (host.serviceSteps || []).find((p) => p.service === service && p.certificate === certificate && (p.key || '') === key && (p.chain || '') === chain && (!unit || p.unit === unit));
      view = plan ? hostStepsView(plan) : { commands: [], markup: html`<h2 id="modal-title">Steps for the computer</h2>
        <p class="notice">The latest inspection no longer lists this certificate. Close this and reload the computer.</p>
        <div class="dialog-footer"><button type="button" id="host-steps-close">Close</button></div>` };
    } catch (error) {
      view = { commands: [], markup: html`<h2 id="modal-title">Steps for the computer</h2><p class="notice">The steps could not be loaded. ${error.message}</p>
        <div class="dialog-footer"><button type="button" id="host-steps-close">Close</button></div>` };
    }
    // Another dialog can have opened while the request ran.
    if (!dialog?.open || $('#modal-title', root) !== heading) return;
    put(root, view.markup);
    $('#host-steps-close', root).onclick = closeModal;
    root.querySelectorAll('[data-copy]').forEach((copy) => {
      copy.onclick = async () => {
        try { await navigator.clipboard.writeText(view.commands[Number(copy.dataset.copy)]); toast('Command copied.'); }
        catch { toast('Could not copy. Select the command and copy it.'); }
      };
    });
  });

  // Several containers can read one file. A delivery restarts only its own.
  function containerActivation(s, u) {
    const others = [...new Set((s.uses || []).filter((x) => x.container && x.unit !== u.unit && x.certificate === u.certificate).map((x) => x.container))];
    return `A delivery restarts the container ${u.container}. It is unavailable for a short time.` +
      (others.length ? ` ${others.join(', ')} ${others.length > 1 ? 'read' : 'reads'} the same file and must be restarted by hand.` : '') +
      ' The agent cannot test this configuration first.';
  }
  /** Nothing confirms this delivery, so the text says what it does and what stays unknown. */
  function uncheckedActivation(s, u) {
    const unit = linuxUnit(s, u) || s.label;
    const others = [...new Set((s.uses || []).filter((x) => x.unit && x.unit !== u.unit && x.certificate === u.certificate).map((x) => x.unit))];
    const byHand = others.length ? ` ${others.join(', ')} ${others.length > 1 ? 'read' : 'reads'} the same file and must be ${s.action}ed by hand.` : '';
    if (s.id === 'mysql') return `A delivery loads the new files into ${unit} while it runs. Existing connections stay. The agent checks on the computer that the server presents the new certificate.` + byHand;
    return (s.action === 'reload' ? `A delivery reloads ${unit}.` : `A delivery restarts ${unit}, which ${linuxInterrupts[s.id] || 'interrupts its connections'}.`) + byHand +
      (linuxUncheckedNotes[s.id] || '') +
      (s.config_test ? '' : ' The agent cannot test this configuration first.') +
      (s.action === 'reload' ? '' : ' If the service does not keep running for 8 seconds after that, the agent restores the previous files. If systemd gives no clear answer, the agent changes nothing more on this computer until you check it.') +
      ' VERNIMP cannot see over the network which certificate this service uses, so a delivery is never verified.' +
      ' To install only the files, choose “Linux PEM certificate and key files” for the place.';
  }
  /** What the agent does if a database does not take the files, and what a person can do then. */
  const databaseHelp = (s) => s.id === 'mysql' && html`<details><summary>How a delivery ends</summary>
    <p>VERNIMP does not check this service over the network, so a delivery is never verified from there. To install only the files, choose “Linux PEM certificate and key files” for the place.</p>
    <p>If the database rejects the first reload, the agent checks which certificate it presents. If a restart already loaded the new certificate, the new files stay in place. Otherwise the agent restores the previous files. It sends no second reload after this rejection.</p>
    <p>If the reply is lost, the new files stay in place. The agent checks again and retries if needed. If retries end, check the agent’s journal on the computer.</p><div><code class="break">sudo journalctl -u vernimp-agent.service -n 20</code></div></details>`;
  const linuxActivation = (s, u) => u.container ? containerActivation(s, u) : s.check === 'none' ? uncheckedActivation(s, u) : !s.action ? '' : (s.id === 'gitlab' ? 'A delivery reloads the nginx of GitLab. The other parts of GitLab keep running. If GitLab renews this certificate through its own Let\u2019s Encrypt integration, turn that off first.'
    : s.action === 'reload' ? `A delivery reloads ${s.unit || s.label}.`
    : `A delivery restarts ${s.unit || s.label}, which interrupts its connections.`) +
    (s.config_test ? '' : ' The agent cannot test this configuration first.');
  const linuxCheckGap = linuxBlockers.no_live_check;

  // Docker itself is the unit of the row. A binding names the container.
  // OpenVPN has a unit for each configuration file.
  // Without a unit of its own, a file has none. The unit of the service is that of another file.
  const linuxNoUnit = (u) => !!u.blockers?.includes('unit_missing');
  const linuxUnit = (s, u) => (u.container || linuxNoUnit(u) ? u.unit : u.unit || s.unit) || '';

  /**
   * The binding a consumer would use for one place in a service configuration.
   * params names the place. fill holds the other file settings of the form.
   */
  function linuxSuggestion(s, u) {
    const params = { unit: linuxUnit(s, u) };
    const fill = {};
    const settings = (role, file, standard) => {
      if (!file) return;
      if (file.uid) fill[role + '_uid'] = String(file.uid);
      if (file.gid) fill[role + '_gid'] = String(file.gid);
      // Private files accept 0600 or 0640. Keep group read on a database
      // key even when the previous owner had read-only access.
      if (s.id === 'mysql' && standard === '0600' && /^0[0-7][4-7][0-7]$/.test(file.mode)) {
        fill[role + '_mode'] = '0640';
        return;
      }
      // A mode the agent refuses is left out, so that the default applies.
      if (file.mode !== standard && (standard === '0644' ? /^06[04][04]$/ : /^06[04]0$/).test(file.mode)) fill[role + '_mode'] = file.mode;
    };
    const role = u.kind === 'pkcs12_unit' ? 'pkcs12' : u.layout === 'combined' ? 'combined'
      : u.chain && u.chain !== u.certificate ? 'certificate' : 'fullchain';
    const separate = role === 'certificate' || role === 'fullchain';
    params[role + '_path'] = u.certificate;
    settings(role, u.certificate_file, separate ? '0644' : '0600');
    if (role === 'certificate') fill.chain_path = u.chain;
    if (separate) {
      fill.key_path = u.key;
      settings('key', u.key_file, '0600');
    }
    const protocol = Object.hasOwn(linuxProtocols, s.check) && linuxProtocols[s.check];
    const smtp = s.check === 'smtp_starttls';
    let reason = '';
    if (s.check === 'none') reason = u.kind === 'unchecked_unit' ? '' : linuxCheckGap;
    else if (s.check !== 'tls' && (!protocol || u.kind !== 'generic_unit')) reason = linuxCheckGap;
    else if (smtp && (s.unit !== 'postfix.service' || role !== 'fullchain' || Object.keys(fill).some((k) => /_[ug]id$/.test(k))))
      reason = 'The live check for SMTP STARTTLS needs postfix.service with a separate full chain and key that belong to root.';
    else if (protocol) {
      // The SMTP check accepts only the default modes.
      if (smtp) for (const k of Object.keys(fill)) if (k !== 'key_path') delete fill[k];
      fill['option.probe_protocol'] = s.check;
    }
    return { params, fill, reason, port: smtp ? 25 : u.port || s.port, sni: u.names?.find((n) => hostNameOK(n)) || '',
      note: linuxActivation(s, u) + (protocol ? ` The live check uses ${protocol}.` : '') };
  }

  /** The names of a reported leaf in one line. The certificate table below shows the rest. */
  function leafNames(h, fp) {
    const d = reportedDetails(h.observations.inventory.result.certificates?.find((c) => sameFingerprint(c.fingerprint, fp)) || {});
    const names = d?.dns?.length ? d.dns : [d?.cn || d?.name].filter(Boolean);
    if (!names.length) return 'SHA-256 ' + partial(fp);
    return names.slice(0, 3).join(', ') + (names.length > 3 ? ` and ${names.length - 3} more` : '');
  }

  // The name in the configuration of the service, or the name of the host.
  const ldapsAddress = (h, u) => {
    const name = [...(u.names || []), h.hostname].find((n) => hostNameOK(n));
    return name && u.port ? `${name}:${u.port}` : '';
  };

  function linuxServicesReport(h) {
    const report = linuxServicesOf(h);
    const heading = html`<h3>Services with certificates</h3>`;
    if (!report) return html`${heading}<p>This inspection has no service list. Update the agent, then choose Inspect now.</p>`;
    if (report.status === 'off') return html`${heading}<p>Service inspection is off on this computer. To turn it on, run <code class="break">sudo vernimp-agent allow --service-inspection on</code> on the computer and inspect it again.</p>`;
    if (report.status === 'unavailable') return html`${heading}<p class="notice">The agent could not report its services. Run <code class="break">sudo vernimp-agent services</code> on the computer to see them.</p>`;
    const partly = (s) => s.reasons?.length > 0 && html`<small>Partly read · ${s.reasons.map((r) => linuxReasons[r] || r).join('; ')}</small>`;
    const service = (s, unit) => html`<strong>${s.label}</strong><small><span class="break">${unit || s.unit || 'No single unit'}</span> · ${linuxStates[s.state] || s.state}</small>`;
    const delivery = (s, u) => {
      if (u.blockers?.length) return u.blockers.map((b) => html`<div>${linuxBlocker(s, b)}</div>`);
      if (!u.kind) return 'Not available';
      return linuxSuggestion(s, u).reason || html`${chip('success', 'Allowed on this computer')}<small>${linuxActivation(s, u)}</small>${databaseHelp(s)}`;
    };
    const rows = report.services.flatMap((s) => (s.uses || []).map((u) => {
      const access = linuxAccess(h, s, u);
      return [
        html`${service(s, linuxNoUnit(u) ? 'No single unit' : !u.container && u.unit)}${u.container && html`<small class="break">Container ${u.container}</small>`}${partly(s)}`,
        html`${u.fingerprint ? html`<span class="break">${leafNames(h, u.fingerprint)}</span>` : linuxFileStates[u.state] || 'No certificate read'}
          ${u.certificate && html`<small><code class="break">${u.certificate}</code></small>`}
          ${u.config && html`<small class="break">Set in ${u.config}${u.line > 0 && `, line ${u.line}`}</small>`}`,
        html`${delivery(s, u)}
          ${(access.commands.length > 0 || access.review) && html`<details><summary>Commands for the computer</summary>${access.wide && html`<p>${access.wide}</p>`}${access.commands.map((c) => html`<div><code class="break">${c}</code></div>`)}${access.review && html`<p>${access.review}</p><div><code class="break">${LINUX_STATUS}</code></div>`}</details>`}
          ${hasHostSteps(s, u) && h.id && may('read') && !api.isSample() && html`<div class="actions">${button(html`Steps for the computer…<span class="visually-hidden"> for ${s.label}, ${u.certificate}</span>`,
            { action: 'linux-host-steps', data: { id: h.id, service: s.id, certificate: u.certificate, key: u.key || '', chain: u.chain || '', unit: !u.container && u.unit || '' } })}</div>`}`,
        u.blockers?.includes('nss_database') && may('manage') && !api.isSample() && ldapsAddress(h, u)
          ? button(html`Monitor expiry…<span class="visually-hidden"> of ${ldapsAddress(h, u)}</span>`, { action: 'monitor-add', data: { address: ldapsAddress(h, u), protocol: 'ldaps', name: `${s.label} ${u.unit || ''}`.trim() } }) :
        // A report at its size limit can name a file without listing its certificate.
        u.fingerprint && h.id && may('read') && !api.isSample() && h.observations.inventory.job_id &&
          h.observations.inventory.result.certificates?.some((c) => sameFingerprint(c.fingerprint, u.fingerprint))
          ? html`<a href="${may('manage') ? manageHref(h, linuxPlace(s, u)) : reviewHref(h, u.fingerprint)}">${may('manage') ? 'Manage with VERNIMP' : 'See dependencies'}<span class="visually-hidden"> for ${s.label}, ${u.certificate}</span></a>` : '',
      ];
    }));
    const without = report.services.filter((s) => !s.uses?.length);
    const pending = report.services.some((s) => s.uses?.some((u) => linuxAccess(h, s, u).commands.length));
    return html`${heading}
      <p>Read from the service configurations on this computer. Private keys are not part of the report.</p>
      ${report.status === 'partial' && html`<p class="notice">Some configurations were not read completely. The list can miss certificates.</p>`}
      ${report.status === 'truncated' && html`<p class="notice">A limit was reached, so the list is incomplete. Run <code class="break">sudo vernimp-agent services</code> on the computer to check there.</p>`}
      ${rows.length ? html`<div id="linux-services">${table(['Service', 'Certificate', 'Delivery', ''], rows, 'Services with certificates on this computer')}</div>`
        : html`<p>No service configuration with a certificate was found.</p>`}
      ${pending && html`<p>A root administrator runs the commands on the computer. They allow later deliveries and change no service. Then choose Inspect now again.</p>`}
      ${without.length > 0 && html`<details><summary>Services without a certificate · ${without.length}</summary>
        ${table(['Service', 'Result'], without.map((s) => [service(s), partly(s) || 'No certificate is configured.']), 'Services without a certificate')}</details>`}`;
  }

  // ---- words ----------------------------------------------------------------------------------
  const STATE = {
    pending: ['warning', 'Waiting for your review'],
    active: ['success', 'Active'],
    suspended: ['warning', 'Paused after restore'],
    revoked: ['neutral', 'Revoked'],
  };
  const reviewHref = (host, fp) => `#hosts/${encodeURIComponent(host.id)}/certificates/${fp.toLowerCase()}?inspection=${encodeURIComponent(host.observations.inventory.job_id)}`;
  /** The one way to a managed certificate: "Add a certificate" for this computer, at the place if it is known exactly. */
  const manageHref = (h, at) => h.connection_profile_id ? V.secure.href(h.connection_profile_id, { place: at && V.secureModel.placeLink(at.kind, at.params) })
    : '#secure/host/' + encodeURIComponent(h.id);
  const windowsPlace = (h, u) => {
    if (u.provider === 'nps' && policyReason(h, u) || u.provider === 'exchange' && mailReason(h)) return null;
    const found = !h.linux && roleKeys.includes(u.provider) && windowsSuggestion(u, h);
    return found ? { kind: u.provider, params: found.params } : null;
  };
  const linuxPlace = (s, u) => u.kind && u.certificate && linuxUnit(s, u) ? { kind: u.kind, params: linuxSuggestion(s, u).params } : null;
  function serviceActions(h, use, services) {
    // The website and what a snapshot names are not the mail services.
    if (use.provider === 'exchange' && !isMail({ place: use.label || use.place })) return '';
    if (['nps', 'exchange'].includes(use.provider) && !windowsPlace(h, use)) return '';
    const inventory = h?.observations?.inventory;
    if (h?.id && inventory?.job_id && may('manage') && !api.isSample() && /^[a-f0-9]{64}$/i.test(use.fingerprint) &&
        inventory.result?.certificates?.some(c => sameFingerprint(c.fingerprint, use.fingerprint)))
      return linkButton('Manage with VERNIMP', manageHref(h, windowsPlace(h, use)));
    if (h?.linux || !roleKeys.includes(use.provider) || !use.fingerprint || !h.connection_profile_id ||
        h.state !== 'active' || !may('manage') || api.isSample()) return '';
    const found = services.flatMap((c) => (c.bindings || []).filter((b) => b.kind === use.provider &&
      b.versions?.some((v) => sameFingerprint(v.fingerprint, use.fingerprint))).map((b) => ({ c, b })));
    // A shared leaf can occur on several listeners. A fingerprint alone
    // cannot tell which site a binding belongs to.
    const review = found.map(({ c, b }) => html`<a href="#consumers/${encodeURIComponent(c.id)}?binding=${encodeURIComponent(b.id)}">Review ${c.name} · ${b.label || b.kind}</a>`);
    // A reference is a proposal only. The binding editor validates the service,
    // the certificate and the target. It never trusts a free-form display name.
    const query = new URLSearchParams({ kind: use.provider, place: use.provider });
    const free = services.filter((c) => !V.model.consumerConflict(c, { kind: use.provider }));
    const options = free.length ? free.map((c) => linkButton(free.length === 1 ? 'Set up delivery…' : c.name, `#consumers/${encodeURIComponent(c.id)}/bind?${query}`))
      : [linkButton('Set up this computer', V.secure.href(h.connection_profile_id, { place: use.provider }))];
    if (review.length) return html`<div>${review}</div><details><summary>Set up another place…</summary>${options}</details>`;
    return options.length === 1 ? options[0] : html`<details><summary>Set up delivery…</summary>${options}</details>`;
  }

  const MODE = {
    inspect: ['neutral', 'Inspect only'],
    deliver: ['success', 'Delivers certificates'],
  };
  const MODE_SENTENCE = {
    inspect: 'For certificate work, VERNIMP only reads from this computer. It checks which certificates are installed and what each place serves.',
    deliver: 'VERNIMP delivers the certificates it has been approved to deliver to this computer, private keys included.',
  };
  // The server names the one thing to do something about first (h.trouble). In these cases a person has to decide.
  const reinstatable = (h) => ['copied', 'restore', 'reinstate'].includes(h.trouble);
  /** Its agent can ask for work: confirmed, not paused, and with an identity that has not ended. */
  const connects = (h) => h.state === 'active' && !h.identity_ended;
  // An agent of a tenant changes to the tenant’s own root by itself. Until then it trusts the server’s.
  const ROOT_LEFT = {
    unknown: 'The agent has not asked for work yet. Start it.',
    ready: 'It changes to this tenant’s root by itself.',
    connection: 'It cannot connect with this tenant’s root. Check whether a proxy or firewall between the computer and this server changes or inspects TLS. The agent keeps trying and works as before.',
    certificate: 'It gets another certificate than this tenant’s. Check whether a proxy or firewall between the computer and this server inspects TLS. The agent keeps trying and works as before.',
    clock: 'The clock of the computer is wrong, so what it gets from this tenant’s root is not valid there. The agent keeps trying and works as before.',
    refused: 'The server refused it with this tenant’s root. The agent keeps trying and works as before.',
  };
  const rootLeft = (h) => h.agent_root_left !== 'version' ? ROOT_LEFT[h.agent_root_left]
    : `It changes to this tenant’s root after the next agent update. ${!h.agent_update_supported ? 'This agent cannot be updated from here. Run the current setup on the computer.'
      : h.agent_update_policy === 'automatic' ? 'The update policy is Automatic.'
      : h.agent_update_policy === 'off' ? 'Updates are off for this computer. An administrator has to change the update policy first.'
      : 'The update policy is Manual. An administrator can start the update under Agent updates.'}`;
  const KIND = { iis: 'IIS', rdgw: 'Remote Desktop Gateway', rdp_listener: 'Remote Desktop listener' };
  const UPDATE_POLICY = { off: 'Off', manual: 'Manual', automatic: 'Automatic' };
  const UPDATE_STATE = {
    queued: 'Queued', leased: 'Offered to the computer', downloaded: 'Waiting for the replacement to connect',
    succeeded: 'Connected on the new version', rolled_back: 'Previous version restored', cancelled: 'Cancelled before download',
    unknown: 'No outcome reported',
  };
  const modeChip = (h) => {
    if (h.mode === 'deliver' && !connects(h)) return chip('neutral', MODE.deliver[1]);
    if (h.mode !== 'deliver' || h.linux) return chip(...(MODE[h.mode] || ['neutral', h.mode || 'Not reported']));
    if (h.windows_role_report === 'blocked') return chip('warning', 'Service changes blocked');
    if (h.windows_roles && h.windows_role_report !== 'managed:' + h.windows_roles) return chip('warning', 'Role change pending');
    if (h.windows_roles === '-') return chip('neutral', 'Store only');
    return chip(...MODE.deliver);
  };
  // A Linux file may be shared or copied. Associate a unit only with the
  // same path and SHA-256, and never render the password reference or key.
  const certificatePath = (p) => p?.certificate_path || p?.fullchain_path || p?.combined_path || p?.pkcs12_path;
  const linuxBinding = ({ params } = {}) => html`<span class="break">${params?.unit || 'Files only'}</span><small><code class="break">${certificatePath(params) || 'Certificate path unavailable'}</code></small>`;
  const bindingWords = (b) => {
    const params = Object.entries(b?.params || {}).map(([k, v]) => `${k.replace(/_/g, ' ')} ${v}`).join(', ');
    return `${KIND[b?.kind] || b?.kind || 'Place'}${params ? `: ${params}` : ''}`;
  };
  /** First and last eight characters: enough to recognise a key, not enough to copy it into the field below. */
  const partial = (fp) => `${fp.slice(0, 8)}…${fp.slice(-8)}`;

  // ---- the list -------------------------------------------------------------------------------
  const restoreOpen = (alerts) => !!V.backup?.restoreIsOpen(alerts);
  /** A pending computer that asked to enroll without any code: an administrator adopts it into an environment. */
  const adoption = (h) => h.state === 'pending' && h.enrollmentMethod === 'adoption';
  const ENVIRONMENTS = [['lab', 'Lab'], ['staging', 'Staging'], ['production', 'Production']];
  /** A request from a network in no configured environment has none yet. */
  const hostEnvironment = (h) => h.unassigned ? 'Not known yet' : ui.environment(h.environment);
  /** Adoption off, or this request is unassigned and unassigned adoption is off. */
  const adoptionBlocked = (h) => h.adoptionDisabled || (h.unassigned && h.unassignedAdoptionDisabled);
  /** The short form of the key fingerprint the agent shows: four groups of four. */
  const matchCode = (h) => h.matchCode || (h.fingerprint || '').slice(0, 16).toUpperCase().replace(/(.{4})(?=.)/g, '$1 ');
  /** How a pending computer enrolled, in the words of the list and the review dialog. Unreported: nothing. */
  const enrollmentWords = (h) => {
    if (h.state !== 'pending') return '';
    return enrollmentMethod(h);
  };
  /** The same for any host: a computer that used a bulk code names it, also after the code was deleted. */
  const enrollmentMethod = (h) => {
    if (h.enrollmentMethod === 'adoption' && h.state !== 'pending') return 'Confirmed without a code';
    if (h.enrollmentMethod === 'adoption') return h.unassigned ? 'Asked without a code, from an unknown network' : 'Asked without a code';
    if (h.enrollmentMethod === 'bulk') return h.bulkCodeName ? `Code ${h.bulkCodeName}` : 'Code for many computers';
    return '';
  };
  const renameButton = (h) => may('manage') && !api.isSample() && ['active', 'suspended'].includes(h.state)
    && adminButton(html`Rename…<span class="visually-hidden"> ${h.hostname}</span>`, 'rename-host', h.id);
  V.actions.register('rename-host', (el) => {
    const h = getHost(el.dataset.id);
    if (!h || !renameButton(h)) return;
    const currentName = h.display_name || '';
    const root = openModal(html`<h2 class="break" id="modal-title">Rename ${h.hostname}</h2>
      <p>Only the name in VERNIMP changes. The computer keeps its own name, and its places stay the same.</p>
      <div id="rename-host-form"></div>`);
    V.forms.mount($('#rename-host-form', root), {
      id: 'rename-host', labelledBy: 'modal-title', submit: 'Save name', onCancel: closeModal,
      fields: [{ name: 'name', label: 'Display name', type: 'text', value: currentName,
        hint: `Leave blank to show only ${h.hostname}.`,
        validate: (v) => {
          const label = String(v || '').trim();
          return !label || /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/.test(label) ? ''
            : 'Start with a letter or digit. Use up to 64 letters, digits, spaces, dots, hyphens or underscores.';
        } }],
      onSubmit: ({ name }) => api.call('renameHost', { params: { id: h.id }, body: { currentName, name: String(name || '').trim() } }),
      onSuccess() { closeModal(); toast('Name saved.'); return V.app.reload(); },
    });
  });
  const inspectRow = (h) => h && connects(h) && may('deploy') && !api.isSample() &&
    button(html`Inspect now<span class="visually-hidden"> ${h.hostname}</span>`,
      { action: 'inspect-host', data: { id: h.id, report: 'host' } });
  const clockWords = (seconds) => {
    const off = Math.abs(seconds);
    const [n, unit] = off >= 172800 ? [off / 86400, 'day'] : off >= 7200 ? [off / 3600, 'hour'] : [off / 60, 'minute'];
    return `${Math.round(n)} ${unit}${Math.round(n) === 1 ? '' : 's'} ${seconds < 0 ? 'behind' : 'ahead of'} the clock of this server`;
  };
  /**
   * What keeps an agent from its work: { says, next, does }, or null. `does` names what helps from here: 'confirm',
   * 'resume' or 'install'. `returned` is the open alert that the computer came back.
   */
  function attention(h, restoring, returned) {
    const ended = h.not_after ? html`The identity of the agent ended on ${dateTime(h.not_after)}.` : 'The identity of the agent has ended.';
    const clock = h.clock_offset_seconds && html`The clock of this computer is ${clockWords(h.clock_offset_seconds)}. Its agent can use a new identity only with the right time.`;
    if (h.state === 'pending') return { says: 'This computer waits to be confirmed. Until then it gets no certificate and no key.', does: 'confirm',
      next: adoption(h) ? 'Compare its name and match code with what its own screen shows.' : 'Compare its key fingerprint with the one its own screen shows.' };
    // The Windows setup finds that this server refuses its key, and offers to connect it as a new one. On Linux a
    // request that was never confirmed asks again with enroll; the setup asks only for an identity that was confirmed.
    // Only a polling agent reports its system, so a request that was never confirmed gets both ways.
    const windows = html`run the setup of this server on the computer as an administrator, without <code>/S</code>, and choose <strong>Connect again</strong>`;
    const linux = (asked) => asked ? html`run <code>sudo vernimp-agent enroll --adopt --new-code</code> on the computer, or <code>sudo vernimp-agent enroll --new-code</code> with a new enrolment code`
      : 'run the setup of this server on the computer and type yes when it asks to start again with a new key';
    const again = (asked) => h.linux ? linux(asked) : h.windows_payload_version ? windows : html`on Windows, ${windows}. On Linux, ${linux(asked)}`;
    // Only a computer that was confirmed once has an identity with an end.
    if (h.state === 'revoked' && !h.not_after) return { says: 'The request of this computer was rejected, or it ended before anybody confirmed it. The computer does not ask again by itself.',
      next: html`To connect it: ${again(true)}. Then compare and confirm the new request here.` };
    if (h.state === 'revoked') return { says: 'This computer was removed. Its access has ended, and its agent gets no more work.',
      next: html`To use it again: ${again(false)}. It joins as a new computer, which you confirm here. What was allowed on it has to be allowed again.` };
    if (h.trouble === 'copied') return { does: 'resume',
      says: html`Two computers use the key of this agent, both from the address ${h.address}. One goes on. The other showed an older identity and gets nothing. VERNIMP cannot tell which one is the right one.`,
      next: 'Find the right one and switch the other off, for example a cloned or restored virtual machine. If the right one is refused, compare it and resume it here. If you do not know the other computer, remove the agent and install it again with a new key.' };
    if (h.trouble === 'restore') return { does: 'resume', says: 'A backup of VERNIMP was restored. This computer is paused since then, and its deliveries wait.',
      next: `${restoring ? 'Finish the review of the restore. Then compare' : 'Compare'} the computer before it gets certificates again.` };
    if (h.trouble === 'setup') return { does: 'install', says: html`${ended} As far as VERNIMP knows, this version of the agent cannot get a new one. Deliveries to this computer wait.`,
      next: 'Run the current setup on the computer. It updates the agent and keeps its key. The agent then gets a new identity by itself. If a person has to approve that, this page says so.' };
    if (h.trouble === 'reinstate') return { does: 'resume', says: html`${ended} After more than 30 days, an administrator has to approve a new one. Deliveries to this computer wait.`,
      next: 'If it is still the same computer, compare it and resume it.' };
    if (clock && ['returns', 'clock'].includes(h.trouble)) return { says: html`${h.identity_ended && html`${ended} `}${clock}`,
      next: 'Correct the time on the computer and check where it gets it from. The agent then goes on by itself.' };
    if (h.trouble === 'returns') return { says: html`${ended} Deliveries to this computer wait.`,
      next: 'Start the computer and its agent, and check that it reaches the agent address of this server. The agent then gets a new identity by itself.' };
    if (h.trouble === 'silent') return { says: html`The agent has not asked for work since ${when(h.last_seen, { none: 'it was confirmed' })}. Deliveries to this computer wait.`,
      next: html`Check that the computer and its agent run and reach the agent address of this server. ${h.linux
        ? html`If the agent is stopped, start it with <code>sudo systemctl start vernimp-agent.service</code>.`
        : html`If the agent is stopped, start VERNIMP Agent in Windows Services.`} If it was uninstalled, run the setup of this server on the computer. It installs the agent again with the access the computer kept. Deliveries then go on by themselves.` };
    return h.state === 'active' && returned ? { says: returned.cause.summary, next: html`If somebody switched this computer on again, hide this notice on the <a href="#overview">Overview</a>.` } : null;
  }
  // ---- installing an agent --------------------------------------------------------------------
  /** What the server offers for new computers, from its list of computers. */
  const setupData = (s) => ({
    hosts: (s.hosts || []).map((h) => ({ ...h, adoptionDisabled: s.adoptionDisabled, unassignedAdoptionDisabled: s.unassignedAdoptionDisabled })),
    packages: s.agent_packages || [], linuxSetup: s.agent_linux_setup_sha256 || {}, setupFiles: s.agent_windows_setup_file || {}, workerPort: s.worker_port, workerNames: s.worker_names, rootSha256: s.agent_root_sha256,
    adoptionDisabled: s.adoptionDisabled, unassignedAdoptionDisabled: s.unassignedAdoptionDisabled,
  });
  const platforms = { 'windows-amd64': 'Windows x64', 'linux-amd64': 'Linux x64', 'linux-arm64': 'Linux ARM64' };
  const FILE = { root: 'agentRoot', exe: 'agentInstaller', setup: 'agentSetup', configured: 'agentConfigured' };
  // In tenant mode a download names the tenant of the page in a header, which a plain link cannot.
  const packageLink = (label, platform, { format, workerName, className = '' } = {}) => V.app?.session?.activeTenantId
    ? V.fileButton(FILE[format] || 'agentZip', label, { platform, workerName, primary: className.includes('primary') })
    : html`<a class="${className}" download href="/api/v1/agent-packages/${encodeURIComponent(platform)}${format && `?format=${format}`}${workerName && `&workerName=${encodeURIComponent(workerName)}`}">${label}</a>`;
  // The license asks for the source next to every download of the agent (AGPL-3.0, section 6).
  const packageSource = (list) => {
    const sources = [...new Map(list.filter((p) => /^https:\/\//.test(p.source || '')).map((p) => [p.source, p])).values()];
    return html`<p class="muted agent-source">Free software. ${sources.map((p) =>
      html`<a href="${p.source}" target="_blank" rel="noopener noreferrer">Source code of version ${p.version}</a> · `)}<a href="../legal/" target="_blank" rel="noopener">${sources.length ? 'License' : 'License and source'}</a></p>`;
  };
  // A scheduled task reports its scripts as version+digest, runs from the folder of the setup and has no agent-code.
  const localScript = (h, name, title) => {
    const text = V.causes.hostScript(name);
    return { title, text: /\+/.test(h.agent_version || '') ? text.replace('agent-code\\', '') : text, hint: V.causes.HOST_SCRIPT_HINT };
  };
  const commandLine = (line, tone = '') => html`<div class="host-command"><pre class="update-command">${line}</pre>${button('Copy', { action: 'copy-snippet', tone })}</div>`;
  /** Where the agents of this page connect: the address in the browser if it is one of theirs. */
  function agentAddress({ workerPort, workerNames }, wanted) {
    const ipv6 = (name) => /^[\da-f:]+$/.test(name) && name.includes(':');
    const names = (workerNames || []).filter((name) => typeof name === 'string' && (hostNameOK(name) || ipv6(name)));
    const port = Number(workerPort), name = [wanted, location.hostname].find((n) => names.includes(n)) || names[0];
    return { names, name, port, origin: name && Number.isInteger(port) && port > 0 && port <= 65535 ? `https://${ipv6(name) ? `[${name}]` : name}:${port}` : '' };
  }
  /** The name that the server gives the setup. Setup reads its server from it, unless the address was too long for a name. */
  const setupFile = (data, at) => {
    const file = data.setupFiles[at.name] || 'VERNIMP-Setup-Manual.exe';
    return { file, named: file.startsWith('VERNIMP-Setup_') };
  };
  // The line trusts nothing it loads: this page names the digest of the script, and the script that of the program.
  // Containers and small systems have no sudo, and often no curl.
  const linuxLine = (origin, root, digest, more = '') => [
    'r=; [ "$(id -u)" = 0 ] || r=sudo',
    'if [ "$r" ] && ! command -v sudo >/dev/null; then echo "VERNIMP: This needs root, and this computer has no sudo. Sign in as root, for example with su -, and paste the line again." >&2; false',
    `elif ! s=$(curl -fsSk ${origin}/worker/v1/setup/${root}); then echo "VERNIMP: The setup was not loaded. The line above has the reason. If curl is missing, install it. Nothing was installed." >&2; false`,
    'elif ! command -v sha256sum >/dev/null; then echo "VERNIMP: sha256sum is missing. Install it, usually with the package coreutils. Nothing was installed." >&2; false',
    `elif [ "$(printf %s "$s" | sha256sum)" = "${digest}  -" ]; then $r sh -c "$s" vernimp${more}`,
    'else echo "VERNIMP: The setup did not match. Copy the line from VERNIMP again. Nothing was installed." >&2; false; fi',
  ].join('; ');

  // Only the line intended for an administrator at this computer asks for
  // confirmation. Fleet commands remain usable without a terminal.
  const reviewLinux = (origin, line) => `if printf '%s' 'Install or update the VERNIMP service and watchdog under /usr/local/lib/vernimp-agent? Outbound HTTPS to ${origin}. Type yes to continue: ' && read -r answer && [ "$answer" = yes ]; then ${line}; else echo "Cancelled. Nothing was installed."; false; fi`;

  /** Steps 1 and 2 of the dialog. */
  function setupSteps({ data, platform, host, wanted, requests }) {
    const at = agentAddress(data, wanted), root = data.rootSha256;
    // Without a port the server names no addresses either, so the port comes first.
    if (!at.port) return html`<p>Agents cannot connect yet: no port is set for them.${!V.serverSettings.allowed() && ' Ask a platform administrator to turn it on.'}</p>
      ${V.serverSettings.allowed() && html`<div class="actions">${button('Turn on the port…', { action: 'agent-port', tone: 'primary' })}</div><p>After the server restarts, reopen Install an agent.</p>`}`;
    if (!at.origin) return html`<p class="notice">The certificate of this server names no address that agents can use.
      ${ui.settingLink('#settings/server/console?setting=allowed_hosts', 'Review the allowed names', 'Ask a platform administrator to review the allowed names')}.</p>`;
    const windows = platform === 'windows', packages = data.packages.filter((p) => p.platform.startsWith(platform + '-')), version = packages[0]?.version;
    if (!packages.length) return html`<p class="notice">This server has no agent for ${windows ? 'Windows' : 'Linux'}. An installed release of VERNIMP brings it along.</p>`;
    const code = data.adoptionDisabled && !host && html`<p>Setup asks for a code, because requests without one are off here.</p><div class="actions">${adminButton('Create a code…', 'add-host')}</div>`;
    const compare = html`<dl class="definition"><div><dt>Address</dt><dd>${at.origin}</dd></div>
      <div><dt>Root certificate SHA-256</dt><dd><code class="break">${root}</code></dd></div></dl>
      <p class="muted">Checking all 64 digits proves that the computer joins this server and no other.</p>`;
    if (!windows) {
      const digest = data.linuxSetup[at.name];
      if (!digest) return html`<p class="notice">This server cannot offer a line for Linux now. Close this dialog and open it again.</p>`;
      return html`<ol class="host-steps"><li><h3>Copy the command</h3>
          <p>Use root or sudo on Linux with systemd, curl and sha256sum. Check outbound HTTPS to <strong class="break">${at.origin}</strong>.</p>
          <div class="host-command">${button('Copy', { action: 'copy-snippet', tone: 'primary' })}
            <details class="snippet"><summary>Show the command</summary><pre class="update-command">${reviewLinux(at.origin, linuxLine(at.origin, root, digest, data.adoptionDisabled && !host ? ' --ask-code' : ''))}</pre></details></div>
          <p class="muted">Version ${version}. Review the address in the terminal. The line checks both downloads before installation. No inbound port opens.</p>${packageSource(packages)}</li>
        <li><h3>Run it on ${host?.hostname || 'the computer'}</h3>
          <p>${host ? 'Paste it in a terminal, as root or as a user of sudo. It updates the agent. The key of the agent stays.' : 'Paste it in a terminal. Have the full computer name ready, for example web01.example.net. Keep the match code on screen.'}</p>${code}
          ${!host && html`<details class="destination"><summary>Check the server or install by hand</summary>${compare}
            <p>Under Other ways, download the ZIP with this server’s settings. Extract it in a folder only root can change. Compare sha256sum of the program with Other ways. Stop on any difference. Make it executable with chmod +x. On ARM64, replace amd64 with arm64.</p>
            ${commandLine('sudo ./vernimp-agent-linux-amd64 install --setup ./vernimp-setup.json')}</details>`}</li></ol>`;
    }
    if (!packages[0].setup_sha256) return html`<ol class="host-steps"><li><h3>Download two files</h3><div class="actions">${packageLink('Download the agent (.zip)', 'windows-amd64', { className: 'button primary' })}
          ${packageLink('Download the root certificate (.pem)', 'windows-amd64', { format: 'root', className: 'button' })}</div>
          <p class="muted">Version ${version}. This build of VERNIMP has no setup program for Windows.</p>${packageSource(packages)}</li>
        <li><h3>Run this on the computer</h3><p>Extract the files into one folder that only administrators can change. Start Windows PowerShell as an administrator there. It asks for a code.</p><div class="actions">${adminButton('Create a code…', 'add-host')}</div>
          ${commandLine(`.\\Setup-Agent.ps1 -ServerUrl '${at.origin}' -UseWindowsDnsName -RootFingerprint '${root}'`)}</li></ol>`;
    const { file, named } = setupFile(data, at);
    const values = named ? compare : html`<p>Address:</p>${commandLine(at.origin)}<p>Root certificate SHA-256:</p>${commandLine(root)}
      <p class="muted">The SHA-256 proves that the computer joins this server and no other.</p>`;
    return html`<ol class="host-steps"><li><h3>Download the setup</h3>
        <p>Use Windows Server 2019 or later (x64) with administrator rights. Check outbound HTTPS to <strong class="break">${at.name}</strong> on TCP port ${at.port}.</p>
        <div class="actions">${packageLink('Download for Windows', 'windows-amd64', { format: 'setup', workerName: at.name, className: 'button primary' })}</div>
        <p class="muted">Version ${version}. ${named ? 'Keep the name of the file.' : 'The address of this server is too long for the name of a file. Setup asks for it. The file is called'} <code class="break">${file}</code></p>
        <details class="destination"><summary>Verify the download before opening</summary>
          <p>In PowerShell, run Get-FileHash on the downloaded file. Compare all 64 digits. Stop on any difference.</p>
          <code class="break">${packages[0].setup_sha256}</code></details>${packageSource(packages)}</li>
      <li><h3>Open it on ${host?.hostname || 'the computer'}</h3>
        ${requests ? html`<p>Windows asks for an administrator. Choose <strong>Allow requests</strong>. If setup opens with another page, choose <strong>Certificate requests…</strong> first. Only this choice on the computer allows it.</p>` : html`<p>${!named ? html`Windows asks for an administrator. Setup asks for these two values.${host ? ' It updates the agent. The key of the agent stays.' : data.adoptionDisabled ? '' : html` Then choose <strong>Ask to join</strong>.`}`
          : host ? 'Windows asks for an administrator. Compare these values with what setup shows. It updates the agent. The key of the agent stays.'
          : html`Compare these values with setup${data.adoptionDisabled ? '.' : html`, then choose <strong>Ask to join</strong>.`}`}</p>${values}`}${code}</li></ol>`;
  }

  /** What to look at when a computer does not appear, with the real address and port. */
  function setupTrouble({ data, platform, host, wanted, coded }) {
    const { origin, name, port } = agentAddress(data, wanted), windows = platform === 'windows';
    const program = windows && data.packages.find((p) => p.platform === 'windows-amd64' && p.setup_sha256);
    if (!origin) return '';
    return html`<ul class="setup-trouble">
      <li>The computer must reach <strong class="break">${name}</strong> on TCP port ${port}. A firewall between them must allow it. Test it there:
        ${commandLine(windows ? `Test-NetConnection ${name} -Port ${port}` : `curl -sk -o /dev/null -w '%{http_code}\\n' ${origin}/`)}
        <p>${windows ? html`<strong>TcpTestSucceeded</strong> must be True. If the name is not found, correct it in DNS.` : 'Every number other than 000 is good. If it is 000, check the name in DNS and the firewall.'}</p></li>
      ${windows && html`<li>If Windows warns about an unknown publisher, check the file with <code>Get-FileHash</code> in PowerShell. Compare its SHA-256 with the setup below before opening it. Follow your organization’s policy.</li>`}
      ${program && html`<li>If Windows says <strong>Access is denied</strong> or that an administrator blocked it: Microsoft Defender can be the reason. Two of its rules block programs that are not signed and not widely known. If it was one of them, the Windows event log <strong>Windows Defender, Operational</strong> has an event 1121 with its name. Whoever manages Defender can allow these two files:
        <dl class="definition"><div><dt>SHA-256 of the setup</dt><dd><code class="break">${program.setup_sha256}</code></dd></div>
          <div><dt>SHA-256 of vernimp-agent.exe</dt><dd><code class="break">${program.binary_sha256}</code></dd></div></dl>
        <p>Or exclude the setup and <code class="break">C:\\Program Files\\VERNIMP Agent\\vernimp-agent.exe</code> from two rules. The agent guide names the rules and all paths under <strong>Microsoft Defender blocks the setup or the agent</strong>.</p></li>`}
      ${!host && html`${!coded && !data.adoptionDisabled && data.unassignedAdoptionDisabled && html`<li>Computers in a network that VERNIMP does not know need a code. ${ui.settingLink('#settings/server/agents', 'Change this', '')}</li>`}
        ${!coded && !data.adoptionDisabled && ui.inTenant() && html`<li>A computer in a network that several tenants use, or that belongs to none, needs a code. ${adminButton('Create a code…', 'add-host')}</li>`}
        <li>A computer that already has an agent for this server is updated. It sends no new request. If its agent trusts another root certificate, setup changes nothing and says what to do.</li>`}
    </ul>`;
  }

  /** The two folds below the steps: the same setup for many computers, and everything else. */
  function setupMore({ data, platform, host, wanted }) {
    const at = agentAddress(data, wanted), root = data.rootSha256, windows = platform === 'windows';
    const packages = data.packages.filter((p) => p.platform.startsWith(platform + '-'));
    const ready = at.origin && (windows ? packages[0]?.setup_sha256 : packages.length && data.linuxSetup[at.name]);
    const codes = html`${adminButton('Code for one computer…', 'add-host')}${adminButton('Code for many computers…', 'new-enrollment-code')}`;
    if (host) return '';
    const setup = setupFile(data, at), codeFile = windows ? 'C:\\VernimpDeploy\\enrollment.txt' : '/run/vernimp/enrollment';
    return html`${ready && html`<details class="destination"><summary>Many computers</summary>
        <p>${windows ? 'Distribute the same file with Intune, Configuration Manager, a startup script or Ansible. Run this line as an administrator:' : 'Run this line as root, for example with Ansible:'}</p>
        ${commandLine(windows ? `${setup.file} /S${setup.named ? '' : ` /SERVER=${at.origin}`} /ROOTSHA256=${root}${data.adoptionDisabled ? ` /CODEFILE="${codeFile}"` : ''}`
          : linuxLine(at.origin, root, data.linuxSetup[at.name], data.adoptionDisabled ? ` --code-file ${codeFile}` : ''))}
        ${data.adoptionDisabled && html`<p>Put a code for many computers in <code>${codeFile}</code> first, readable only for administrators, and delete the file afterwards. Command lines are often recorded, so a code never belongs in the line.</p>
          <div class="actions">${adminButton('Code for many computers…', 'new-enrollment-code')}</div>`}
        <p>Every computer appears under Agents and waits until you confirm it. ${windows ? 'Open setup again on a computer to see its match code.' : html`The output of the line has the match code. <code>vernimp-agent enroll --adopt</code>, run as root, shows it again.`}
          ${windows ? '' : 'The line belongs to this version of VERNIMP. Copy it again after an update.'}</p></details>`}
      <details class="destination"><summary>Other ways</summary>
        ${at.origin && at.names.length > 1 && html`<div class="field"><label for="setup-address">Address that the agent uses</label><select id="setup-address">${at.names.map((n) => html`<option value="${n}" ${n === at.name && html`selected`}>${n}</option>`)}</select></div>`}
        ${ui.settingOpen('address') && html`<p>${ui.settingLink('#settings/address', 'Change the address that agents connect to', '')}</p>`}
        <p>${!data.adoptionDisabled && 'For one computer, try joining without a code first.'} Use a one-use code for a specific name and address, or a bulk code for a fleet in one environment. Never paste a code into a command.</p><div class="actions">${codes}</div>
        ${at.origin && packages.length > 0 && html`<p>Compare these files with the release record of VERNIMP.</p>
        <dl class="definition">${packages.map((p) => html`<div><dt>${platforms[p.platform] || p.platform}</dt><dd>
          ${p.setup_sha256 && html`${packageLink('Setup program (.exe)', p.platform, { format: 'exe' })}<small>SHA-256 <code class="break">${p.setup_sha256}</code></small>`}
          ${!windows && html`${packageLink('Agent with the settings of this server (.zip)', p.platform, { format: 'configured', workerName: at.name })}<br>`}
          ${packageLink('Agent and scripts (.zip)', p.platform)}<small>SHA-256 of the agent <code class="break">${p.binary_sha256}</code></small></dd></div>`)}
          <div><dt>Root certificate</dt><dd>${packageLink('Certificate file (.pem)', packages[0].platform, { format: 'root' })}<small>SHA-256 <code class="break">${root}</code></small></dd></div></dl>`}</details>`;
  }

  /** One main button at a time: the download, until a computer is there to be confirmed. */
  const mainButton = (root, download) => root.querySelectorAll('#setup-steps :is(.primary, .was-primary)').forEach((b) => {
    b.classList.toggle('primary', download);
    b.classList.toggle('was-primary', !download);
  });
  const POLL = 3000, PATIENCE = 3 * 60 * 1000, LISTED = 5;
  /**
   * The last step: waits for the computer and asks for the comparison where the person already is. `view.expects` is a
   * computer that is confirmed or updated: then it waits for its next contact.
   */
  function followSetup(root, view) {
    const slot = (name) => $(`#setup-${name}`, root), status = slot('status');
    const opened = ui.clock.now(), modal = root.closest('dialog');
    // All dialogs share one element. After every wait, this one can be closed or be another one.
    const mine = () => status.isConnected && modal.open && !V.app.expired;
    const dialog = { view, hosts: [] };
    V.actions.scope($('#setup-dialog', root), dialog);
    const again = (h) => () => openSetup({ ...view, expects: { id: h.id, hostname: h.hostname, since: Date.parse(h.last_seen || 0) || 0 } });
    const waits = view.requests ? html`Waiting until ${view.host.hostname} reports that requests are allowed.` : view.host ? html`Waiting until the agent on ${view.host.hostname} reports.` : view.expects ? html`${view.expects.hostname} is confirmed. Waiting for its first contact.` : 'Waiting for the computer. It appears here by itself.';
    let known, chosen, listed = '', said = '', helped = false, advised = '', shown = view.expects && '';
    const say = (words, busy) => {
      const markup = html`${busy && html`<span class="spinner" aria-hidden="true"></span>`}<span>${words}</span>`;
      if (markup.text !== said) { said = markup.text; put(status, markup); }
    };
    const choose = (h, note = '') => {
      chosen = h;
      mainButton(root, !h);
      if (slot('help')) slot('help').hidden = !!h;
      if (!h) return put(slot('compare'), note);
      if (!adoption(h)) {
        put(slot('compare'), html`<p>It used a code. Compare its key fingerprint before you confirm it.</p><div class="actions"><button type="button" class="primary" id="setup-review">Compare and confirm…</button></div>`);
        $('#setup-review', root).onclick = () => reviewDialog(h, 'confirm', again(h));
      } else if (adoptionBlocked(h)) {
        put(slot('compare'), html`<p>It needs a code, because requests ${h.adoptionDisabled ? 'without one' : 'from an unknown network'} are off.</p><div class="actions">${adminButton('Reject…', 'reject-host', h.id)}</div>`);
      } else {
        put(slot('compare'), adoptForm(h));
        bindAdopt(root, h, again(h));
      }
      slot('compare').scrollIntoView({ block: 'nearest' });
    };
    const showOthers = (hosts) => {
      const markup = hosts.length ? html`<p>${chosen ? 'Also waiting' : 'Already waiting'}</p><ul class="work-rows">${hosts.slice(0, LISTED).map((h) => V.parts.workRow({ level: 'amber', title: h.hostname, text: h.address,
        action: html`<button type="button" data-waits="${h.id}">Compare<span class="visually-hidden"> ${h.hostname}</span></button>` }))}</ul>
        ${hosts.length > LISTED && html`<p><a href="#systems?show=agents">${hosts.length - LISTED} more under Agents</a></p>`}` : '';
      if (String(markup.text ?? markup) === listed) return;
      listed = String(markup.text ?? markup);
      put(slot('others'), markup);
    };
    const wait = (words) => {
      const late = ui.clock.now() - opened > PATIENCE;
      say(late ? html`${words} Nothing has arrived yet.${slot('help') && ' Check the points below.'}` : words, true);
      if (late && !helped && slot('help')) { helped = true; slot('help').open = true; }
    };
    const expected = (hosts) => {
      const h = hosts.find((x) => x.id === view.expects.id), name = view.expects.hostname;
      if (!h || h.state === 'revoked') { say(html`${name} was removed or rejected.`); return ended(); }
      const stop = h.trouble && attention(h);
      if (stop?.does === 'resume') {
        say(html`<strong>${name}</strong> reported, and a person has to decide.`);
        put(slot('compare'), html`<p>${stop.says} ${stop.next}</p><div class="actions">${linkButton('Open the computer', '#systems/' + encodeURIComponent(h.id), 'primary')}</div>`);
        return ended();
      }
      // With a wrong clock it is confirmed and cannot go on. Only somebody at the computer can correct that.
      const advice = h.state === 'active' && h.clock_offset_seconds && stop ? html`<p class="notice">${stop.says} ${stop.next}</p>` : '';
      const reports = h.state === 'active' && (!h.trouble || h.trouble === 'silent') && Date.parse(h.last_seen || 0) > view.expects.since;
      // Only the computer's own "on" is success. A local file or an unknown state is said, and the wait goes on.
      const limit = reports && view.requests && !['on', 'off'].includes(h.adcs_permission) && html`<p class="notice">${V.adcs.limit(h)}</p>`;
      const notice = advice || limit || '', shows = String(notice.text ?? notice);
      if (shows !== advised) { advised = shows; put(slot('compare'), notice); }
      if (advice) { say(html`${name} is ${view.host ? 'known' : 'confirmed'}, but its clock is wrong. This dialog goes on when the time is right.`, true); return false; }
      if (!reports || view.requests && h.adcs_permission !== 'on') { wait(waits); return false; }
      if (view.requests) { put(slot('compare'), ''); say(html`${V.parts.state('green', `${name} allows certificate requests`)}`); return ended(); }
      say(html`${V.parts.state('green', `${name} is connected`)}`);
      put(slot('compare'), html`<p>${h.mode === 'deliver' ? 'It gets its certificates again.' : 'It only inspects until you allow delivery on its page. Open the computer and choose Inspect now.'}</p>
        <div class="actions">${linkButton('Open the computer', '#systems/' + encodeURIComponent(h.id), 'primary')}${button('Install another agent…', { action: 'agent-downloads' })}</div>`);
      return ended();
    };
    const seen = (hosts) => {
      dialog.hosts = hosts;
      // The list behind the dialog follows it, first after a computer was confirmed here.
      const states = JSON.stringify(hosts.map((h) => [h.id, h.state, h.trouble, h.last_seen && true]));
      if (shown !== undefined && shown !== states) V.app.reload({ behind: true });
      shown = states;
      if (view.expects) return expected(hosts);
      const waiting = hosts.filter((h) => h.state === 'pending').sort((a, b) => String(b.created).localeCompare(String(a.created)));
      const fresh = known && waiting.find((h) => !known.has(h.id));
      known = new Set([...(known || []), ...waiting.map((h) => h.id)]);
      if (chosen && !waiting.some((h) => h.id === chosen.id && h.fingerprint === chosen.fingerprint)) choose(null, html`<p>${chosen.hostname} no longer waits. Somebody confirmed or rejected it, or it asked again.</p>`);
      if (!chosen && fresh) choose(fresh);
      // The device addresses can change meanwhile. Then the form shows where the computer belongs now, and the comparison is repeated.
      const now = chosen && waiting.find((h) => h.id === chosen.id);
      if (now && (now.environment !== chosen.environment || !!now.unassigned !== !!chosen.unassigned)) {
        const here = slot('compare').contains(document.activeElement);
        choose(now);
        if (here) ($('#adopt-environment, #adopt-matched', root) || $('#setup-compare button', root))?.focus();
      }
      showOthers(waiting.filter((h) => h.id !== chosen?.id));
      if (chosen) say(html`<strong>${chosen.hostname}</strong> asks to join.`);
      else wait(waits);
      return false;
    };
    const ended = () => { mainButton(root, false); if (slot('help')) slot('help').hidden = true; return true; };
    slot('others').onclick = (event) => {
      const h = dialog.hosts.find((x) => x.id === event.target.closest('[data-waits]')?.dataset.waits);
      if (!h) return;
      choose(h);
      seen(dialog.hosts);
      ($('#adopt-matched', root) || $('#setup-compare button', root))?.focus();
    };
    const poll = async () => {
      if (!mine()) return;
      try {
        const answer = await api.call('hosts');
        if (!mine() || seen(setupData(answer).hosts)) return;
      } catch (error) {
        if (error.status === 401 || !mine()) return;
        say('The server does not answer. This dialog keeps trying.', true);
      }
      setTimeout(poll, POLL);
    };
    say(waits, true);
    poll();
    // The page behind the dialog may not have followed. The event of the dialog before can still arrive here.
    const closed = () => { if (!modal.open) { modal.removeEventListener('close', closed); V.app.reload(); } };
    modal.addEventListener('close', closed);
  }

  const setupHelp = (trouble) => trouble && html`<details class="destination" id="setup-help"><summary>Nothing arrives?</summary>${trouble}</details>`;
  const setupWait = html`<div id="setup-status" class="setup-status" role="status"></div><div id="setup-compare"></div><div id="setup-others"></div>`;
  /** `host` is a computer whose agent is updated with the same setup, or with `requests` one where a person allows requests to AD CS. */
  function openSetup(view) {
    const { host, expects } = view;
    if (expects && !host) {
      const root = openModal(html`<div id="setup-dialog"><h2 id="modal-title" tabindex="-1">Install an agent</h2>${setupWait}${setupHelp(setupTrouble(view))}</div>`);
      $('#modal-title', root).focus();
      return followSetup(root, view);
    }
    const root = openModal(html`<div id="setup-dialog"><h2 id="modal-title">${view.requests ? 'Allow certificate requests' : 'Install an agent'}${host && html` on ${host.hostname}`}</h2>
      ${!host && !!agentAddress(view.data, view.wanted).port && html`<div class="table-scope"><div class="segmented" role="group" aria-label="Operating system of the computer">${[['windows', 'Windows'], ['linux', 'Linux']].map(([key, name]) =>
        html`<button type="button" data-setup-platform="${key}">${name}</button>`)}</div></div>`}
      <div id="setup-steps"></div><ol class="host-steps" id="setup-last" start="3"><li><h3>${host ? 'Wait for its contact' : 'Confirm the computer'}</h3>${setupWait}
        ${setupHelp(html`<div id="setup-trouble"></div>`)}</li></ol><div id="setup-more"></div></div>`);
    const draw = () => {
      put($('#setup-steps', root), setupSteps(view));
      put($('#setup-trouble', root), setupTrouble(view));
      put($('#setup-more', root), setupMore(view));
      $('#setup-last', root).hidden = !agentAddress(view.data, view.wanted).origin;
      for (const b of root.querySelectorAll('[data-setup-platform]')) {
        b.setAttribute('aria-pressed', String(b.dataset.setupPlatform === view.platform));
        b.onclick = () => { view.platform = b.dataset.setupPlatform; draw(); };
      }
      mainButton(root, !$('#adopt-confirm, #setup-review', root));
      const address = $('#setup-address', root);
      if (address) address.onchange = () => { view.wanted = address.value; draw(); $('#setup-address', root).closest('details').open = true; $('#setup-address', root).focus(); };
    };
    draw();
    $('#setup-steps [data-action=agent-port]', root)?.focus();
    followSetup(root, view);
  }

  // From the dialog or from the page: after the restart the setup goes on with what the server offers then.
  V.actions.register('agent-port', (el) => {
    const view = V.actions.context(el)?.view || { platform: 'windows' };
    V.serverSettings.agentPort(async () => {
      V.app.reload({ behind: true });
      try { openSetup({ ...view, data: setupData(await api.call('hosts')) }); }
      catch (error) { toast(V.forms.explain(error, { write: false })); }
    });
  });
  V.actions.register('agent-downloads', async (el) => {
    if (!may('manage') || api.isSample()) return;
    const { token } = V.current;
    const page = V.current.data, modal = $('#modal'), before = modal.open && $('#modal-body').firstElementChild;
    const moved = () => V.current.token !== token || (modal.open && $('#modal-body').firstElementChild) !== before;
    let data = page?.packages ? page : page?.values?.hosts && setupData(page.values.hosts);
    if (!data) {
      try { data = setupData(await api.call('hosts')); } catch (error) { return moved() || toast(error.message); }
      if (moved()) return;
    }
    const host = el?.dataset?.id && getHost(el.dataset.id);
    openSetup({ data, platform: host?.linux ? 'linux' : 'windows', ...(host && { host, requests: el.dataset.purpose === 'requests' && host.adcs_permission === 'off', expects: { id: host.id, hostname: host.hostname, since: Date.parse(host.last_seen || 0) || 0 } }) });
  });

  // ---- bulk enrollment codes ------------------------------------------------------------------
  // A bulk code lets several machines ask to enroll. It never grants anything by itself: every host
  // that uses it waits as pending for the same fingerprint review as a one-use code.
  const NAME_MAX = 64;
  const codeExpired = (c) => !!c.expiresAt && !(Date.parse(c.expiresAt) > ui.clock.now());
  const codeState = (c) => {
    if (c.revokedAt) return html`${chip('neutral', 'Revoked')}<small>${dateTime(c.revokedAt)}</small>`;
    if (codeExpired(c)) return chip('neutral', 'Expired');
    return chip('success', 'Active');
  };
  const codeIdentity = (c) => html`<p>${ui.environment(c.environment)} · Created ${dateTime(c.createdAt)}</p>`;
  const codeActions = (c) => html`${!c.revokedAt && !codeExpired(c) ? adminButton('Revoke…', 'revoke-enrollment-code', c.id, 'danger') : ''}
    ${adminButton('Delete…', 'delete-enrollment-code', c.id, 'danger')}`;
  // A device is listed by its host ID, never matched by name: two machines can report the same name.
  // Pending means the machine submitted a request; active and suspended mean an administrator confirmed it.
  const DEVICE_STAGE = {
    pending: 'Submitted · waiting for review',
    active: 'Confirmed',
    suspended: 'Confirmed · paused after restore',
    expired: 'Confirmed · its identity has ended',
    request_expired: 'No longer available for review',
    revoked: 'Removed or rejected',
  };
  const codeDevices = (c) => (Array.isArray(c.devices) ? c.devices : []).filter((d) => d && typeof d.id === 'string' && d.id);
  function devicesCell(c) {
    const devices = codeDevices(c);
    if (!devices.length) return html`<span class="muted">None</span>`;
    const confirmed = devices.filter((d) => d.state === 'active').length;
    const paused = devices.filter((d) => d.state === 'suspended').length;
    const submitted = devices.filter((d) => d.state === 'pending').length;
    const counts = [confirmed && `${confirmed} active`, paused && `${paused} paused`, submitted && `${submitted} waiting for review`].filter(Boolean).join(', ');
    const names = new Map();
    for (const d of devices) names.set(d.hostname, (names.get(d.hostname) || 0) + 1);
    const sorted = [...devices].sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)) || a.id.localeCompare(b.id));
    return html`<details class="code-devices"><summary>${devices.length === 1 ? '1 device' : `${devices.length} devices`}${counts && html`<small>${counts}</small>`}</summary>
      <ul class="spaced-list" aria-label="Devices that used ${c.name}">${sorted.map((d) => {
        const [tone, label] = STATE[d.state] || (d.state === 'expired' ? ['warning', 'Identity expired']
          : d.state === 'request_expired' ? ['neutral', 'Request expired'] : ['neutral', 'Unknown']);
        return html`<li><a href="#hosts/${encodeURIComponent(d.id)}"><strong class="break">${d.hostname || 'Unnamed computer'}</strong></a>
          ${names.get(d.hostname) > 1 && html`<small>Computer ID ${d.id}</small>`}
          ${chip(tone, label)}<small>${DEVICE_STAGE[d.state] || 'State reported by the server'}</small></li>`;
      })}</ul></details>`;
  }
  function codesPanel({ items, error }) {
    const create = adminButton('New code for many computers…', 'new-enrollment-code', '');
    const intro = html`<p>Several computers can ask to join with one code. Each one still waits until you confirm its key fingerprint.</p>`;
    if (error) return panel('Codes for many computers', html`${intro}<p class="notice" role="status" id="enrollment-codes-error">These codes could not be read. ${error}</p>`, { id: 'enrollment-codes' });
    const byDate = (a, b) => String(b.createdAt).localeCompare(String(a.createdAt));
    const live = [...items].sort((a, b) => Number(!!a.revokedAt) - Number(!!b.revokedAt) || byDate(a, b));
    const uses = (c) => (Number.isInteger(c.uses) ? String(c.uses) : 'Not reported');
    return panel('Codes for many computers', html`${intro}${live.length
      ? table(['Name', fit('Environment'), fit('Created'), fit('Expires'), fit('Uses'), 'Devices', fit('State'), ''], live.map((c) => [
          html`<strong class="break">${c.name}</strong>`, ui.environment(c.environment), dateTime(c.createdAt),
          c.expiresAt ? dateTime(c.expiresAt) : 'No expiry', uses(c), devicesCell(c), codeState(c), codeActions(c),
        ]), 'Codes for many computers')
      : empty('No codes for many computers', 'Create one before you install the agent on several computers. Revoke it when the rollout is done.', create)}`,
    { id: 'enrollment-codes', count: live.length, actions: live.length ? create : '' });
  }

  /** Shows a new bulk code once. The code lives only in this dialog's text node and is cleared on close. */
  function showBulkCode(root, result) {
    const dialog = root.closest('dialog');
    put(root, html`<h2 id="modal-title">Code ${result.name}</h2>
      <p class="notice"><strong>Copy this code before closing.</strong> It cannot be shown again. Do not put it in a URL, command line, script or log.</p>
      <p><code class="break" id="bulk-code"></code></p><div class="actions"><button id="copy-bulk-code" type="button">Copy code</button></div>
      <dl class="definition"><div><dt>Environment</dt><dd>${ui.environment(result.environment)}</dd></div>
        <div><dt>Expires</dt><dd>${result.expiresAt ? dateTime(result.expiresAt) : html`No expiry<small>It works until you revoke it.</small>`}</dd></div></dl>
      <p>Enter the code only where agent setup asks for a code. Every computer that uses it appears in <strong>Agents</strong> as pending and waits for your review.</p>
      <div class="dialog-footer"><button type="button" class="primary" id="bulk-code-close">Close and discard the code</button></div>`);
    const code = $('#bulk-code', root);
    code.textContent = result.code;
    result.code = '';
    dialog.addEventListener('close', () => {
      code.textContent = '';
      if (root.contains(code)) put(root, '');
    }, { once: true });
    $('#copy-bulk-code', root).onclick = async () => {
      try { await navigator.clipboard.writeText(code.textContent); toast('Code copied.'); }
      catch { toast('Could not copy. Select the code and copy it before closing.'); }
    };
    $('#bulk-code-close', root).onclick = closeModal;
    $('#copy-bulk-code', root).focus?.();
  }

  V.actions.register('new-enrollment-code', () => {
    if (!may('manage') || api.isSample()) return;
    const root = openModal(html`<h2 id="modal-title">New code for many computers</h2>
      <p>Computers that enter this code ask to join the environment you choose. None of them gets work or keys until you confirm it.</p><div id="bulk-code-form"></div>`);
    const formRoot = $('#bulk-code-form', root);
    V.forms.mount(formRoot, {
      id: 'host-enrollment-code', submit: 'Create code',
      fields: [
        { name: 'name', label: 'Name', type: 'text', required: true, hint: 'Name the rollout, for example the site or the batch of computers.',
          validate: (v) => !v.trim() ? 'Name is required.' : [...v.trim()].length > NAME_MAX ? `Use at most ${NAME_MAX} characters.`
            : /^[A-Za-z0-9][A-Za-z0-9 ._-]*$/.test(v.trim()) ? '' : 'Start with a letter or digit. Use letters, digits, spaces, dots, hyphens or underscores.' },
        V.settingsFields.environment(),
        { name: 'lifetime', label: 'Expiry', type: 'radio', required: true, value: 'expires',
          options: [{ value: 'expires', label: 'Expires at a set time' }, { value: 'never', label: 'No expiry' }],
          hint: 'A code without expiry works until you revoke it.' },
        { name: 'expiresAt', label: 'Expires', type: 'text', inputType: 'datetime-local', required: true, hint: 'Use your local time.',
          showWhen: (v) => v.lifetime !== 'never',
          validate: (v) => new Date(v).getTime() > ui.clock.now() ? '' : 'Choose a time in the future.' },
      ],
      onSubmit(values) {
        const body = { name: values.name.trim(), environment: values.environment };
        if (values.lifetime !== 'never') body.expiresAt = new Date(values.expiresAt).toISOString();
        return api.call('createHostEnrollmentCode', { body });
      },
      async onSuccess(result) {
        if (!root.closest('dialog')?.open || $('#bulk-code-form', root) !== formRoot) {
          result.code = '';
          // A new dialog can reuse the same modal body. Never reveal the
          // previous form's response there or leave an unseen code active.
          try {
            await api.call('revokeHostEnrollmentCode', { params: { id: result.id } });
            toast('The dialog closed before the code appeared. The unused code was revoked.');
          } catch {
            toast('The dialog closed before the code appeared. Check Codes for many computers and revoke the unused code.');
          }
        } else showBulkCode(root, result);
        V.app.reload?.();
      },
    });
    const cancel = document.createElement('button');
    cancel.type = 'button'; cancel.textContent = 'Cancel'; cancel.onclick = closeModal;
    $('.form-actions', root)?.append(cancel);
  });

  V.actions.register('revoke-enrollment-code', (el) => {
    const c = V.current.data?.enrollmentCodes?.items?.find((item) => item.id === el.dataset.id);
    if (!c || c.revokedAt || !may('manage') || api.isSample()) return;
    V.approvals.perform({
      heading: `Revoke ${c.name}`, confirm: 'Revoke code', tone: 'danger', hasKey: false,
      body: html`${codeIdentity(c)}<p>This rejects pending requests made with this code and prevents new ones. Confirmed computers keep their access. Revocation cannot be undone.</p>`,
      request: () => ['revokeHostEnrollmentCode', { params: { id: c.id } }],
      done: 'Code revoked.', after: () => V.app.reload(),
    });
  });

  V.actions.register('delete-enrollment-code', (el) => {
    const c = V.current.data?.enrollmentCodes?.items?.find((item) => item.id === el.dataset.id);
    if (!c || !may('manage') || api.isSample()) return;
    const usable = !c.revokedAt && !codeExpired(c);
    const waiting = codeDevices(c).filter((d) => d.state === 'pending').length;
    V.approvals.perform({
      heading: `Delete ${c.name}`, confirm: 'Delete code', tone: 'danger', hasKey: false,
      body: html`${codeIdentity(c)}<p>${usable ? 'This revokes the code now.' : 'This code is already inactive.'}
        Deleting it rejects all pending requests.${waiting ? html` <strong>${waiting === 1 ? '1 device is' : `${waiting} devices are`} waiting for review.</strong>` : ''}</p>
        <p>Confirmed computers keep their access.${codeDevices(c).length ? ' Each computer that used this code still shows its name.' : ''} Deletion cannot be undone.</p>`,
      request: () => ['deleteHostEnrollmentCode', { params: { id: c.id } }],
      done: 'Code deleted.', after: () => V.app.reload(),
    });
  });

  // The data of the page Agents (views-systems.js).
  V.views.hosts = {
    async load() {
      // Bulk codes are an administrator's list. Other roles never ask for it, and sample mode has none.
      const codes = may('manage') && !api.isSample()
        ? api.call('hostEnrollmentCodes').then(({ items }) => ({ items: items || [] }), (error) => {
            if (error.status === 401 || error.updateHold) throw error;
            return { error: error.message };
          })
        : null;
      const [source, { alerts }, { connectionProfiles }, enrollmentCodes] =
        await Promise.all([...['hosts', 'alerts', 'connectionProfiles'].map((n) => api.call(n)), codes]);
      return { ...setupData(source), updates: source.agent_updates, alerts, connectionProfiles, enrollmentCodes };
    },
  };

  // ---- one host -------------------------------------------------------------------------------
  const observed = (iso) => (iso ? when(iso) : 'Not known');
  const updatePanel = (h, restoring) => {
    const updates = h.agent_updates;
    if (!updates) return '';
    const production = h.environment === 'production';
    const off = h.agent_update_policy === 'off';
    const exhausted = updates.policy_cause?.code === 'agent_update_retries_exhausted';
    const busy = ['queued', 'leased', 'downloaded'].includes(updates.latest?.state);
    const why = restoring ? 'Acknowledge the restore first.'
      : h.state !== 'active' ? 'Only an active computer can update.'
      : h.identity_ended ? 'The agent cannot connect.'
      : !h.agent_update_supported ? 'The running agent has not reported support for console updates.'
      : !updates.available_version || !updates.available_sha256 ? 'This release has no agent for this platform.'
      : updates.available_version === h.agent_version ? 'This computer is already on the available version.'
      : updates.policy_cause ? updates.policy_cause.sentence
      : busy ? 'An update for this computer is in progress.'
      : production && h.agent_update_policy === 'automatic' ? 'Set Manual to approve a specific update.' : '';
    const actions = html`
      ${!off && !exhausted && button(updateAgentLabel(h), { action: 'update-host-agent', data: { id: h.id }, allowed: may('manage') && !why, reason: may('manage') ? why : roleReason('manage') })}
      ${!exhausted && adminButton('How the agent is updated…', 'host-agent-update-policy', h.id)}`;
    return panel('Agent updates', html`<dl class="definition">
      <div><dt>Version in this release</dt><dd>${updates.available_version || 'Unavailable'}
        ${off && updates.update_available && html`<small>A newer release is available.</small>`}</dd></div>
      ${h.linux && updates.available_sha256 && html`<div><dt>Offered SHA-256</dt><dd><code class="break">${updates.available_sha256}</code>
        <small>Check the version and SHA-256 against a trusted release record. A root administrator must approve each version on this computer.</small>
        <code class="break">sudo vernimp-agent allow --update-sha256 HEX --update-version VERSION</code></dd></div>`}
      <div><dt>Update policy</dt><dd>${UPDATE_POLICY[h.agent_update_policy] || 'Unavailable'}
        ${production && h.agent_update_policy_source && html`<small>${h.agent_update_policy_source === 'override' ? 'Set for this computer' : 'Server default'}</small>`}
        ${off && html`<small>Updates are off on this computer.</small>`}
        ${updates.policy_cause && !exhausted && html`<small>${updates.policy_cause.sentence}</small>`}
        ${!production && h.agent_update_policy === 'automatic' && !updates.automatic_updates && html`<small>Automatic updates are off for lab and staging.</small>`}</dd></div>
      ${updates.latest && html`<div><dt>Last update</dt><dd role="status">${UPDATE_STATE[updates.latest.state]}<small>${updates.latest.automatic ? 'Automatic' : 'Manual'} · Version ${updates.latest.version} · ${when(updates.latest.updated_at)}</small>${updates.latest.cause && html`<small>${updates.latest.cause.sentence}</small>`}</dd></div>`}
    </dl>${exhausted && V.causes.block({ code: updates.policy_cause.code, summary: updates.policy_cause.sentence, severity: 'warning' }, {
      retry: button('Set to Manual…', { action: 'host-agent-update-policy', data: { id: h.id, policy: 'manual' },
        allowed: may('manage'), reason: roleReason('manage') }),
    })}`, { actions });
  };
  /** The open delivery alerts of this computer's consumers whose cause says that the computer holds the place. */
  const onHost = (c, connection) => !!connection && c.adapterType === connection.adapter &&
    (c.connectionProfileId ? c.connectionProfileId === connection.id : c.connection === `${connection.host}:${connection.port}`);
  const reportedHolds = (alerts, consumers, connection) => {
    if (!connection) return [];
    const own = new Map(consumers.filter((c) => onHost(c, connection)).map((c) => [c.id, c]));
    return alerts.filter((a) => a.state === 'open' && a.condition.startsWith('deploy_failed:') && own.has(a.objectId) && V.causes.holds(a.cause))
      .map((alert) => ({ alert, consumer: own.get(alert.objectId) }));
  };

  // ---- installed certificates ---------------------------------------------------------------------
  // What the host reported about each certificate is display text only: the fingerprint identifies it.
  // details missing means none were supplied (an older agent or inspection, or the report's size
  // budget); details {} means the agent looked and found nothing it may show. Every value is escaped
  // by html; anything that is not the documented type is left out rather than shown.
  const text = (v) => (typeof v === 'string' ? v.trim() : '');
  function reportedDetails(c) {
    if (c.details === undefined || c.details === null) return null;
    const d = typeof c.details === 'object' && !Array.isArray(c.details) ? c.details : {};
    const dns = Array.isArray(d.dns_names) ? d.dns_names.map(text).filter(Boolean) : [];
    const out = { name: text(d.name), issuer: text(d.issuer), dns, more: d.more_dns_names === true && dns.length > 0 };
    if (text(d.friendly_name)) out.friendly = text(d.friendly_name);
    if (text(d.common_name)) out.cn = text(d.common_name);
    out.empty = !out.name && !out.issuer && !dns.length && !out.friendly && !out.cn;
    return out;
  }
  const sameFingerprint = (a, b) => !!a && !!b && String(a).toLowerCase() === String(b).toLowerCase();
  const placeWords = (u) => html`<span class="break">${catalogueLabel(u.provider)} · ${String(u.place).replace(/(:\d+):$/, '$1')}</span>`;
  // Soonest expiry first, as on Certificates; a certificate without a reported expiry goes last.
  const byExpiry = (a, b) => (Date.parse(a.not_after) || Infinity) - (Date.parse(b.not_after) || Infinity);

  /** Filter text against one row: every word must appear; a fingerprint may be typed with colons or spaces. */
  function inventoryMatch(rowText, query) {
    const q = String(query || '').trim().toLowerCase();
    if (!q) return true;
    const t = String(rowText || '').toLowerCase();
    const compact = q.replace(/[\s:]/g, '');
    if (/^[0-9a-f]{8,}$/.test(compact) && t.replace(/[\s:]/g, '').includes(compact)) return true;
    return q.split(/\s+/).every((word) => t.includes(word));
  }
  let inventoryQuery = { host: '', value: '' };

  function installedCertificates(h, inventory, certs, knownVersions) {
    const discovery = inventory.result?.discovery;
    const reported = certs.map((c) => ({ c, d: reportedDetails(c) }));
    const issuer = ui.issuers(reported.map(({ d }) => d?.issuer));
    const noneNamed = reported.length > 0 && reported.every(({ d }) => d === null);
    const rows = [...reported].sort((x, y) => byExpiry(x.c, y.c)).map(({ c, d }) => {
      const known = knownVersions.get(String(c.fingerprint || '').toLowerCase());
      // Where the same inspection saw this certificate in use, so nobody compares fingerprints by eye.
      const uses = localUses(discovery).filter((u) => sameFingerprint(u.fingerprint, c.fingerprint)).concat(catalogueUses(discovery, c.fingerprint)).filter((u) => u.place !== REPLACED);
      const replaced = catalogueUses(discovery, c.fingerprint).some((u) => u.place === REPLACED) && NOT_USED;
      const units = h.linux ? (h.observations?.bindings || []).filter(({ binding, result, job_id }) =>
        inventory.job_id && job_id === inventory.job_id && binding?.params?.unit && sameFingerprint(result?.fingerprint, c.fingerprint) &&
        c.paths?.includes(certificatePath(binding.params))) : [];
      const configured = linuxUses(h, c.fingerprint).filter(({ s, u }, i, all) => all.findIndex((x) => x.s === s && (u.container || x.u.unit === u.unit)) === i &&
        !units.some((b) => b.binding.params.unit === linuxUnit(s, u)));
      const places = [...uses.map((u) => windowsPlace(h, u)), ...configured.map(({ s, u }) => linuxPlace(s, u))].filter(Boolean);
      const names = d === null
        ? html`<span class="muted">Name not reported</span>`
        : d.empty
          ? html`<span class="muted">No name to show</span><small>The computer found no name it may show for this certificate.</small>`
          : html`${d.friendly && html`<strong class="break">${d.friendly}</strong><small>Windows friendly name</small>`}
            ${d.cn ? html`<div class="break">CN ${d.cn}</div>` : d.name ? html`<strong class="break">${d.name}</strong>` : html`<span class="muted">No subject name</span>`}
            ${d.issuer && html`<small>Issuer: ${issuer(d.issuer)}</small>`}
            ${d.dns.length > 0 && html`<small class="break">DNS: ${d.dns.join(', ')}${d.more && html` <span title="The certificate has more DNS names than the computer reports.">+ more</span>`}</small>`}`;
      const record = known
        ? html`<small class="installed-record">VERNIMP certificate: <a href="#certificates/${encodeURIComponent(known.id)}">${known.name}</a>, version ${known.number}</small>`
        : html`<small class="installed-record muted">No version of the places on this computer</small>`;
      const paired = known?.bindings?.length > 0 && html`<small class="installed-record">Place in VERNIMP: ${known.bindings.map((b, i) =>
        html`${i > 0 && ', '}<a href="#consumers/${encodeURIComponent(b.consumerId)}?binding=${encodeURIComponent(b.bindingId)}">${b.consumer}</a>`)}</small>`;
      return [
        html`<span class="visually-hidden">Reported by the computer: </span>${names}${record}
          <span class="installed-fingerprint">${h.linux ? 'SHA-256 ' : html`<span class="visually-hidden">Fingerprint </span>`}${ui.fingerprint(c.fingerprint)}</span>${c.paths?.map((path) => html`<small><code class="break">${path}</code></small>`)}`,
        html`${units.map((b) => html`<span class="break">${b.binding.params.unit}</span><small>Read ${when(b.observed_at)}</small>`)}
          ${uses.map((u) => html`${placeWords(u)}<br>`)}${configured.map(({ s, u }) => html`<div class="break">${s.label}${!linuxNoUnit(u) && (!u.container && u.unit || s.unit) && ` · ${!u.container && u.unit || s.unit}`}</div>`)}
          ${!uses.length && !units.length && !configured.length && (h.linux ? html`<span class="muted">No service reference reported</span>`
            : discovery ? html`<span class="muted">Not seen at a service</span>` : html`<span class="muted">Not reported</span>`)}${replaced && html`<small>${replaced}</small>`}${paired}
          ${h.id && inventory.job_id && /^[a-f0-9]{64}$/i.test(c.fingerprint) && may('read') && !api.isSample() && html`<div class="actions">
            ${may('manage') && html`<a href="${manageHref(h, places.length === 1 && places[0])}">Manage with VERNIMP<span class="visually-hidden"> for ${partial(c.fingerprint)}</span></a>`}
            <a href="${reviewHref(h, c.fingerprint)}">See dependencies<span class="visually-hidden"> of ${partial(c.fingerprint)}</span></a></div>`}${!known && (uses.length > 0 || configured.length > 0 || certificateState(h, c.fingerprint)?.state === 'unsure') && certificateWatch(h, c.fingerprint, d?.cn || d?.name || partial(c.fingerprint), [...uses.map((u) => u.provider), ...configured.map(({ s }) => s.id)], d?.issuer)}`,
        c.not_after ? html`${when(c.not_after)}${(uses.length > 0 || !replaced) && expiryNote(h, c.fingerprint, c.not_after)}`
          : html`<span class="muted">Not reported</span>`,
      ];
    });
    const filter = certs.length > 5 && html`<div class="list-filter installed-filter">
        <label class="visually-hidden" for="installed-filter">Filter installed certificates</label>
        <input id="installed-filter" type="search" placeholder="Filter by name, issuer, DNS name, or fingerprint" autocomplete="off" spellcheck="false" aria-describedby="installed-filter-count" />
        <span class="muted" id="installed-filter-count" role="status"></span></div>`;
    return html`<p>Read ${when(inventory.observed_at)}.${certs.length > 0 && ` ${certs.length === 1 ? 'One certificate' : `${certs.length} certificates`}, soonest expiry first.`}</p>
      ${certs.length > 0 && html`<p class="muted" id="installed-note">${h.linux
        ? 'The agent can also find files installed outside VERNIMP. A unit appears here when its place or its service configuration names this certificate.'
        : 'Name, issuer and DNS names are as the computer reported them. The fingerprint identifies each certificate; “VERNIMP certificate” is the version VERNIMP issued with that fingerprint.'}</p>`}
      ${noneNamed && html`<p class="notice" id="installed-unnamed">Names were not part of this inspection. Inspect the computer again: an agent that supports it then reports each certificate’s name, issuer and DNS names. Older agents report fingerprints only.</p>`}
      ${certs.length ? html`${filter}<div id="installed-certificates">${table(['Certificate', h.linux ? 'Service references' : 'Used by', fit('Expires')], rows, 'Certificates the computer reported')}</div>
          <p id="installed-filter-empty" hidden>No installed certificate matches the filter. <button type="button" class="link" id="installed-filter-clear">Clear filter</button></p>`
        : h.linux ? html`<p>No certificates were reported in the allowed PEM files. Check the local delivery scope below.</p>`
          : html`<p>The computer reported no certificates.</p>`}`;
  }

  /** Filters the installed certificates as people type; the text is kept while the page refreshes. */
  function bindInventoryFilter(main, hostId) {
    const input = main.querySelector('#installed-filter');
    if (!input) return;
    const rows = [...main.querySelectorAll('#installed-certificates tbody tr')];
    const count = main.querySelector('#installed-filter-count');
    const none = main.querySelector('#installed-filter-empty');
    const apply = () => {
      let shown = 0;
      for (const row of rows) {
        const match = inventoryMatch(row.textContent, input.value);
        row.hidden = !match;
        if (match) shown++;
      }
      count.textContent = input.value.trim() ? `${shown} of ${rows.length}` : '';
      none.hidden = shown > 0;
    };
    if (inventoryQuery.host === hostId) input.value = inventoryQuery.value;
    input.addEventListener('input', () => {
      inventoryQuery = { host: hostId, value: input.value };
      apply();
    });
    main.querySelector('#installed-filter-clear').onclick = () => {
      input.value = '';
      inventoryQuery = { host: hostId, value: '' };
      apply();
      input.focus();
    };
    apply();
  }
  V.hostInventory = { LINUX_STATUS, reportedDetails, inventoryMatch, usageReport, catalogue, mailWords, mailOf, adoptionRows: (data) => adoptionRows(data) };

  // A review is tied to one immutable inspection ID and SHA-256. A subject
  // name alone can never connect an installed certificate to a service.
  const belongsTo = (c, profile) => !!profile?.id && c.connectionProfileId === profile.id && c.adapterType === profile.adapter;
  const selectorKey = (b) => JSON.stringify([b.kind, Object.keys(b.params || {}).sort()
    .filter((key) => !(b.kind === 'iis' && key === 'option.iis_ssl_mode' && b.params[key] === 'Auto'))
    .map((key) => [key, b.params[key]])]);

  // Discovery descriptions are untrusted. Only recognise the complete formats
  // emitted by the agent. These are form suggestions, never binding requests.
  function windowsSuggestion(use, host) {
    const place = text(use.place);
    const portOK = p => /^[1-9]\d{0,4}$/.test(p) && Number(p) <= 65535;
    const ipOK = ip => {
      if (ip === '*') return true;
      if (!(ip.includes(':') ? /^[\da-f:]+$/i : /^\d{1,3}(?:\.\d{1,3}){3}$/).test(ip)) return false;
      try {
        const name = ip.includes(':') ? '[' + ip + ']' : ip;
        return new URL('https://' + name).hostname === name;
      } catch { return false; }
    };
    switch (use.provider) {
      case 'iis': {
        const m = /^([a-zA-Z0-9][a-zA-Z0-9 _.-]{0,63}) (\*|[\d.]+|\[[a-fA-F0-9:]+\]):(\d+):([a-zA-Z0-9.-]*)$/.exec(place);
        if (!m || m[1] !== m[1].trim() || !portOK(m[3])) return;
        const ip = m[2].replace(/^\[|\]$/g, '').toLowerCase();
        const hostname = m[4].toLowerCase();
        if (!ipOK(ip) || (hostname && !hostNameOK(hostname))) return;
        return { params: { site: m[1], ip, port: m[3], hostname }, port: m[3] };
      }
      case 'winrm_https': {
        const m = /^(\*|IP:([\da-fA-F:.]+)):(\d+)$/.exec(place);
        if (m && portOK(m[3]) && (!m[2] || ipOK(m[2]))) return { params: { address: m[1] }, port: m[3] };
        return;
      }
      case 'rds_role': {
        const m = /^RDS (RDWebAccess|RDRedirector|RDPublishing) deployment$/.exec(place);
        if (m) return { params: { role: m[1] } };
        return;
      }
      case 'ldaps':
        if (place.toLowerCase() === 'local tls ' + host.hostname.toLowerCase() + ':636')
          return { params: { dc_fqdn: host.hostname } };
        return;
      case 'rdgw': {
        const m = /^RD Gateway HTTPS (\d+) RPC \d+$/.exec(place);
        return { params: {}, port: m && portOK(m[1]) ? m[1] : undefined };
      }
      case 'http_sys_app': {
        const m = /^(ip ([\d.]+|\[[a-f\d:]+\])|sni ([a-zA-Z\d.-]+)):(\d+) app ([a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12})$/.exec(place);
        const address = m && (m[3]?.toLowerCase() || m[2].replace(/^\[|\]$/g, ''));
        if (!m || !portOK(m[4]) || !(m[3] ? hostNameOK(address) : ipOK(address))) return;
        return { params: { address, port: m[4], app_id: m[5] }, port: m[4] };
      }
      case 'sql_server': {
        const m = /^Instance ([A-Za-z_#][A-Za-z0-9_#$]{0,15})$/.exec(place);
        // Named instances have no fixed port.
        return m ? { params: { instance: m[1] }, port: m[1] === 'MSSQLSERVER' ? '1433' : undefined } : undefined;
      }
      case 'reporting_services': {
        // One binding covers every application of the report server.
        const m = /^([A-Za-z0-9_]{1,64}) [A-Za-z0-9]{1,64} \S.*:(\d{1,5})$/.exec(place);
        return m ? { params: { instance: m[1] }, port: m[2] } : undefined;
      }
      case 'adfs': {
        // One binding covers the farm. The form asks for its servers. The other uses renew elsewhere.
        const m = /^TLS ([a-zA-Z\d.-]+):(\d+)$/.exec(place);
        return m && portOK(m[2]) && hostNameOK(m[1].toLowerCase()) ? { params: {}, port: m[2], sni: m[1].toLowerCase() } : undefined;
      }
      case 'nps': return policyReason(host, use) ? undefined : { params: { policy: use.policy } };
      case 'exchange': return !isMail({ place: use.label || use.place }) || mailReason(host) ? undefined : { params: { 'option.replaces': String(use.fingerprint).toLowerCase() } };
      case 'sstp': return { params: {}, port: '443' };
      case 'wmsvc': return { params: {}, port: /^Port (\d{1,5})$/.exec(place)?.[1] };
      case 'rdp_listener': return { params: {} };
    }
  }

  // Delivery options, secret references and key paths don't identify a
  // listener. Never put them into a proposed binding or navigation state.
  function serviceKey({ kind, params = {} }) {
    const fields = { iis: ['site', 'ip', 'port', 'hostname'], winrm_https: ['address'], rds_role: ['role'], http_sys_app: ['address', 'port', 'app_id'], sql_server: ['instance'], reporting_services: ['instance'], nps: ['policy'] };
    const parts = roleKeys.includes(kind)
      ? (fields[kind] || []).map(k => k === 'policy' ? params?.[k] : text(params?.[k]).toLowerCase())
      : [params?.unit || '', certificatePath(params)];
    return JSON.stringify([kind, ...parts]);
  }

  function adoptionRows({ host, leaf, services, adapter }) {
    const { inventory, bindings } = host.observations;
    const discovery = inventory.result.discovery;
    const linux = host.linux;
    const rows = new Map();
    const local = services.flatMap(c => c.bindings.map(b => ({ c, b })));
    function add(kind, label, suggestion, reason, shared, more = {}) {
      const manifest = adapter.binding_kinds?.find(k => k.kind === kind && k.agent_platform === (linux ? 'linux' : 'windows'));
      if (!manifest) reason = 'VERNIMP cannot deliver to this service on this computer.';
      else if (!linux && host.windows_role_report === 'blocked') reason = 'Delivery to Windows services is stopped on this computer. To allow it again, a local administrator runs VERNIMP-Setup.exe there.';
      const params = suggestion?.params || {};
      const key = suggestion ? serviceKey({ kind, params }) : JSON.stringify([kind, label, reason, more.seen]);
      const paired = suggestion ? local.find(({ b }) => serviceKey(b) === key) : undefined;
      const previous = rows.get(key);
      if (previous) {
        previous.shared ||= shared;
        if (!previous.port) previous.port = suggestion?.port;
        return;
      }
      rows.set(key, { key, kind, label, params, port: suggestion?.port, shared, reason, paired, ...more });
    }
    const configured = linuxUses(host, leaf.fingerprint);
    for (const { s, u } of configured) {
      const label = [u.container ? `Container ${u.container}` : linuxUnit(s, u), u.certificate].filter(Boolean).join(' · ') || linuxStates[s.state] || 'No unit';
      const blocked = (u.blockers || []).map((b) => linuxBlocker(s, b)).join(' ') + (hasHostSteps(s, u) ? ' The page of the computer has the steps.' : '');
      if (!u.kind || !linuxUnit(s, u) || !u.certificate) {
        // Without a binding kind the service is only explained.
        const key = JSON.stringify(['service', s.id, label]);
        rows.set(key, { key, kind: '', service: s.label, label, params: {}, reason: blocked || linuxBlockers.unresolved, access: linuxAccess(host, s, u) });
        continue;
      }
      const { params, fill, reason, port, sni, note } = linuxSuggestion(s, u);
      add(u.kind, label, { params, port }, blocked || reason, false, { service: s.label, fill, sni, note, access: linuxAccess(host, s, u) });
    }
    const apps = catalogueUses(discovery, leaf.fingerprint).filter((u) => V.model.CATALOGUE_KINDS.includes(u.provider));
    // What the settings of Exchange mean names every service, also a send connector, which no port shows.
    const plan = discovery?.services?.find((s) => s.service === 'exchange')?.plan;
    const mail = plan ? plan.filter((s) => s.certificates.some((fp) => sameFingerprint(fp, leaf.fingerprint)))
      : apps.filter((u) => u.provider === 'exchange').map((u) => ({ ...u, place: u.label })).filter(isMail);
    for (const use of [...localUses(discovery), ...(linux ? [] : apps)]) {
      if (!apps.includes(use) && !sameFingerprint(use.fingerprint, leaf.fingerprint)) continue;
      if (use.provider === 'exchange') {
        if (!mail.length) rows.set(use.place, { key: use.place, kind: '', service: catalogue.exchange[0], label: use.place, params: {}, reason: plan ? 'By the settings of Exchange, no mail service uses this certificate now.' : 'The inspection saw no connector, IMAP or POP with this certificate.' });
        continue;
      }
      // Windows also lists the registration behind the port of a service that is named itself.
      const port = use.provider === 'http_sys' && /:(\d+)$/.exec(text(use.place))?.[1];
      if (port && [...(discovery?.uses || []), ...apps].some((o) => !['http_sys', 'exchange'].includes(o.provider) && sameFingerprint(o.fingerprint, use.fingerprint) && text(o.place).split(/\D+/).includes(port))) continue;
      // The service list names the same connector with its unit.
      if (use.provider === 'tomcat' && configured.some(({ s }) => s.id === 'tomcat')) continue;
      const kind = use.provider;
      const policy = kind === 'nps' && policyReason(host, use);
      const suggested = !linux && roleKeys.includes(kind) && windowsSuggestion(use, host);
      const reason = !apps.includes(use) && !['read', 'partial', 'truncated'].includes(discovery.coverage?.[kind])
        ? 'Inspection incomplete. Inspect the computer again.'
        : !suggested ? kind === 'ldaps' ? /:3269$/.test(text(use.place)) ? 'The global catalog uses the certificate of LDAPS on port 636.' : 'Only an identified local listener on port 636 can be selected.'
          : kind === 'adfs' ? 'AD FS manages its token certificates itself. The service communications certificate follows the TLS certificate if both are the same one.'
          : policy || 'The exact destination is unknown. Check the configuration on the computer.' : '';
      add(kind, use.place, suggested, reason, use.shared, { note: siteNote(discovery, use), ...(suggested?.sni && { sni: suggested.sni }), ...(use.label && { seen: use.label }) });
    }
    // One place for all of them: they change together.
    if (mail.length && !linux) add('exchange', mail.map(mailWords).join(', '), { params: { 'option.replaces': leaf.fingerprint.toLowerCase() }, port: mailPort(mail) },
      mailReason(host) || (plan ? '' : 'The last inspection does not list every connector of Exchange. Open the computer and choose Inspect now.'), false, { uses: mail });
    for (const read of bindings || []) {
      if (read.kind !== 'read_binding' || read.job_id !== inventory.job_id || !read.binding ||
          !sameFingerprint(read.result?.fingerprint, leaf.fingerprint)) continue;
      const { kind, params = {} } = read.binding;
      if (!linux && !roleKeys.includes(kind)) continue;
      if (linux && (!params?.unit || !leaf.paths?.includes(certificatePath(params)))) continue;
      const allowed = !linux || (linux.units?.includes(params.unit) &&
        (kind !== 'pkcs12_unit' || linux.pkcs12_units?.includes(params.unit)) &&
        (kind !== 'openclaw_gateway' || linux.openclaw_units?.includes(params.unit)) &&
        (kind !== 'unchecked_unit' || linux.unchecked_units?.includes(params.unit)));
      const keys = linux ? ['unit', 'certificate_path', 'fullchain_path', 'combined_path', 'pkcs12_path']
        : ['site', 'ip', 'port', 'hostname', 'role', 'address', 'app_id', 'dc_fqdn', 'instance', 'nodes', 'policy'];
      const safe = Object.fromEntries(keys.filter(k => typeof params?.[k] === 'string').map(k => [k, params[k]]));
      const fields = adapter.binding_kinds?.find(k => k.kind === kind)?.params || [];
      const reason = !allowed ? 'The unit is outside the computer’s allowed services.'
        : !linux && fields.some(k => !Object.hasOwn(safe, k)) ? 'The last reading does not name the place completely.' : '';
      add(kind, Object.values(safe).filter(Boolean).join(' · ') || 'Reading of the place', { params: safe, port: safe.port }, reason, read.result.shared);
    }
    return [...rows.values()];
  }

  const availableCertificate = (c, host) => c.id && !c.paused && !c.archived && V.model.keyReaches(c, host.connection_profile_id) &&
    !['revoked', 'expired'].includes(c.state) && (!c.notAfter || Date.parse(c.notAfter) > ui.clock.now());
  const openServices = data => (data.rows || []).filter(r => !r.reason && !r.paired);
  const localConsumers = data => data.services.filter(c => !c.paused && !c.systemManaged &&
    (!c.agentPlatform || c.agentPlatform === (data.host.linux ? 'linux' : 'windows')));

  async function loadCertificateReview({ id, fingerprint, inspection }) {
    if (!may('read') || api.isSample()) return { stale: true };
    const get = (name, id) => api.call(name, { params: { id } });
    const host = await get('hostCertificateReview', id);
    const inventory = host.observations?.inventory;
    const matches = (inventory?.result?.certificates || []).filter((c) => typeof c.fingerprint === 'string' && sameFingerprint(fingerprint, c.fingerprint));
    if (host.id !== id || host.observations?.host_id !== id || !inspection || inspection !== inventory?.job_id ||
        !/^[a-f0-9]{64}$/i.test(fingerprint) || matches.length !== 1) return { host, stale: true };
    const leaf = matches[0];
    const map = host.certificateMatches;
    const ids = map?.[fingerprint.toLowerCase()] ?? [];
    const partial = { host, leaf, incomplete: true, services: [], records: [] };
    if (!map || typeof map !== 'object' || Array.isArray(map) || !Array.isArray(ids) ||
        ids.some((id) => !id || typeof id !== 'string')) return partial;
    try {
      const [job, { connectionProfiles }, { consumers }, { adapters }, records] = await Promise.all([
        get('job', inspection), api.call('connectionProfiles'), api.call('consumers'), api.call('adapters'),
        Promise.all(ids.map((cert) => get('certificateWithDestinations', cert))),
      ]);
      const profile = connectionProfiles.find((p) => p.id === host.connection_profile_id);
      const adapter = adapters.find((a) => a.type === profile?.adapter && a.capabilities?.async_external_actor);
      const local = consumers.filter((c) => belongsTo(c, profile));
      const services = await Promise.all(local.map((c) => get('consumer', c.id)));
      if ((host.connection_profile_id && !profile) || services.some((c, i) => c.id !== local[i].id || !belongsTo(c, profile) || !Array.isArray(c.bindings)) ||
          records.some((r, i) => r.id !== ids[i] || r.archived || !r.versions?.some((v) => sameFingerprint(v.fingerprint, fingerprint)) ||
            !Array.isArray(r.destinations) || r.totalBindings !== r.destinations.reduce((n, c) =>
              n + c.bindings.filter((b) => b.certificateId === r.id).length, 0))) return partial;
      const complete = job.id === inspection && job.kind === 'inspect_host' && job.subjectType === 'worker_host' &&
        job.subjectId === host.id && readApartFromHeld(job);
      const data = { host, leaf, profile, adapter, records, services, complete };
      if (may('manage') && complete && host.state === 'active' && adapter && Date.parse(inventory.observed_at) <= ui.clock.now()) {
        data.rows = adoptionRows(data);
        if (openServices(data).length) {
          try {
            const { certificates } = await api.call('certificates');
            if (Array.isArray(certificates)) data.certificates = certificates;
          } catch (error) {
            if (error.status === 401 || error.updateHold) throw error;
          }
        }
      }
      return data;
    } catch (error) {
      if (error.status === 401 || error.updateHold) throw error;
      return partial;
    }
  }

  function managedDependencies({ records, services, profile, rows }, leaf, reads) {
    // A pairing is distinct from an inspection read and from a live probe.
    // Keep a single row per binding, even when more than one fact applies.
    const affected = new Map();
    const add = (c, b, fact) => {
      const key = JSON.stringify([c.id, b.id]);
      if (!affected.has(key)) affected.set(key, { c, b, facts: [] });
      affected.get(key).facts.push(fact);
    };
    for (const record of records) for (const c of record.destinations) for (const b of c.bindings) {
      if (b.certificateId === record.id) add(c, b, 'Paired with this certificate record');
    }
    const selected = new Set(reads.map((o) => selectorKey(o.binding)));
    for (const c of services) for (const b of c.bindings || []) {
      if (selected.has(selectorKey(b))) add(c, b, 'Same selector and fingerprint in this inspection');
      const evidence = V.model.dependencyEvidence(b, ui.clock.now());
      const { place, rollback, superseded, recorded } = evidence;
      const matches = (fp) => sameFingerprint(fp, leaf.fingerprint);
      if (!b.endpoints?.length && !superseded && matches(place?.configuredFingerprint) && recorded(place.configuredReadAt))
        add(c, b, html`Configured ${when(place.configuredReadAt)}`);
      for (const e of b.endpoints || []) {
        if (e.bindingId && e.bindingId !== b.id) continue;
        const name = V.model.addressOf(e) + (e.sni && e.sni !== e.host ? ' · SNI ' + e.sni : '');
        if (!superseded && matches(e.configuredFingerprint) && recorded(e.configuredReadAt))
          add(c, b, html`${name} · Configured ${when(e.configuredReadAt)}`);
        if (V.model.noLiveCheck(b) || place?.readBackOnly) continue;
        const { probe, problem } = evidence.liveCheck(e);
        if (!problem && matches(probe.servedFingerprint)) {
          add(c, b, html`${name} · ${rollback ? 'Observed after rollback' : 'Served'} ${when(probe.checkedAt)}`);
          continue;
        }
        // Earlier observations are useful when retiring a certificate. Do
        // not attribute a failed check or an unrelated listener to it.
        const earlier = [probe, e].find((o) => o && !o.error && o.chainResult !== 'unreachable' &&
          matches(o.servedFingerprint) && recorded(o.checkedAt));
        if (earlier) add(c, b, html`${name} · Historical check ${when(earlier.checkedAt)}<small>${problem || 'Different certificate after rollback'}</small>`);
      }
    }
    for (const { paired } of rows || []) {
      if (paired && !affected.has(JSON.stringify([paired.c.id, paired.b.id])))
        add(paired.c, paired.b, 'Service settings match the inspection. Check the installed version separately.');
    }
    return [...affected.values()].map(({ c, b, facts }) => [
      html`<a href="#consumers/${encodeURIComponent(c.id)}?binding=${encodeURIComponent(b.id)}">${c.name} · ${b.label || b.kind}</a>
        <small>${belongsTo(c, profile) ? 'On this computer' : 'Other destination'}${c.paused && ' · Paused'}</small>`,
      html`<a href="#certificates/${encodeURIComponent(b.certificateId)}">${b.certificateName || b.certificateId}</a>`,
      html`${facts.map((fact) => html`<div class="break">${fact}</div>`)}`,
    ]);
  }

  function installedVersion(data, certificate) {
    const record = data.records.find(r => r.id === certificate.id);
    const versions = record?.versions.filter(v => sameFingerprint(v.fingerprint, data.leaf.fingerprint)) || [];
    return versions.find(v => v.number === certificate.currentVersion) || versions[0];
  }

  function renewalPlan(data, c) {
    const version = installedVersion(data, c);
    const manual = c.renewalSource === 'manual';
    const gap = { both: 'renewal and delivery', renew: 'renewal', deliver: 'delivery' };
    return html`<p class="break"><strong>${c.name}</strong> · ${c.caProfile || 'See issuer on certificate'} · ${c.environment}
      <br>${!version ? 'Replacement. The installed certificate and its key stay on the computer.'
        : version.number === c.currentVersion ? 'Current version ' + version.number + ' matches. Reuse this record without a new order.'
        : 'Earlier version ' + version.number + ' matches. The record now points to version ' + c.currentVersion + '. Check before delivery.'}
      <br>Certificate names · ${c.names?.join(', ') || 'Not reported'}
      <br>${manual ? 'CSR preparation' : 'Renewal'} · ${ui.certificateSchedule(c)}. ${V.views.certificate.renewalTiming(c)}
      ${manual ? 'Send each CSR to your CA and upload the signed chain.'
        : c.acmePreauthorizedOnly ? 'The CA must still recognize every name at renewal. VERNIMP makes no DNS changes.'
        : c.dnsProfiles?.length > 0 && html`DNS validation · ${c.dnsProfiles.map(p => p.name).join(', ')}.`}
      ${gap[c.approvalGap] && html`<br>Standing approval needed for ${gap[c.approvalGap]} by ${when(c.approvalNeededBy)}.`}
    </p>`;
  }

  function savedSteps(data, saved) {
    const binding = saved.bindingId && data.services.find(c => c.id === saved.consumer)?.bindings
      .find(b => b.id === saved.bindingId && b.certificateId === saved.certificate);
    return html`<div role="status" tabindex="-1" id="adoption-saved" class="break">
      <p><strong>${saved.binding ? html`Place saved for ${saved.label}.`
        : saved.manual ? 'Request saved.' : 'Certificate defined.'}</strong>
        ${!saved.binding && 'Review the selected services one place at a time.'}
        ${saved.manual ? saved.unissued ? 'Download the CSR and return the signed chain on the certificate page. Repeat at each renewal.'
          : 'Check when the next CSR is due. Arrange signing and upload the chain each time.'
          : html`${saved.unissued ? 'Review the first issue separately. Issuing can start delivery to existing places.' : 'Review the current version before delivery.'}
            Check the renewal schedule and any required standing approval for the intended places.`}
        After delivery, use Check live.</p>
      <div class="actions"><a href="#certificates/${encodeURIComponent(saved.certificate)}">Open certificate</a>
        ${binding && html`<a href="#consumers/${encodeURIComponent(saved.consumer)}?binding=${encodeURIComponent(binding.id)}">Open the saved place</a>`}</div>
    </div>`;
  }

  // Keep the checklist in memory only, scoped to this navigation. A refresh
  // preserves choices but always derives completion from the server.
  const selections = new WeakMap();
  function adoptionPanel(data, route) {
    const { host, rows, certificates, records } = data;
    if (!rows) return html`<p>Check that the computer is active, connected and has a successful inspection with a valid time.</p>`;
    const saved = selections.get(route)?.saved;
    const available = openServices(data);
    const reportedRoles = host.windows_role_report?.split(':')[1];
    const consumers = localConsumers(data);
    const offered = (certificates || []).filter((c) => availableCertificate(c, data.host)).map(c => {
      const version = installedVersion(data, c);
      const current = version && version.number === c.currentVersion;
      const label = current ? 'Matches this fingerprint · Current version ' + c.currentVersion
        : version ? 'Earlier version ' + version.number + ' installed · Current version ' + c.currentVersion
        : c.currentVersion ? 'Replacement · Version ' + c.currentVersion : 'Not issued yet';
      return { c, label, priority: current ? 0 : version ? 1 : 2 };
    }).sort((a, b) => a.priority - b.priority);
    return html`<div id="adoption" tabindex="-1">
      <div id="adoption-list">
        ${saved && savedSteps(data, saved)}
        ${records.length ? html`<p class="break"><strong>Known fingerprint</strong> · ${records.map(c => {
          const v = installedVersion(data, c);
          return html`<a href="#certificates/${encodeURIComponent(c.id)}">${c.name}</a> · ${v.number === c.currentVersion
            ? 'Current version ' + v.number : 'Earlier version ' + v.number + ', now version ' + c.currentVersion}. `;
        })}Review the existing record before defining a replacement.</p>`
          : html`<p><strong>Unknown fingerprint</strong> · No visible, unarchived record matches.
            ${available.length > 0 && 'To replace an external certificate, choose a managed certificate, compare issuers or request manual signing.'}
            This review leaves the installed key on the computer.</p>`}
        ${host.mode !== 'deliver' && html`<p class="notice">This computer is inspect only. An administrator must allow delivery separately.</p>`}
        ${!host.linux && html`<p>${reportedRoles ? html`Windows roles reported for delivery · ${roleNames(reportedRoles)}.`
          : 'Check allowed Windows service roles on the computer before delivery.'} Saving a place does not change what the computer allows.</p>`}
        ${rows.some(r => r.paired || r.reason) && html`<ul class="plain">${rows.filter(r => r.paired || r.reason).map(r =>
          html`<li class="break"><strong>${r.service || providerLabels[r.kind] || V.model.placeLabel(r)}</strong> · ${r.label}
            <small>${r.paired ? html`Already managed · ${r.paired.c.name} · ${r.paired.b.certificateName || r.paired.b.certificateId}${r.paired.c.paused && ' · Paused'}` : r.reason}</small></li>`)}</ul>`}
        ${!available.length ? html`<p>No open services with an identified destination. Review the references and affected places below.</p>`
          : !certificates ? html`<p role="alert">Couldn’t load certificate choices. Reload before continuing.</p>`
          : !consumers.length && data.services.length ? html`<p>The groups on this computer are paused or cannot take these services. Review them on the page of the computer.</p>`
          : html`<fieldset><legend>Open services on ${host.hostname}</legend>
            <p>Choose one or more services. Review each place separately. Saving a place permits this computer to receive the private key.</p>
            ${available.map((r, i) => html`<label class="check">
              <input type="checkbox" name="adopt-service" value="${i}" />
              <span class="break"><strong>${r.service || V.model.placeLabel(r)}</strong> · ${r.label}
                ${r.shared && html`<small>Shared registration. Check the other listeners before delivery.</small>`}
                ${r.note && html`<small>${r.note}</small>`}</span></label>`)}
          </fieldset>
          ${consumers.length ? html`<div class="field"><label for="adoption-consumer">Add the places to</label>
            <select id="adoption-consumer">${consumers.length > 1 && html`<option value="">Choose a group…</option>`}
              ${consumers.map(c => html`<option value="${c.id}">${c.name} · ${c.environment}</option>`)}
              <option value="${ANOTHER_CONSUMER}">New group…</option></select></div>`
            : html`<p>Set up this computer for deliveries before you add places.</p>`}
          <div class="field"><label for="adoption-source">Certificate for the selected services</label>
            <select id="adoption-source" aria-describedby="adoption-names"><option value="">Choose a certificate or issuer…</option>
              ${offered.map(({ c, label }) => html`<option value="cert:${c.id}">${c.name} · ${c.environment} · ${label}</option>`)}
              <option value="certificate-new">Compare issuers for a replacement…</option>
              <option value="manual-certificate-new">Create a manual CSR…</option>
            </select>
            <p class="hint">${!offered.length && 'No available certificate. '}Paused, expired, revoked and key-restricted certificates are excluded. Check that the names cover every service.</p>
          </div>
          <div id="adoption-names" aria-live="polite" class="break"></div>
          <p id="adoption-count" role="status" tabindex="-1"></p>
          <div class="actions"><button type="button" class="primary" id="adoption-next" disabled>Review next service…</button></div>`}
      </div>
      <div id="adoption-step" hidden></div>
    </div>`;
  }

  function suggestedNames(leaf) {
    const details = reportedDetails(leaf);
    const names = details?.dns.length ? details.dns : [details?.cn];
    return [...new Set(names.filter(Boolean).map(n => n.toLowerCase().replace(/\.$/, ''))
      .filter(n => !/^\d+(?:\.\d+){3}$/.test(n) && hostNameOK(n.replace(/^\*\./, ''))))];
  }

  const ANOTHER_CONSUMER = '+new';
  function bindAdoption(main, data, route) {
    const next = $('#adoption-next', main);
    if (!next || !may('manage') || api.isSample()) return;
    const list = $('#adoption-list', main);
    const step = $('#adoption-step', main);
    const count = $('#adoption-count', main);
    const consumer = $('#adoption-consumer', main);
    const source = $('#adoption-source', main);
    const boxes = [...list.querySelectorAll('[name="adopt-service"]')];
    const rows = openServices(data);
    const state = selections.get(route) || { selected: new Set() };
    selections.set(route, state);
    if (state.consumer && consumer && localConsumers(data).some(c => c.id === state.consumer)) consumer.value = state.consumer;
    if (state.source) source.value = state.source;
    for (const box of boxes) box.checked = state.selected.has(rows[box.value].key);
    const update = () => {
      state.selected = new Set(boxes.filter(b => b.checked).map(b => rows[b.value].key));
      state.source = source.value;
      state.consumer = consumer?.value;
      const chosen = data.certificates.find(c => state.source === 'cert:' + c.id);
      put($('#adoption-names', main), chosen ? renewalPlan(data, chosen)
        : source.value === 'manual-certificate-new' ? 'VERNIMP prepares a fresh CSR before expiry. You arrange signing and upload the chain each time.'
        : source.value === 'certificate-new' ? 'Review name coverage, proof and renewal before defining a replacement. Issuance is separate.' : '');
      const row = rows.find(r => state.selected.has(r.key));
      const another = state.consumer === ANOTHER_CONSUMER;
      const chosenConsumer = localConsumers(data).find(c => c.id === state.consumer);
      const conflict = row && V.model.consumerConflict(chosenConsumer, row);
      count.textContent = state.selected.size + ' selected · ' + rows.length + ' open' + (row ? ' · Next: ' + row.label : '') +
        (conflict ? '. ' + V.model.consumerConflictText(chosenConsumer, row) + '. Choose or add another one.' : '');
      next.textContent = !consumer ? 'Set up this computer…' : another ? 'New group…' : source.value === 'certificate-new' ? 'Compare issuers…'
        : source.value === 'manual-certificate-new' ? 'Review manual CSR…' : 'Review next service…';
      next.disabled = !row || !!consumer && !another && (!consumer.value || !source.value || !!conflict);
    };
    list.onchange = update;
    update();
    const active = () => step.isConnected && !V.app.expired && may('manage') && !api.isSample() && V.current.params === route;
    const cancel = () => {
      put(step, '');
      step.hidden = true;
      list.hidden = false;
      next.focus();
    };
    next.onclick = async () => {
      if (!active() || next.disabled || list.hidden) return;
      const row = rows.find(r => state.selected.has(r.key));
      const another = state.consumer === ANOTHER_CONSUMER;
      const id = another ? '' : state.consumer;
      const certificate = state.source.startsWith('cert:') ? state.source.slice(5) : '';
      const selected = data.certificates.find(c => c.id === certificate);
      const identity = c => JSON.stringify([c.currentVersion, c.caProfileId, c.environment, c.names, c.keyPolicy]);
      const expected = selected && identity(selected);
      const unchanged = c => c.id === certificate && availableCertificate(c, data.host) && identity(c) === expected;
      const name = !id ? 'consumer-new' : certificate ? 'binding-new' : state.source;
      if (!['consumer-new', 'certificate-new', 'manual-certificate-new', 'binding-new'].includes(name)) return;
      const editor = V.views[name];
      list.hidden = true;
      step.hidden = false;
      put(step, html`<p role="status">Checking the inspection and the places…</p>`);
      const check = async body => {
        if (body && serviceKey(body) !== row.key)
          throw new api.ApiError('The service selection changed. Cancel and select the intended service from the checklist.');
        const fresh = await loadCertificateReview(route);
        const open = new Set(openServices(fresh).map(r => r.key));
        if (!active() || !fresh.certificates || fresh.profile.id !== data.profile.id || fresh.host.hostname !== data.host.hostname ||
            !open.has(row.key) || (name !== 'binding-new' && [...state.selected].some(key => !open.has(key))) ||
            (id ? !localConsumers(fresh).some(c => c.id === id && !V.model.consumerConflict(c, row)) : !another && fresh.services.length) ||
            (certificate && !fresh.certificates.some(unchanged)))
          throw new api.ApiError('The inspection, service or selection changed. Reload the computer and review the open services again.');
        return fresh;
      };
      const failed = error => {
        if (!active()) return;
        put(step, html`<p role="alert">${V.forms.explain(error, { write: false })}</p>
          <button type="button" data-return>Back to open services</button>`);
        $('[data-return]', step).onclick = cancel;
        $('[data-return]', step).focus();
      };
      try {
        const fresh = await check();
        const params = { id, consumer: id, connection: fresh.profile.id, certificate, kind: row.kind,
          place: name === 'binding-new' ? row.kind + '?' + new URLSearchParams(row.params) : row.kind };
        const options = { labelledBy: 'adoption-heading', onCancel: cancel, beforeSave: check, suggestedNames: suggestedNames(fresh.leaf),
          onSaved: async result => {
            if (!active()) return;
            if (name === 'consumer-new') state.consumer = result.id;
            else {
              const binding = name === 'binding-new';
              state.saved = { binding, bindingId: binding && result.id, consumer: id, label: row.label,
                certificate: binding ? certificate : result.id, unissued: !binding || !selected.currentVersion,
                manual: binding ? selected.renewalSource === 'manual' : name === 'manual-certificate-new' };
              if (!binding) state.source = 'cert:' + result.id;
            }
            put(step, html`<p role="status">Saved. Refreshing open services…</p>`);
            await V.app.reload();
            if (step.isConnected) put(step, html`<p role="alert">Saved. Reload before continuing.</p>`);
            else if (V.current.params === route) ($('#adoption-saved', main) || $('#adoption-count', main) || $('#adoption', main) || main).focus();
          } };
        const showEditor = (input, choice) => {
          if (!active()) return;
          const unavailable = editor.unavailable?.(input, params);
          put(step, html`<h3 id="adoption-heading" tabindex="-1">${editor.title} · ${fresh.host.hostname}</h3>
            ${name === 'binding-new' ? html`<p class="break">${row.service || V.model.placeLabel(row)} · ${row.label}${row.shared && ' · Shared registration'}</p>
              ${renewalPlan(fresh, selected)}
              ${row.note && html`<p>${row.note}</p>`}
              <p>Check the service, address and certificate names. This step pairs the certificate with ${input.consumer.name}. Delivery is separate.</p>`
              : name !== 'consumer-new' && html`<p class="break">Selected services · ${rows.filter(r => state.selected.has(r.key)).map(r => r.label).join(', ')}</p>
                <p class="break">${choice ? html`<strong>${choice.profile.name}</strong> · ${choice.type} · ${choice.profile.environment}. ${choice.renewal}`
                  : 'Generate a new key and CSR. Send the CSR to your CA and upload its signed chain at each renewal.'}</p>
                <p>Review the DNS names reported by the computer. ${reportedDetails(fresh.leaf)?.more && 'Some names were omitted.'} Saving here does not issue or deliver a certificate.</p>`}
            ${unavailable ? html`${unavailable}<button type="button" data-return>Back to open services</button>`
              : html`<div id="${name === 'manual-certificate-new' ? 'manual-csr-form-host' : 'form-host'}"></div>`}`);
          if (unavailable) $('[data-return]', step).onclick = cancel;
          else editor.bind(step, input, params, options);
          $('h3', step).focus();
        };
        let input;
        if (name === 'consumer-new') {
          input = { adapters: [fresh.adapter], connectionProfiles: [fresh.profile], hosts: [fresh.host] };
        } else if (name === 'manual-certificate-new') {
          input = { name: options.suggestedNames[0]?.replace(/^\*\./, '').slice(0, 64) };
        } else if (name === 'certificate-new') {
          input = await editor.load(params);
          if (!active()) return;
          await V.hostIssuers.compare(step, input, options.suggestedNames, {
            active, cancel, choose(choice) {
              try {
                options.suggestedDnsProfileIds = choice.dns;
                options.beforeSave = async values => {
                  if (!active()) throw new api.ApiError('Return to the computer and review the selection again.');
                  await V.hostIssuers.recheck(choice, input, values);
                  await check();
                };
                showEditor({ ...input, caProfiles: [choice.profile] }, choice);
              } catch (error) { failed(error); }
            },
          });
          return;
        } else {
          input = await editor.load(params);
          if (!active()) return;
          const manifest = input.adapters?.find(a => a.type === fresh.adapter.type);
          const kind = manifest?.binding_kinds?.find(k => k.kind === row.kind);
          const cert = input.certificates.find(unchanged);
          if (!kind || !cert || input.agent?.id !== fresh.host.id || !belongsTo(input.consumer, fresh.profile) ||
              input.consumer.id !== id || input.consumer.paused || input.consumer.systemManaged || input.local ||
              (!fresh.host.linux && input.inspectionJob !== route.inspection))
            throw new api.ApiError('The place is no longer available on this computer. Reload the review.');
          input.certificates = [cert];
          input.adapters = [{ ...manifest, binding_kinds: [kind] }];
          options.adoption = { beforeSave: check, endpoints: row.port ? [{ host: fresh.host.hostname, port: Number(row.port),
            sni: row.params.hostname || row.sni || '' }] : undefined, params: row.fill };
        }
        showEditor(input);
      } catch (error) { failed(error); }
    };
  }

  function setupForKind(kind, { services, profile, host, adapter }) {
    if (!adapter || !profile || !kind) return 'Review separately';
    const platform = host.linux ? 'linux' : 'windows';
    const supports = (c) => V.model.bindingKinds(c, adapter).some((k) => k.kind === kind && k.agent_platform === platform);
    if (!supports({ agentPlatform: platform })) return 'Inspection only';
    if (!host.linux && roleKeys.includes(kind) && host.windows_role_report === 'blocked') return 'Blocked on this computer';
    const query = new URLSearchParams({ kind, place: kind });
    const apart = (c) => V.model.consumerConflict(c, { kind });
    const add = html`<a href="${V.secure.href(profile.id, { place: kind })}">Set up this computer…</a>`;
    if (services.every(apart)) return add;
    return html`${services.filter((c) => !apart(c)).map((c) => {
      if (c.paused || c.systemManaged || !supports(c)) return html`<div><a href="#consumers/${encodeURIComponent(c.id)}">${c.name}</a> · ${c.paused ? 'Paused' : 'Unavailable'}</div>`;
      const target = new URLSearchParams({ consumer: c.id, kind, place: kind });
      return html`<details><summary>Set up for ${c.name}…</summary>
        <div><a href="#consumers/${encodeURIComponent(c.id)}/bind?${query}">Choose a managed certificate…</a></div>
        <div><a href="#certificates/new?${target}">Request a new certificate…</a></div>
        <div><a href="#certificates/manual/new?${target}">Create a manual CSR…</a></div></details>`;
    })}`;
  }

  V.views['host-certificate'] = {
    section: 'hosts', parent: ['systems', 'Systems'], title: 'Certificate dependencies',
    load: loadCertificateReview,
    bind: bindAdoption,
    holdRefresh: () => !!$('#adoption-list[hidden]'),
    render(data, route) {
      const { host: h, leaf, records, complete, incomplete, adapter } = data;
      const back = linkButton('Back to the computer', h ? '#hosts/' + encodeURIComponent(h.id) : '#hosts');
      if (data.stale) return empty('Choose the certificate again', 'The latest inspection no longer matches this selection.', back);
      const inventory = h.observations.inventory;
      const details = reportedDetails(leaf);
      const discovery = inventory.result.discovery;
      const coverage = discovery?.coverage || {};
      const expected = h.linux ? ['tomcat'] : ['personal_store', 'http_sys', ...roleKeys.filter((k) => !roleVersions[k]), 'exchange', 'adfs'];
      const gaps = [...new Set([...expected, ...Object.keys(coverage)])].filter((k) => !['read', 'absent'].includes(coverage[k]));
      const unidentified = discovery?.uses?.filter((u) => !u.fingerprint).length || 0;
      const matches = (fp) => sameFingerprint(fp, leaf.fingerprint);
      const uses = localUses(discovery).filter((u) => matches(u.fingerprint));
      const observations = (h.observations.bindings || []).filter((o) => o.kind === 'read_binding' && o.binding && matches(o.result?.fingerprint));
      const reads = observations.filter((o) => o.job_id === inventory.job_id &&
        (!h.linux || leaf.paths?.includes(certificatePath(o.binding.params))));
      const dependencies = managedDependencies(data, leaf, reads);
      const proposals = new Set();
      const references = uses.map((u) => {
        let kind = !h.linux && roleKeys.includes(u.provider) ? u.provider : '';
        if (h.linux && u.provider === 'tomcat' && h.linux.pkcs12_units?.some((unit) => h.linux.units?.includes(unit))) kind = 'pkcs12_unit';
        const supported = kind && ['read', 'partial', 'truncated'].includes(coverage[u.provider]);
        if (supported && (kind === 'pkcs12_unit' || (kind === 'iis' && !windowsSuggestion(u, h)))) proposals.add(kind);
        return [providerLabels[u.provider] || u.provider,
          html`<span class="break">${u.place}</span>${u.shared && html`<small>Shared registration</small>`}`,
          supported ? V.model.placeLabel({ kind }) : 'Review separately'];
      });
      for (const { s, u } of linuxUses(h, leaf.fingerprint)) references.push([s.label,
        html`<span class="break">${u.container ? `Container ${u.container}` : linuxUnit(s, u) || 'No single unit'}</span><small><code class="break">${u.certificate}</code></small>${u.config && html`<small class="break">Set in ${u.config}</small>`}`,
        u.blockers?.length ? 'Not ready for delivery' : 'Service configuration']);
      for (const u of catalogueUses(discovery, leaf.fingerprint))
        references.push([catalogueLabel(u.provider), html`<span class="break">${u.place}</span>`, u.place === REPLACED ? NOT_USED : catalogue[u.provider]?.[1] || 'Review separately']);
      for (const { binding, result, observed_at } of reads) {
        const { kind, params } = binding;
        if (h.linux && adapter?.binding_kinds?.some((k) => k.kind === kind && k.agent_platform === 'linux') &&
            (!params?.unit || h.linux.units?.includes(params.unit)) &&
            (kind !== 'pkcs12_unit' || h.linux.pkcs12_units?.includes(params?.unit)) &&
            (kind !== 'openclaw_gateway' || h.linux.openclaw_units?.includes(params?.unit)) &&
            (kind !== 'unchecked_unit' || h.linux.unchecked_units?.includes(params?.unit)) &&
            !data.rows?.some(r => r.kind === kind && (r.paired || !r.reason))) proposals.add(kind);
        const label = [params?.site, params?.hostname, params?.port, params?.role].filter(Boolean).join(' · ');
        references.push([V.model.placeLabel(binding), h.linux ? linuxBinding(binding)
          : html`<span class="break">${label}</span><small>Read ${when(observed_at)}</small>`,
          result.shared ? 'Shared setting' : 'Reading of the place']);
      }
      const managed = records.flatMap((r) => r.versions.filter((v) => matches(v.fingerprint)).map((v) => [
        html`<a href="#certificates/${encodeURIComponent(r.id)}">${r.name}</a>${r.paused && ' · Paused'}`,
        `Version ${v.number} · ${v.number === r.currentVersion ? 'Current' : 'Earlier'}`, r.caProfile || 'See record',
        !V.model.keyReaches(r, h.connection_profile_id) || v.importRestriction ? 'Restricted' : `${r.totalBindings} paired`,
      ]));
      const admin = may('manage') && !api.isSample();
      const setup = admin && !!data.rows && (!openServices(data).length || !!data.certificates);
      if (h.linux && leaf.paths?.length) proposals.add('pem_files');
      if (!h.linux && coverage.personal_store === 'read') proposals.add('windows_store');
      return html`${title(admin ? 'Manage with VERNIMP' : 'Certificate dependencies', h.hostname, back)}
        <p>Inspected ${when(inventory.observed_at)} · <a href="#jobs/${encodeURIComponent(inventory.job_id)}">Inspection job</a></p>
        <p class="break"><strong>${details?.cn || details?.name || details?.friendly || 'Installed certificate'}</strong>
          ${details?.issuer && html` · Issued by ${ui.issuer(details.issuer)}`}
          ${details?.dns.length > 0 && html`<br>DNS names · ${details.dns.join(', ')}${details.more && ' · More names omitted'}`}
          <br>SHA-256 ${ui.fingerprint(leaf.fingerprint)}
          ${leaf.paths?.map((path) => html`<br><code>${path}</code>`)}</p>
        ${incomplete ? html`<p class="notice">Couldn’t load all dependencies. Reload the page before planning delivery.</p>`
          : !complete && html`<p class="notice">The inspection hasn’t completed successfully. Check the job and inspect this computer again.</p>`}
        ${complete && heldNote(h)}
        ${admin && !incomplete && complete && panel('Set up certificate management', adoptionPanel(data, route))}
        ${panel('Service references', html`
          <p>These observations share the fingerprint. A service can appear more than once. Only a separate live check confirms what it serves.</p>
          ${references.length ? table(['Service', 'Observation', 'Review'], references, 'Service references for this fingerprint')
            : html`<p>No matching references reported. The certificate may still be in use.</p>`}
          ${!discovery ? html`<p class="notice">The agent did not report service discovery.</p>`
            : gaps.length > 0 && html`<p class="notice">Incomplete coverage · ${gaps.map((k) => `${providerLabels[k] || k} (${coverage[k] || 'not reported'})`).join(', ')}</p>`}
          ${unidentified > 0 && html`<p>References without a fingerprint · ${unidentified}. Review them on the computer.</p>`}
          ${observations.length > reads.length && html`<p>Excluded readings from a different inspection or certificate path · ${observations.length - reads.length}.</p>`}
          ${uses.some((u) => u.provider === 'tomcat') && html`<p>Confirm the connector, alias and file before choosing a service. A snapshot can include unused candidates.</p>`}`)}
        ${!incomplete && panel('Managed certificates', managed.length
          ? table(['Certificate', 'Matching version', 'Issuer profile', 'Delivery'], managed, 'Matching certificate versions')
          : html`<p>No active certificate record matches this fingerprint.</p>`)}
        ${!incomplete && panel('Affected places', html`<p>Includes all destinations of matching records and matching reads on this computer. A pairing alone does not establish which version is installed. Historical checks show earlier use only.</p>
          ${dependencies.length ? table(['Place', 'Paired certificate', 'Evidence'], dependencies, 'Affected places')
            : html`<p>No matching places in VERNIMP.</p>`}`)}
        ${setup && proposals.size > 0 && html`<details class="destination"><summary>Other setup options</summary>
            <p>For a separate copy or a reference without an exact selector, enter the settings manually. These links leave the checklist.</p>
            ${table(['Destination type', 'Next step'], [...proposals].map((kind) =>
              [V.model.placeLabel({ kind }), setupForKind(kind, data)]), 'Delivery setup options')}
            <p class="muted">Saving a copy in a store or file alone does not switch a service.</p></details>`}`;
    },
  };

  // The parts of the page of a system that come from the agent (views-systems.js).
  V.views.host = {
    bind: (main, data) => bindInventoryFilter(main, data?.host?.id || ''),
    busy: () => inspecting(),
    holdRefresh: () => !!$('#host-request-policy[open]') || !!$('#host-service-roles[open]'),
    async load({ id }) {
      await followInspections();
      const [host, { alerts }, { connectionProfiles }, { consumers }] = await Promise.all([api.call('host', { params: { id } }), api.call('alerts'), api.call('connectionProfiles'), api.call('consumers')]);
      const connection = connectionProfiles.find((p) => p.id === host.connection_profile_id);
      const services = await Promise.all(consumers.filter((c) => onHost(c, connection))
        .map((c) => api.call('consumer', { params: { id: c.id } })));
      // Fingerprints the host reported, named where they are a version VERNIMP issued for one of its bindings,
      // with the bindings on this host that pair that certificate.
      const known = new Map();
      for (const service of services) for (const b of service.bindings || []) for (const v of b.versions || []) {
        if (!v.fingerprint) continue;
        const key = String(v.fingerprint).toLowerCase();
        const entry = known.get(key) || { id: b.certificateId, name: b.certificateName, number: v.number, bindings: [] };
        entry.bindings.push({ consumerId: service.id, consumer: service.name, bindingId: b.id, label: b.label });
        known.set(key, entry);
      }
      return { host, alerts, connectionProfiles, consumers, services, known: [...known] };
    },
    render({ host: h, alerts, connectionProfiles, consumers, services = [], known = [] }, route = {}) {
      const obs = h.observations || { inventory: null, bindings: [] };
      const connection = connectionProfiles.find((p) => p.id === h.connection_profile_id);
      const restoring = restoreOpen(alerts);
      // The page of a system says state and actions itself. It shows one `part` of what is known here: 'found', 'roles' or 'details'.
      const show = (part) => !route.part || route.part === part;
      const certs = obs.inventory?.result?.certificates || [];
      const knownVersions = new Map(known);
      const holds = h.state === 'pending' || h.linux ? null : reportedHolds(alerts, consumers, connection);
      return html`${show('roles') && windowsRoles(h)}
        ${show('found') && panel('Agent diagnostics', html`<dl class="facts">
          <div><dt>Last inspection</dt><dd>${when(obs.inventory?.observed_at, { none: 'Never' })}</dd></div>
          ${obs.inventory && html`<div><dt>Certificates</dt><dd>${certs.length}</dd></div>`}
          ${obs.inventory?.result.discovery && html`<div><dt>${h.linux ? 'Tomcat references' : 'Service references'}</dt><dd>${h.linux && obs.inventory.result.discovery.coverage.tomcat !== 'read' && !obs.inventory.result.discovery.uses.length ? 'Unknown' : obs.inventory.result.discovery.uses.length}</dd></div>`}
        </dl>
        ${h.linux ? html`<p id="host-observed-note">The last inspection is not a live check. Only <strong>Check live</strong> in VERNIMP confirms what a service presents.</p>
          <p>With Linux agent 0.1.29 or later, check downloads, installed files and pending changes by running <code class="break">sudo vernimp-agent diagnostics</code> on this computer. It works offline.</p>`
          : html`<p class="muted" id="host-observed-note">The last inspection is not a live check. Inspect now reads certificates and service settings without changing them.</p>`}
        ${obs.inventory ? html`
          ${!h.linux && usageReport(obs.inventory.result.discovery, h, services)}
          ${h.linux && linuxServicesReport(h)}
          <h3>${!h.linux ? 'Installed certificates' : linuxServicesOf(h) ? 'Certificates in files' : 'Certificates in allowed PEM files'}</h3>
          ${heldNote(h)}${hostWatch(h)}
          ${installedCertificates(h, obs.inventory, certs, knownVersions)}
          ${h.linux && obs.inventory.result.discovery && usageReport(obs.inventory.result.discovery, h)}`
          : empty('Nothing reported yet', connects(h) ? 'Choose Inspect now to see certificates and services.' : h.state === 'suspended' ? 'The computer can be inspected again when it is resumed.' : 'The computer can be inspected once its agent connects.')}
        ${obs.bindings?.length > 0 && html`<h3>Last successful readings</h3><p class="muted">These readings can predate the latest inspection. A removed place can still appear here.</p>
          ${table(['Place', 'Reported selection', fit('Read')], obs.bindings.map((b) => [h.linux ? linuxBinding(b.binding) : bindingWords(b.binding),
            b.result?.fingerprint ? html`${ui.leafIdentity(b.result.fingerprint, [], null, h)}${b.result.shared && html`<small>The certificate belongs to a shared HTTP.sys address and port.</small>`}` : html`<span class="muted">No certificate reported</span>`,
            when(b.observed_at)]), 'Most recent successful reading of each place')}`}`, { id: 'agent-diagnostics' })}
        ${show('details') && panel('This computer', html`<dl class="definition">
          <div><dt>Console mode</dt><dd id="host-mode">${modeChip(h)}<small>${MODE_SENTENCE[h.mode] || 'The server did not report a mode.'}${!h.linux && ' Check Windows service roles for individual permissions.'}</small></dd></div>
          ${MODE[h.legacy_local_mode] && html`<div><dt>Previous local mode</dt><dd>${MODE[h.legacy_local_mode][1]}<small>Reported during the move from the script worker.</small></dd></div>`}
          <div><dt>Environment</dt><dd>${hostEnvironment(h)}${adoption(h) && html`<small>${h.unassigned ? 'The source address belongs to no configured environment. Choose one when you confirm the computer.' : 'Determined by the computer’s source address.'}</small>`}${h.reviewedAddress && html`<small>Confirmed from an unknown network. Only ${h.reviewedAddress} may connect for this computer.</small>`}</dd></div>
          ${enrollmentMethod(h) && html`<div><dt>Asked to join</dt><dd>${enrollmentMethod(h)}</dd></div>`}
          <div><dt>Source address</dt><dd>${h.address}</dd></div>
          ${rootLeft(h) && html`<div><dt>Agent trusts</dt><dd>${h.agent_root_left === 'unknown' ? 'Not known yet' : 'The root of the server'}<small>${rootLeft(h)}</small></dd></div>`}
          <div><dt>Key fingerprint</dt><dd>${h.state === 'pending' && html`<span class="match-code small">${matchCode(h)}</span><small>Match code. The agent shows the same four groups.</small>`}${ui.fingerprint(h.fingerprint)}</dd></div>
          <div><dt>Agent version</dt><dd>${h.agent_version || 'Not reported'}</dd></div>
          ${h.windows_payload_version && html`<div><dt>Windows scripts</dt><dd>${h.windows_payload_version}</dd></div>`}
          <div><dt>Last seen</dt><dd>${when(h.last_seen, { none: 'Never' })}</dd></div>
          <div><dt>Identity valid until</dt><dd>${observed(h.not_after)}</dd></div>
          <div><dt>Last renewed</dt><dd>${observed(h.last_renewed)}${!h.last_renewed && html`<small>The server does not know when this computer’s identity was last renewed.</small>`}</dd></div>
          <div><dt>Target connection</dt><dd>${connection ? html`<a href="#consumers/connections/${connection.id}">${connection.name}</a>` : 'None yet'}</dd></div>
          <div><dt>First contact</dt><dd>${when(h.created)}</dd></div>
        </dl>
        ${destinationPolicy(h)}
        ${may('manage') && html`<details class="destination"><summary>Local setup and removal</summary>
          ${h.linux ? html`<p>On this computer, run <code class="break">sudo vernimp-agent status</code> to check its connection, mode and local permissions.</p>`
            : html`<p>Open the tray on the computer, and review Windows service roles above.</p>
              ${V.causes.commands([localScript(h, 'Status-Worker', 'Show the local state and unfinished changes')])}
              <p>If LDAPS already serves a certificate and delivery is allowed, choose <strong>Check LDAPS setup…</strong> on the place to select it in the console. For first activation or older agents, reopen <code>VERNIMP-Setup.exe</code> as administrator. If delivery was stopped on this computer, it asks about that first. Then it shows <strong>First LDAPS setup on this domain controller</strong>. Consent ends after 24 hours or the first completed setup. Then check the place again.</p>`}
          <p>Before removal, pause deliveries and let work and updates finish. Resolve any unfinished setup first. Removing the computer here revokes its identity. ${h.linux
            ? html`To uninstall locally, run <code class="break">sudo vernimp-agent uninstall</code>.`
            : 'To uninstall locally, open Programs and Features and select VERNIMP Agent → Uninstall.'}</p>
        </details>`}`)}
        ${show('details') && h.linux && panel('Local certificate delivery scope', html`<dl class="definition">
          <div><dt>Allowed directories</dt><dd>${h.linux.paths.length ? h.linux.paths.map((path) => html`<div><code class="break">${path}</code> · ${h.linux.direct_paths?.includes(path) ? 'Direct files only' : 'Includes subdirectories'}</div>`) : 'None reported'}</dd></div>
          <div><dt>Allowed systemd units</dt><dd>${h.linux.units.length ? h.linux.units.map((unit) => html`<div><code>${unit}</code>${h.linux.pkcs12_units?.includes(unit) && ' · PKCS#12 activation allowed'}${h.linux.openclaw_units?.includes(unit) && ' · OpenClaw Gateway TLS allowed'}${h.linux.unchecked_units?.includes(unit) && ' · Delivery without a live check allowed'}</div>`) : 'None reported'}</dd></div>
        </dl><p>On the computer, a root administrator grants each directory with <code class="break">vernimp-agent allow --path DIRECTORY</code> and each service separately with <code class="break">vernimp-agent allow --service SERVICE --unit UNIT</code>. For a service the agent does not know, use <code class="break">vernimp-agent allow --unit UNIT --profile PROFILE</code>. Review the reported scope here after the next check-in.</p>`, {
          actions: h.state === 'active' ? adminButton('Store PKCS#12 password…', 'linux-pfx-password', h.id) : '',
        })}
        ${show('details') && updatePanel(h, restoring)}
        ${show('details') && holds && panel('Holds on this computer', html`<div id="host-holds">
          ${holds.length ? table(['Place', 'The computer’s code', 'Delivery to', 'Alert open since'], holds.map(({ alert, consumer }) => [
            alert.cause.evidence?.binding ? V.causes.placeWords(alert.cause.evidence.binding) : 'Not named',
            alert.cause.evidence?.hostReason ? html`<code>${alert.cause.evidence.hostReason}</code>` : 'Not named',
            html`<a href="#consumers/${consumer.id}">${consumer.name}</a>`, when(alert.openedAt),
          ]), 'Holds that failed deliveries reported') : html`<p>No delivery alert currently reports a local hold on this computer.</p>`}
          ${holds.length > 0 && html`<p class="muted">While a place is held, the computer refuses further IIS writes there.</p>`}
          <details class="destination" ${holds.length ? 'open' : ''}><summary>Check local holds on the computer</summary>
            <p class="muted">The console cannot tell whether a hold is still active. Look on the computer.</p>
            ${V.causes.commands([localScript(h, 'Status-Worker', 'Show the holds'),
              { ...localScript(h, 'Clear-WorkerHold', 'Release holds of IIS'), hint: `It lists the addresses and asks before it releases them. Check each IIS binding first.` }])}</details></div>`, holds.length ? { count: holds.length } : {})}`;
    },
  };

  V.actions.register('linux-pfx-password', (el) => {
    const h = getHost(el.dataset.id);
    if (!h?.linux || h.state !== 'active') return;
    const root = openModal(html`<h2 id="modal-title">Store a PKCS#12 password for ${h.hostname}</h2><div id="linux-password-form"></div>`);
    V.forms.mount($('#linux-password-form', root), {
      id: 'linux-password', submit: 'Store password',
      fields: [{ name: 'password', label: 'PKCS#12 password', type: 'secret', required: true }],
      clearAfterAttempt: ['password'],
      onSubmit: (body) => api.call('createLinuxPFXPassword', { params: { id: h.id }, body }),
      onSuccess: ({ password_secret_id }) => {
        put(root, html`<h2 id="modal-title">Password stored</h2>
          <p>Copy this reference into <strong>Password reference</strong> when you create the PKCS#12 binding.</p>
          <p><code class="break">${password_secret_id}</code></p>
          <div class="dialog-footer">
            <button type="button" id="linux-password-copy">Copy reference</button>
            <button type="button" class="primary" id="linux-password-done">Done</button>
          </div>`);
        $('#linux-password-done', root).onclick = closeModal;
        const copy = $('#linux-password-copy', root);
        copy.onclick = async () => {
          try { await navigator.clipboard.writeText(password_secret_id); toast('Password reference copied.'); }
          catch { toast('Select the reference text and copy it before closing.'); }
        };
        copy.focus();
      },
    });
  });

  // ---- the approval a host action needs -------------------------------------------------------
  // The server's own preview answers for enable_worker_delivery. Confirming and reinstating spend a
  // confirm_worker approval, which that preview does not accept yet (the server says the action is not
  // one the gate knows). The need the server's admission enforces is stated here instead, and any
  // single-use approval that already names this host is recognised as covering it.
  const workerHostNeed = (h, action) => async () => {
    const named = [{ type: 'worker_host', id: h.id }];
    const need = { action, required: 'single_use', production: h.environment === 'production', productionObjects: [], named, covered: false, coveredBy: '', coveredByKind: '', places: [], message: '', declared: true };
    // Fail closed: a host from an unassigned network, or one without a known environment, is never
    // adopted without a named approval, whatever the console thinks the preview would have said.
    if (h.unassigned || !['lab', 'staging', 'production'].includes(h.environment)) return need;
    if (h.environment !== 'production') return { ...need, required: 'none', production: false };
    try {
      const { approvals } = await api.call('approvals');
      const held = approvals.find((a) => a.kind === 'single_use' && a.state === 'active' && !a.usedAt && a.action === action && a.objects?.length === 1 && a.objects[0].type === 'worker_host' && a.objects[0].id === h.id);
      if (held) return { ...need, covered: true, coveredBy: held.id, coveredByKind: 'single_use' };
    } catch { /* the approval is asked for below */ }
    return need;
  };

  // ---- adding a host --------------------------------------------------------------------------
  V.actions.register('add-host', (el) => {
    // From the setup dialog, the dialog of the code goes on with what that one knows.
    const setup = { data: {}, platform: 'windows', ...(el && V.actions.context(el)?.view), host: undefined, expects: undefined, coded: true };
    const root = openModal(html`<h2 id="modal-title">Code for one computer</h2><p>The code is valid once and for a short time. Create it when setup on the computer is ready to ask for it.</p><div id="host-form"></div>`);
    V.forms.mount($('#host-form', root), {
      id: 'host-enrollment', submit: 'Create code',
      fields: [
        { name: 'hostname', label: 'Computer name', type: 'text', required: true, hint: 'Use the full lower-case DNS name you’ll enter on the computer. Windows can read its name and suffix during setup. Later renames require review.', validate: (v) => hostNameOK(v) ? '' : 'Use a lower-case DNS hostname with letters, digits and hyphens.' },
        { name: 'address', label: 'Source IP address', type: 'text', required: true, hint: 'Enter the IPv4 or IPv6 address the agent listener will see when this computer connects. It must be allowed in this environment.' },
        V.settingsFields.environment(),
      ],
      onSubmit: (body) => api.call('createEnrolment', { body }),
      onSuccess(result) {
        if (!root.closest('dialog').open || !$('#host-enrollment', root)) { result.code = ''; return; }
        const expires = Date.parse(result.expires_at);
        put(root, html`<div id="setup-dialog"><h2 id="modal-title">Code for one computer</h2><p class="notice"><strong>Copy this code before closing.</strong> It cannot be shown again. Do not put it in a URL, command line or log.</p>
          <p><code class="break" id="enrollment-code"></code></p><div class="actions"><button id="copy-enrollment" type="button">Copy code</button></div>
          <p id="enrollment-expiry"></p>
          <p>Enter it where setup on the computer asks for a code. On Linux, <code>sudo vernimp-agent enroll</code> asks for it too.</p>
          ${setupWait}${setupHelp(setupTrouble(setup))}
          <div class="dialog-footer"><button type="button" id="enrollment-close">Close and discard the code</button></div></div>`);
        followSetup(root, setup);
        const code = $('#enrollment-code', root);
        const copy = $('#copy-enrollment', root);
        const clock = $('#enrollment-expiry', root);
        const dialog = root.closest('dialog');
        code.textContent = result.code;
        result.code = '';
        const tick = () => {
          const left = expires - ui.clock.now();
          if (!(left > 0)) { clock.textContent = 'This code expired or its expiry could not be read. Close this dialog and create a new code.'; code.textContent = ''; copy.disabled = true; }
          else {
            const seconds = Math.ceil(left / 1000);
            const remaining = seconds >= 60 ? `${Math.ceil(seconds / 60)} ${seconds <= 60 ? 'minute' : 'minutes'}` : `${seconds} ${seconds === 1 ? 'second' : 'seconds'}`;
            clock.textContent = `Expires in ${remaining} (${dateTime(new Date(expires).toISOString())}).`;
          }
        };
        tick();
        const timer = setInterval(tick, 1000);
        dialog.addEventListener('close', () => {
          clearInterval(timer);
          code.textContent = '';
          if (root.contains(code)) put(root, '');
        }, { once: true });
        copy.onclick = async () => {
          try { await navigator.clipboard.writeText(code.textContent); toast('Code copied.'); }
          catch { toast('Could not copy. Select the code and copy it before closing.'); }
        };
        $('#enrollment-close', root).onclick = closeModal;
      },
    });
    const cancel = document.createElement('button');
    cancel.type = 'button'; cancel.textContent = 'Cancel'; cancel.onclick = closeModal;
    $('.form-actions', root).append(cancel);
  });

  /** Sends what a dialog here compared. Another dialog opens only when an approval is needed. */
  async function sendCompared(root, { button, line, refused, ...spec }) {
    // The dialog can be another one when an answer comes: the button and the line stay those of this one.
    const confirm = $(button, root), note = $(line, root);
    const label = confirm.textContent;
    confirm.disabled = true;
    confirm.textContent = 'Sending…';
    note.textContent = '';
    try {
      await V.approvals.perform({ ...spec, silentWhenFree: true, fromDialog: true });
    } catch (error) {
      confirm.disabled = false;
      confirm.textContent = label;
      if (!note.isConnected) toast(`${refused} ${V.forms.plain(error.message)}`, { tone: 'error' });
      note.textContent = `${error.unreachable ? 'No answer came, so it may have worked.' : `${refused} ${V.forms.plain(error.message)}`} Close this dialog and refresh Agents to see the current state.`;
    }
  }

  // ---- review (confirm a new host) and reinstate (after a restore) ----------------------------
  // Both compare what is typed from the host's own screen with the key VERNIMP holds. Nothing is
  // prefilled, and the held key is shown only in part until the typed one matches it: enough to
  // recognise, not enough to copy into the field.
  // Adoption uses its own dialog (adoptDialog below).
  function reviewDialog(h, mode, after = () => V.app.reload()) {
    const reinstating = mode === 'reinstate';
    const heading = reinstating ? `Compare and resume ${h.hostname}` : `Compare and confirm ${h.hostname}`;
    const why = h.trouble;
    const intro = reinstating
      ? why === 'copied' ? 'Two computers use the key of this computer. Switch the wrong one off first. Then resume this one if the right one shows the same name and key fingerprint. Its connection stays as it was.'
      : why === 'reinstate' ? 'The agent’s identity ended more than 30 days ago. Resume the computer only if its screen shows the same name and key fingerprint. Its key and its connection stay as they were.'
      : 'The restore paused this computer. Resume it only if the computer’s screen shows the same name and key fingerprint. Its key and its connection stay as they were.'
      : 'Check the name, source address and environment. Enter the full key fingerprint from Windows setup or the Linux terminal. Stop on any mismatch. The computer starts in Inspect only.';
    const method = enrollmentWords(h);
    const root = openModal(html`<h2 id="modal-title">${heading}</h2><p>${intro}</p>
      <dl class="definition"><div><dt>Name</dt><dd>${h.hostname}</dd></div><div><dt>Source address</dt><dd>${h.address}</dd></div>
        <div><dt>Environment</dt><dd>${ui.environment(h.environment)}</dd></div>
        ${!reinstating && method && html`<div><dt>Asked to join</dt><dd>${method}</dd></div>`}
        <div><dt>${reinstating ? 'Enrolled' : 'Received'}</dt><dd>${when(h.created)}</dd></div>
        ${reinstating && html`<div><dt>Identity valid until</dt><dd>${observed(h.not_after)}</dd></div><div><dt>Last renewed</dt><dd>${observed(h.last_renewed)}</dd></div>`}
        <div><dt>Key fingerprint held</dt><dd><code class="break" id="review-held">${partial(h.fingerprint)}</code><small id="review-held-note">The rest appears when what you type matches.</small></dd></div></dl>
      <form id="host-review">
        <label for="review-fingerprint">Fingerprint from the computer’s own screen</label>
        <input id="review-fingerprint" type="text" autocomplete="off" spellcheck="false" aria-describedby="host-match" />
        <p class="field-error" role="status" id="host-match"></p>
        <div class="dialog-footer"><button id="review-close" type="button">Cancel</button>${!reinstating ? adminButton('Reject…', 'reject-host', h.id, 'danger') : ''}<button class="primary" type="submit" id="host-confirm" disabled>${reinstating ? 'Resume computer' : 'Confirm computer'}</button></div></form>`);
    const field = $('#review-fingerprint', root);
    const confirm = $('#host-confirm', root);
    const input = () => field.value.trim().toLowerCase();
    field.oninput = () => {
      const mismatch = input() !== h.fingerprint;
      confirm.disabled = mismatch;
      $('#host-match', root).textContent = mismatch && input() ? 'This is not the key this computer created. Do not confirm.' : mismatch ? '' : 'The fingerprints match.';
      $('#review-held', root).textContent = mismatch ? partial(h.fingerprint) : h.fingerprint;
      $('#review-held-note', root).textContent = mismatch ? 'The rest appears when what you type matches.' : 'Complete key fingerprint.';
    };
    V.actions.scope($('#host-review', root), { hosts: [h] });
    $('#review-close', root).onclick = closeModal;
    $('#host-review', root).onsubmit = (event) => {
      event.preventDefault();
      const fingerprint = input();
      if (fingerprint !== h.fingerprint) return;
      const action = 'confirm_worker';
      const named = { type: 'worker_host', id: h.id };
      sendCompared(root, {
        button: '#host-confirm', line: '#host-match', refused: `${h.hostname} was not ${reinstating ? 'resumed' : 'confirmed'}.`,
        heading: reinstating ? `Resume ${h.hostname}` : `Confirm ${h.hostname}`,
        confirm: reinstating ? 'Resume computer' : 'Confirm computer', hasKey: false,
        question: { action, workerHostId: h.id }, fallbackNeed: workerHostNeed(h, action),
        body: reinstating
          ? html`<p>You matched the key fingerprint shown on ${h.hostname}. Resuming lets its agent get a new identity for the same key within the next 30 days. The computer starts in Inspect only.</p>`
          : html`<p>You matched the key fingerprint shown on ${h.hostname}. Confirming allows the computer to ask for work over its own authenticated connection.</p>`,
        subjects: [{ ...named, name: h.hostname, environment: h.environment }],
        confirmObject: named,
        request: () => [reinstating ? 'reinstateHost' : 'confirmHost', { params: { id: h.id }, body: { fingerprint } }],
        done: reinstating ? 'Computer resumed in Inspect only. Choose Allow delivery when it may get certificates again.' : 'Computer confirmed. Its connection is available for approved pairings.', after,
      });
    };
  }

  // ---- adopt (a host that asked to enroll without a code) -------------------------------------
  // No transcription: the administrator compares the name, source address and the short match code
  // that the agent shows on its own screen, then adopts deliberately. The request carries the exact
  // key fingerprint this console observed for the pending request, so a request replaced in the
  // meantime is refused rather than adopted. A host from an unassigned network gets its environment
  // here; a known environment is derived from the source address and only shown.
  const adoptForm = (h, cancel = '') => html`<dl class="definition">
        <div><dt>Name</dt><dd>${h.hostname}</dd></div>
        <div><dt>Source address</dt><dd>${h.address}</dd></div>
        <div><dt>Received</dt><dd>${when(h.created)}</dd></div>
        <div><dt>Environment</dt><dd>${h.unassigned
          ? html`${chip('neutral', 'Unknown network')}<small>The source address belongs to no configured environment. Choose the environment below; confirming always needs a named approval. Afterwards only this computer, from this address, is allowed. Your network settings do not change.</small>`
          : html`${ui.environment(h.environment)}<small>Determined by the computer’s source address.</small>`}</dd></div>
      </dl>
      <div class="match-panel">
        <p class="match-label" id="adopt-match-label">Match code on the computer</p>
        <p>Compare all four groups with Windows setup or the Linux terminal. Check the source address too. Names can repeat. Stop if anything differs.</p>
        <p class="match-code" aria-labelledby="adopt-match-label">${matchCode(h)}</p>
        <details class="destination"><summary>Full key fingerprint</summary><code class="break">${h.fingerprint}</code></details>
      </div>
      <form id="host-adopt">
        ${h.unassigned && html`<div class="field"><label for="adopt-environment">Environment <span class="field-flag">required</span></label>
          <select id="adopt-environment" required aria-describedby="adopt-environment-hint"><option value="" selected>Choose an environment</option>${ENVIRONMENTS.map(([value, label]) => html`<option value="${value}">${label}</option>`)}</select>
          <p class="hint" id="adopt-environment-hint">Confirming a computer from an unknown network always needs a named approval. Production needs a production approval.</p></div>`}
        <label class="check"><input type="checkbox" id="adopt-matched" /><span>The computer shows ${h.hostname} and match code ${matchCode(h)}.</span></label>
        <p class="field-error" role="status" id="adopt-error"></p>
        <div class="${cancel ? 'dialog-footer' : 'actions'}">${cancel}${adminButton('Reject…', 'reject-host', h.id, 'danger')}<button class="primary" type="submit" id="adopt-confirm" disabled>Confirm computer</button></div>
      </form>`;
  function bindAdopt(root, h, after = () => V.app.reload()) {
    const observed = h.fingerprint;
    const picked = () => h.unassigned ? ($('#adopt-environment', root)?.value || '') : h.environment;
    const update = () => { $('#adopt-confirm', root).disabled = !$('#adopt-matched', root).checked || !picked(); };
    $('#adopt-matched', root).onchange = update;
    if (h.unassigned) $('#adopt-environment', root).onchange = update;
    $('#host-adopt', root).onsubmit = (event) => {
      event.preventDefault();
      const environment = picked();
      if (!$('#adopt-matched', root).checked || !environment) return;
      const environmentName = ENVIRONMENTS.find(([value]) => value === environment)?.[1] || environment;
      const action = 'confirm_worker';
      const named = { type: 'worker_host', id: h.id };
      const question = h.unassigned ? { action, workerHostId: h.id, adoptionEnvironment: environment } : { action, workerHostId: h.id };
      sendCompared(root, {
        button: '#adopt-confirm', line: '#adopt-error', refused: `${h.hostname} was not confirmed.`,
        heading: `Confirm ${h.hostname}`, confirm: 'Confirm computer', hasKey: false,
        question, fallbackNeed: workerHostNeed({ ...h, environment }, action),
        body: html`<p>Confirm ${h.hostname} (${h.address}) in <strong>${environmentName}</strong>, match code ${matchCode(h)}? It starts in Inspect only. Delivery stays off until you allow it.</p>`,
        subjects: [{ ...named, name: h.hostname, environment }, ...(h.unassigned ? [{ type: 'adoption_environment', id: environment, name: environmentName }] : [])],
        confirmObject: named,
        request: () => ['confirmHost', { params: { id: h.id }, body: { fingerprint: observed, environment } }],
        done: 'Computer confirmed. It starts in Inspect only.', after,
        recover: (error) => error?.status === 409 ? { message: `${h.hostname} was not confirmed.`, detail: `${V.forms.plain(error.message)} Refresh this page to see its current state.`,
          action: { label: 'Refresh this page', run: () => V.app.reload() } } : null,
      });
    };
  }
  function adoptDialog(h) {
    if (!h.unassigned && !ENVIRONMENTS.some(([value]) => value === h.environment)) { toast('This request has no environment. Refresh this page and try again.'); return; }
    const root = openModal(html`<h2 id="modal-title">Compare and confirm ${h.hostname}</h2>
      <p>This computer asked to join without a code. Confirm it only if you expected it and its screen shows the same name and match code. It starts in Inspect only and receives no keys until you allow delivery.</p>
      ${adoptForm(h, html`<button id="adopt-close" type="button">Cancel</button>`)}`);
    bindAdopt(root, h);
    $('#adopt-close', root).onclick = closeModal;
    $('#adopt-matched', root).focus();
  }
  V.actions.register('review-host', (el) => {
    const h = getHost(el.dataset.id);
    if (h && h.state === 'pending' && !adoption(h)) reviewDialog(h, 'confirm');
  });
  V.actions.register('adopt-host', (el) => {
    const h = getHost(el.dataset.id);
    if (h && adoption(h) && !adoptionBlocked(h) && may('manage')) adoptDialog(h);
  });
  V.actions.register('reinstate-host', (el) => {
    const h = getHost(el.dataset.id);
    if (h && reinstatable(h)) reviewDialog(h, 'reinstate');
  });

  // Match the connection identity, never a hostname shared by two enrollments.
  // Keep the preview for the result, as the revoked identity may no longer be listed.
  async function removalImpact(h) {
    if (!h.connection_profile_id) return html`<p>No target connection is recorded for this computer.</p>`;
    const { consumers } = await api.call('consumers');
    const local = consumers.filter((c) => c.connectionProfileId === h.connection_profile_id);
    if (!local.length) return html`<p>No certificate goes to this computer.</p>`;
    const rows = await Promise.all(local.map(async ({ id }) => {
      const c = await api.call('consumer', { params: { id } });
      if (c.id !== id || c.connectionProfileId !== h.connection_profile_id || !Array.isArray(c.bindings))
        throw new api.ApiError('The places changed or cannot be read. Close this dialog and refresh Agents.');
      const href = `#consumers/${encodeURIComponent(id)}`;
      return html`<li class="break"><a href="${href}">${c.name}</a>
        ${c.bindings.length ? html`<ul>${c.bindings.map((b) => html`<li>
          <a href="${href}?binding=${encodeURIComponent(b.id)}">${b.label || b.kind} · ${b.certificateName}</a>
        </li>`)}</ul>` : html`<small>No places</small>`}</li>`;
    }));
    return html`<section aria-labelledby="host-impact"><h3 id="host-impact">Affected places</h3>
      <ul class="spaced-list">${rows}</ul></section>`;
  }

  for (const [action, endpoint, copy] of [
    ['reject', 'rejectHost', 'This request is rejected. This key will not receive work. The computer does not ask again by itself. To connect it later, choose Connect again in the setup of this server on Windows, or run sudo vernimp-agent enroll --adopt --new-code on Linux.'],
    ['revoke', 'revokeHost', 'Removing the computer revokes its agent identity and stops new work. Certificates on the computer, its places and the history stay. Deliveries wait until the computer joins again. This does not uninstall the agent.'],
  ]) V.actions.register(`${action}-host`, (el) => {
    const h = hostOf(el);
    if (!h) return;
    const removing = action === 'revoke';
    const label = removing ? 'Remove' : 'Reject';
    const token = V.current.token;
    let impact;
    const refresh = () => {
      if (token !== V.current.token || V.app.expired) return;
      if (V.current.data?.host) location.hash = '#hosts';
      else return V.app.reload();
    };
    V.approvals.perform({
      heading: `${label} ${h.hostname}`, confirm: `${label} host`, tone: 'danger', hasKey: false,
      body: html`<p>${copy}</p>`,
      noDefault: removing,
      detailsRequired: removing,
      async details() {
        impact = await removalImpact(h);
        return impact;
      },
      confirmationAction: action,
      typedTarget: h.hostname,
      request: () => [endpoint, { params: { id: h.id } }],
      done: removing ? '' : 'Computer rejected.',
      showResult: removing && (() => html`<p role="status">Computer removed. Its identity was revoked.</p>
        <p>The list reflects the check before removal. Check each affected place before you resume deliveries.</p>${impact}`),
      after: removing ? () => $('#modal').addEventListener('close', refresh, { once: true }) : refresh,
    });
  });

  /** Only a computer whose identity is already revoked is offered for deletion. */
  V.actions.register('delete-host', (el) => {
    const h = getHost(el.dataset.id);
    if (!h || h.state !== 'revoked' || !may('manage') || api.isSample()) return;
    V.approvals.perform({
      heading: `Delete ${h.hostname} permanently?`, confirm: 'Delete permanently', tone: 'danger', hasKey: false, noDefault: true,
      body: html`<p>${h.hostname} disappears from Agents, with its inspection results and its unused target connection. This cannot be undone.</p>
        <p>The audit log and past deliveries stay. Nothing changes on the computer itself: an installed agent stays there and can ask to join again as a new computer.</p>`,
      request: () => ['deleteHost', { params: { id: h.id } }],
      done: `${h.hostname} is deleted.`,
      after() {
        if (location.hash.startsWith('#consumers/connections/')) location.hash = '#consumers/connections';
        else if (V.current.data?.host) location.hash = '#hosts';
        else return V.app.reload();
      },
    });
  });

  // ---- inspect and mode -----------------------------------------------------------------------
  // Inspecting only reads, so it starts at once, without a dialog. The page says that it waits for the
  // agent's next check-in and reloads by itself until the job has finished; form choices are kept.
  const inspections = new Map(); // host id -> { jobId, hostname, state }
  const inspectionOf = (id) => inspections.get(id) || null;
  async function followInspections() {
    for (const [id, entry] of inspections) {
      if (!['queued', 'running'].includes(entry.state)) continue;
      try {
        const job = await api.call('job', { params: { id: entry.jobId } });
        entry.state = job.state;
      } catch (error) {
        if (error.status === 401 || error.updateHold) throw error;
        entry.state = 'unknown';
      }
      inspections.set(id, entry);
    }
  }
  const inspecting = () => [...inspections.values()].some((e) => ['queued', 'running'].includes(e.state));
  function inspectionStatus(id) {
    const entry = inspectionOf(id);
    if (!entry) return '';
    const job = html`<a href="#jobs/${encodeURIComponent(entry.jobId)}">View job</a>`;
    if (['queued', 'running'].includes(entry.state)) return html`<p class="inspect-status" role="status" id="inspect-status"><span class="spinner" aria-hidden="true"></span>
      Inspection ${entry.state === 'running' ? 'running' : 'queued'} for ${entry.hostname}. Waiting for the agent’s next check-in; this page updates by itself. ${job}</p>`;
    if (entry.state === 'succeeded') return html`<p class="inspect-status" role="status" id="inspect-status">Inspection of ${entry.hostname} finished. The services below are from that report. ${job}</p>`;
    if (entry.state === 'unknown') return html`<p class="notice" role="status" id="inspect-status">The console could not read the inspection job. ${job}</p>`;
    return html`<p class="notice" role="status" id="inspect-status">The inspection of ${entry.hostname} did not finish. ${job} to see why.</p>`;
  }
  V.hostInspection = { updateAgentLabel, status: inspectionStatus, follow: followInspections, busy: inspecting, rowAction: inspectRow, codes: codesPanel, attention, connects };
  // The approval the console states when the server preview does not know a host action (tests read it too).
  V.hostApprovalNeed = workerHostNeed;
  V.actions.register('inspect-host', async (el) => {
    const id = el.dataset.id;
    const h = getHost(id) || { id, hostname: el.dataset.hostname || 'the computer' };
    const fromRow = el.dataset.report === 'host';
    if (!may('deploy') || el.disabled || (fromRow && (h.state !== 'active' || api.isSample()))) return;
    const token = V.current.token;
    el.disabled = true;
    const view = V.views[V.current.name];
    const place = el.closest('.notice, .hint, .empty, .actions') || el.parentElement;
    try {
      const r = await api.call('inspectHost', { params: { id } });
      inspections.set(id, { jobId: r.jobId, hostname: h.hostname, state: 'queued' });
    } catch (error) {
      el.disabled = false;
      if (error.status === 401) return;
      toast(`${h.hostname} was not inspected. ${V.forms.explain(error)}`, { tone: 'error' });
      return;
    }
    if (fromRow) {
      const page = '#hosts/' + encodeURIComponent(id);
      if (token !== V.current.token) return;
      if (location.hash !== page) { location.hash = page; return; }
      // The page of the computer is open already: it says that the inspection waits, where the agent is described.
      el.disabled = false;
      await V.app.reload();
      const agent = $('#system-access');
      if (agent) agent.open = true;
      return;
    }
    if (!view?.form) {
      el.disabled = false;
      await V.app.reload();
      return;
    }
    // A form is never redrawn under the person's hands: the status is said in place, and when the
    // report is in, one link reopens the form with the same certificate and destination chosen.
    const status = document.createElement('div');
    place?.after(status);
    el.hidden = true;
    const hash = location.hash;
    const show = () => {
      put(status, inspectionStatus(id));
      const entry = inspectionOf(id);
      if (entry?.state === 'succeeded') {
        const form = document.querySelector('#main form');
        const chosen = new URLSearchParams(hash.split('?')[1] || '');
        const certificate = form?.querySelector('[name="certificateId"]')?.value;
        const kind = form?.querySelector('[name="kind"]')?.value;
        if (certificate && certificate !== '+new') chosen.set('certificate', certificate);
        if (kind) { chosen.set('kind', kind); chosen.set('place', kind); }
        const link = document.createElement('a');
        link.href = hash.split('?')[0] + (chosen.size ? '?' + chosen : '');
        link.textContent = 'Show the inspected services';
        link.className = 'button primary';
        link.id = 'inspect-reload';
        link.onclick = (event) => { event.preventDefault(); history.replaceState(null, '', link.href); V.app.redraw(); };
        status.append(link);
      }
    };
    show();
    const poll = async () => {
      if (location.hash !== hash || !status.isConnected) return;
      try { await followInspections(); } catch { return; }
      show();
      if (inspecting()) setTimeout(poll, 3000);
    };
    setTimeout(poll, 3000);
  });

  V.actions.register('host-mode', (el) => {
    const h = getHost(el.dataset.id);
    const mode = el.dataset.mode;
    if (!h || !['inspect', 'deliver'].includes(mode)) return;
    const named = { type: 'worker_host', id: h.id };
    const delivering = mode === 'deliver';
    V.approvals.perform({
      heading: delivering ? `Allow delivery to ${h.hostname}` : `Switch ${h.hostname} to inspect only`,
      confirm: delivering ? 'Allow delivery' : 'Switch to inspect only', hasKey: false, tone: delivering ? 'primary' : '', noDefault: delivering,
      question: delivering ? { action: 'enable_worker_delivery', workerHostId: h.id } : undefined,
      subjects: [{ ...named, name: h.hostname, environment: h.environment }], confirmObject: named,
      // Allowing delivery is itself the go-ahead for deliveries already waiting for this host: the server
      // queues them at once, without another Deliver step. Every way into this dialog says so here.
      body: delivering
        ? html`<p>Today ${h.hostname} only reads. From now on VERNIMP may send it certificates and their private keys for every approved pairing that uses it.</p>
          <p data-delivery-starts><strong>A certificate version already waiting for ${h.hostname} can start delivering right away</strong>, without another Deliver step. Later versions are delivered as they become due.</p>
          <p class="hint">This does not approve any delivery. A production delivery still needs its own matching approval.</p>`
        : html`<p>VERNIMP stops delivering certificates to ${h.hostname}. <strong>For certificate delivery, any open writing lease for this computer is cancelled.</strong></p>`,
      request: () => ['setHostMode', { params: { id: h.id }, body: { mode } }],
      done: delivering ? `Delivery is allowed on ${h.hostname}. A waiting version may already be on its way; its certificate page shows the progress.` : `${h.hostname} is inspect only.`, after: () => V.app.reload(),
    });
  });
  V.actions.register('update-host-agent', (el) => {
    const h = getHost(el.dataset.id);
    const version = h?.agent_updates?.available_version;
    const sha256 = h?.agent_updates?.available_sha256;
    if (!version || !sha256) return;
    const named = { type: 'worker_host', id: h.id };
    V.approvals.perform({
      heading: `Update the agent on ${h.hostname}`, confirm: 'Update agent', hasKey: false,
      question: { action: 'agent_update', workerHostId: h.id, agentVersion: version, agentSha256: sha256 },
      subjects: [{ ...named, name: h.hostname, environment: h.environment }], confirmObject: named,
      body: html`<p>Install agent version <strong>${version}</strong>. The agent service restarts and restores ${h.agent_version} if the replacement cannot connect within 10 minutes.</p>`,
      request: () => ['updateHostAgent', { params: { id: h.id }, body: { version, sha256 } }],
      done: 'Agent update queued. Its progress appears on this computer page.', after: () => V.app.reload(),
    });
  });

  V.actions.register('host-agent-update-policy', (el) => {
    const h = getHost(el.dataset.id);
    if (!h) return;
    const production = h.environment === 'production';
    const serverDefault = UPDATE_POLICY[h.agent_updates?.production_default];
    const root = openModal(html`<h2 id="modal-title">Update policy for ${h.hostname}</h2><div id="agent-policy-form"></div>`);
    V.forms.mount($('#agent-policy-form', root), {
      submit: 'Save policy',
      fields: [{ name: 'policy', label: 'Agent software updates', type: 'select', required: true, noPlaceholder: true,
        value: el.dataset.policy || (production && h.agent_update_policy_source === 'default' ? 'inherit' : h.agent_update_policy),
        options: [
          ...(production ? [{ value: 'inherit', label: serverDefault ? `Use server default (${serverDefault})` : 'Use server default' }] : []),
          ...Object.entries(UPDATE_POLICY).map(([value, label]) => ({ value, label })),
        ],
        hint: production ? 'Manual requires a single-use approval for each release. Off blocks agent updates and approvals.'
          : 'Manual requires a single-use approval. Off blocks updates and approvals. Automatic also needs the lab and staging setting.' }],
      onSubmit: ({ policy }) => api.call('setHostAgentUpdatePolicy', { params: { id: h.id }, body: { policy } }),
      onSuccess() { closeModal(); toast('Agent update policy saved.'); V.app.reload(); },
    });
  });

  V.actions.register('automatic-agent-updates', () => {
    const enabled = !V.current.data?.updates?.automatic_updates;
    V.approvals.perform({
      heading: enabled ? 'Turn on automatic updates for lab and staging' : 'Turn off automatic updates for lab and staging',
      confirm: enabled ? 'Turn on automatic updates' : 'Turn off automatic updates', hasKey: false,
      body: enabled
        ? html`<p>Lab and staging computers whose policy is Automatic can install the agent shipped with this server.</p>`
        : html`<p>New automatic updates pause for lab and staging. An agent that has already downloaded its update can finish.</p>`,
      request: () => ['setAutomaticAgentUpdates', { body: { enabled } }],
      done: enabled ? 'Automatic agent updates are on.' : 'Automatic agent updates are off.', after: () => V.app.reload(),
    });
  });

  void linkButton;
})();
