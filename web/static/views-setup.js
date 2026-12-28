// Setup records a review of the installation. Settings and secrets go through
// their existing console forms, including the usual tests and approvals.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, title, put, chip, environment, linkButton, dateTime, button: actionButton, $ } = ui;
  const steps = [
    { id: 'platform', label: 'Backup', heading: 'Make a first backup', href: '#settings/backup', reads: ['health', 'backupStatus'] },
    { id: 'sources', label: 'Certificate source', heading: 'Where do your certificates come from?', href: '#settings/ca', reads: ['caProfiles', 'caCatalogue', 'dnsProfiles', 'certificates', 'hosts'] },
    { id: 'dns', label: 'Domain proof', heading: 'How does VERNIMP prove that a name is yours?', href: '#settings/dns', reads: ['dnsProfiles', 'dnsProviders', 'caProfiles', 'certificates'] },
    { id: 'targets', label: 'First delivery', heading: 'Where should the first certificate go?', href: '#secure', reads: ['adapters', 'discoveryScanJobs', 'discoverySources', 'certificates'] },
    { id: 'notifications', label: 'Alerts', heading: 'Who is told when something needs attention?', href: '#settings/notifications', reads: ['notificationChannels', 'notificationKinds', 'notificationRules', 'notificationOutbox', 'certificates', 'teams'] },
    { id: 'signin', label: 'Sign-in', heading: 'Who signs in?', href: '#settings/signin', reads: ['signInConfig', 'ldapConfig', 'tenantLDAPConfig'] },
    { id: 'policies', label: 'Automation', heading: 'What VERNIMP does by itself', href: '#settings/policy', reads: ['mcpSettings', 'approvals', 'policy', 'discoveryPolicy', 'cleanup'] },
  ];
  const INTRO = 'Seven short steps. Leave at any time, your place is kept.';
  const statusText = { saved: 'Reviewed', deferred: 'Skipped', untouched: 'Not reviewed' };
  const available = () => !api.isSample() && V.app.session?.user?.role === 'admin';
  V.setupGuide = {
    // Set while the guide is under way in this tab, so that a page it leads to can offer the way back.
    open: false,
    async shouldOpen() {
      if (!available()) return false;
      try {
        const { autoOpen, version } = await api.call('setupGuide');
        if (!autoOpen) return false;
        await api.call('saveSetupGuide', { body: { version, action: 'show' } });
        return true;
      } catch {
        // Availability of the guide does not decide whether the console can open.
        return false;
      }
    },
  };

  // While the port for agents is off the server answers 404 to the list of computers: there are none, and nothing failed.
  const read = (name, params) => api.call(name, { params }).catch((problem) => name === 'hosts' && problem.status === 404 ? { hosts: [] } : null);
  /** A certificate as its own page has it, with its order. `unknown`: the server did not say, and what it confirmed last stays. */
  async function readTest(c, made) {
    try {
      const confirmed = await api.call('certificateWithDestinations', { params: { id: c.id } });
      if (made?.certificate.id === c.id) made.certificate = confirmed; // a newer one may have been made meanwhile
      return confirmed;
    } catch (problem) {
      return problem.status === 404 ? null : { ...c, unknown: true };
    }
  }
  /** `made`: the test certificate that this visit of the guide made, and why its order was refused. */
  async function load(state, selection = {}, made = null) {
    const active = steps.find((step) => state.step === step.id);
    const reads = active.reads.filter((name) => ui.inTenant() ? !['backupStatus', 'signInConfig', 'ldapConfig'].includes(name) : name !== 'tenantLDAPConfig');
    if (!reads.includes('caProfiles')) reads.push('caProfiles');
    if (reads.includes('mcpSettings') && api.ENDPOINTS.productionAgentUpdates) reads.push('productionAgentUpdates');
    const values = Object.fromEntries(await Promise.all(reads.map(async (name) => [name, await read(name)])));
    if (active.id === 'sources' || active.id === 'dns') {
      const locals = values.caProfiles?.caProfiles.filter((profile) => profile.source === 'vernimp') || [];
      values.issuingCAs = new Map(await Promise.all(locals.map(async ({ id }) => [id, await read('issuingCa', { id })])));
      // The list was read just now, so it may know more than what this visit remembers.
      const c = made ? { ...made.certificate, ...values.certificates?.certificates.find((listed) => listed.id === made.certificate.id) } : lastWithoutSystem(values);
      values.testCertificate = c && await readTest(c, made);
    }
    if (active.id === 'targets') {
      // Only carry an explicit choice from this visit. After a reload, offer existing certificates
      // by name. Never assume that the newest one is the one the administrator meant.
      const tests = (values.certificates?.certificates || []).filter((c) => nonProduction(c) && !c.source &&
        !c.registrationOnly && !c.registrationFor?.length && !c.archived && !c.keyDeliveryRestricted && !c.keyComputer && !c.deleted)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      values.deliveryTests = tests;
      const chosen = tests.find((c) => c.id === made?.certificate.id && !c.totalBindings && usable(c));
      // A saved request can be refused, or deliberately left without an order.
      // Only a running order should delay the form for adding a system.
      const pending = tests.find((c) => c.id === made?.certificate.id && !c.currentVersion);
      if (pending) {
        const order = await readTest(pending, made);
        if (order?.unknown || ordering(order?.latestIssueJob)) values.waitingFor = pending;
      }
      if (chosen) values.chosenId = chosen.id;
      if (values.certificates && !values.waitingFor) {
        values.secure = await V.views.secure.load({ certificate: chosen?.id }).catch(() => null);
      }
    }
    return { state, values, selection, made, dnsResults: new Map() };
  }

  // Whether the current settings already show what a step is for. `met` stays undefined where only a person can
  // tell. Nothing here blocks: a step that is not done can be set up later.
  const signs = (values) => (values.caProfiles?.caProfiles || []).some((p) => p.source !== 'vernimp' || values.issuingCAs?.get(p.id)?.status === 'active');
  const directory = ({ ldapConfig, tenantLDAPConfig }) => ui.inTenant() ? tenantLDAPConfig : ldapConfig;
  const signInOn = (values) => !ui.inTenant() && values.signInConfig?.active ? 'microsoft' : directory(values)?.active ? 'ldap' : 'local';
  // The answer in view: what a person chose, else what is on, else what was set up and is not on yet.
  const signInAnswer = (values, selection) => {
    const on = signInOn(values);
    return selection.signin || (on !== 'local' ? on : !ui.inTenant() && values.signInConfig?.tenantId ? 'microsoft' : directory(values)?.directory?.servers?.length ? 'ldap' : 'local');
  };
  /** A manual backup whose end is unknown, unless a later backup has settled the matter. */
  const unconfirmedBackup = (status) => {
    const last = status?.manualBackup?.lastResult;
    return last?.outcome === 'unconfirmed' && !(Date.parse(status.lastBackup?.createdAt) > Date.parse(last.recordedAt));
  };
  const goals = {
    platform: ({ backupStatus }) => ui.inTenant() ? { text: 'Done when you know who looks after the server.' }
      : { text: 'Done when the first backup is recorded.', done: 'The first backup is recorded.',
        met: !!backupStatus?.lastBackup && !unconfirmedBackup(backupStatus) },
    sources: (values) => ({ text: 'Done when one source can sign.', done: 'A source can sign.', met: signs(values) }),
    dns: (values) => needsDNS(values) ? { text: 'Done when a provider is listed.', done: 'A provider is listed.', met: !!values.dnsProfiles?.dnsProfiles.length }
      : { done: 'Your sources do not ask for this.', met: true },
    targets({ certificates }) {
      const matches = (c) => !c.archived && !c.deleted && !deliveryProblem(c);
      const verified = certificates?.certificates.some((c) => c.verifiedBindings > 0 && matches(c));
      const installed = certificates?.certificates.some((c) => c.unprobedBindings > 0 && matches(c));
      return { text: 'Done when a system uses a certificate from VERNIMP. For a live check, the fingerprint, name and chain must all pass.', met: !!(verified || installed),
        done: verified ? 'VERNIMP has seen a certificate in use.' : 'A certificate is installed. Live verification is still open. Choose a service with a reachable TLS address to check what clients receive.' };
    },
    notifications: ({ notificationChannels, notificationOutbox }) => ({ text: 'Done when you send a test message.', done: 'Test message sent. Check that it arrived.', met: !!notificationChannels?.channels.some((c) => testSent({ notificationOutbox })(c.id)) }),
    signin(values, selection) {
      if (!(ui.inTenant() ? values.tenantLDAPConfig : values.signInConfig)) return { text: 'Could not load the sign-in settings. Local accounts keep working.' };
      const answer = signInAnswer(values, selection);
      return { text: 'Done when the directory is switched on.', done: answer === 'local' ? 'Local accounts work. A directory can follow at any time.' : 'People sign in with the directory.',
        met: answer === 'local' || answer === signInOn(values) };
    },
    policies: ({ policy, cleanup }) => ({ text: 'Could not load all rules. Reload the page before you rely on them.', done: 'These rules are in effect.', met: policy && cleanup ? true : undefined }),
  };
  // What a step shows about itself and the way on come from this one answer.
  const verdict = ({ state, values, selection }) => goals[state.step](values, selection);
  const wayOn = (data) => verdict(data).met === false ? { action: 'defer', label: 'Skip this step' } : { action: 'continue', label: 'Continue' };
  const goal = (data) => {
    const { text, done, met } = verdict(data);
    return html`<p class="setup-goal">${met === true && chip('success', 'Done')}${met === false && chip('neutral', 'Open')} <span>${met ? done : text}</span></p>`;
  };
  // Only an ACME CA asks for proof of a name. Unknown sources count as asking.
  const needsDNS = ({ caProfiles }) => !caProfiles || caProfiles.caProfiles.some((p) => p.source === 'acme');
  // Before a source is chosen nobody can say that the proof is not needed.
  const notNeeded = (id, values) => id === 'dns' && values.caProfiles?.caProfiles.length > 0 && !needsDNS(values);

  const checkedAt = (value) => value ? dateTime(value) : 'Unavailable';
  const definitions = (rows) => html`<dl class="definition setup-definitions">${rows.map(([name, value]) => html`
    <div><dt>${name}</dt><dd>${value}</dd></div>`)}</dl>`;
  const links = (...items) => html`<div class="actions">${items.map(([label, href]) => linkButton(label, href))}</div>`;
  const section = (heading, explanation, body) => html`<section class="setup-section">
    <h3>${heading}</h3>${explanation && html`<p>${explanation}</p>`}${body}</section>`;
  // One question, asked with radio buttons. Only the branch of the chosen answer is shown.
  const choice = (id, label, options, selected) => html`<fieldset class="setup-choice">
    <legend class="${label ? '' : 'visually-hidden'}">${label || steps.find((step) => step.id === id).heading}</legend>
    ${options.map(([value, name, detail]) => html`<label><input type="radio" name="setup-choice-${id}" value="${value}" data-setup-pick="${id}" ${value === selected && html`checked`} />
      <span><strong>${name}</strong><small>${detail}</small></span></label>`)}</fieldset>`;
  // An open branch shows its form at once. A closed one only when a person opens it.
  const branch = (value, selected, body, open = true) => html`<div class="setup-branch" data-setup-branch="${value}" ${open && html`data-setup-open`} ${value !== selected && html`hidden`}>${body}</div>`;
  const now = (body, open = true) => branch('now', 'now', body, open);
  const another = (label, body) => html`<details class="setup-more"><summary>${label}</summary><div>${body}</div></details>`;
  const more = (...rows) => html`<details class="setup-more"><summary>Related settings</summary><ul class="plain setup-options">${rows.filter(Boolean).map(([[label, href], text]) => html`<li>
    <a href="${href}">${label}</a><span>${text}</span></li>`)}</ul></details>`;
  const serverSettings = () => V.views['settings-server'] && ui.settingOpen('server');
  const editor = (id, label) => html`<details class="setup-editor" data-setup-editor name="setup-editor">
    <summary id="setup-${id}-title">${label}</summary><div data-setup-editor-host="${id}"></div></details>`;
  const rowsOf = (values) => [values.caProfiles?.caProfiles, values.dnsProfiles?.dnsProfiles, values.notificationChannels?.channels, values.discoveryScanJobs?.items];
  // What was added since the step opened stays in view, however long the list is.
  const markAdded = (values, before) => rowsOf(values).forEach((rows, i) => {
    const known = rowsOf(before)[i];
    for (const row of known && rows ? rows : []) row.added = known.find((old) => old.id === row.id)?.added ?? !known.some((old) => old.id === row.id);
  });
  const addedFirst = (a, b) => !!b.added - !!a.added;
  // A step shows a handful: what was just added, then what waits for a person. The page of the list has them all.
  const SHOWN = 3;
  const waits = (item) => (item.status && item.status !== 'ok') || item.state === 'pending';
  const list = (items, empty, row, { name = (item) => item.name, page } = {}) => {
    if (items == null) return html`<p>Could not load the current settings.</p>`;
    if (!items.length) return empty && html`<p>${empty}</p>`;
    const shown = page && items.length > SHOWN + 1 ? [...items].sort((a, b) => addedFirst(a, b) || waits(b) - waits(a)).slice(0, SHOWN) : items;
    return html`<ul class="plain setup-rows">${shown.map((item) => html`<li>
      <div><strong>${name(item)}</strong> ${item.environment && environment(item.environment)} ${item.status && item.status !== 'ok' && chip('warning', 'Needs attention')}</div>${row(item)}</li>`)}</ul>
      ${shown.length < items.length && html`<p class="setup-rest"><a href="${page}">Show all ${items.length}</a></p>`}`;
  };
  const listHost = (name, body) => html`<div data-setup-list="${name}">${body}</div>`;

  const notificationData = (values) => values.notificationKinds && values.notificationChannels && values.notificationRules && values.notificationOutbox
    ? { ...values.notificationKinds, ...values.notificationChannels, ...values.notificationRules, ...values.notificationOutbox, certificates: values.certificates?.certificates || [], teams: values.teams?.teams || [] }
    : null;
  const dnsState = (profile, results) => {
    if (profile.testCleanup || results.get(profile.id)?.cleanupPending) return html`${chip('warning', 'Check test record')} <a href="#settings/dns">Review cleanup in DNS providers</a>`;
    if (profile.status && profile.status !== 'ok') return profile.statusDetail || 'Not usable';
    return results.has(profile.id) ? V.dnsTestStatus(results.get(profile.id)) : 'Not tested here yet';
  };
  const dnsList = (values, results) => list(values.dnsProfiles?.dnsProfiles, '', (p) => html`
    <p>${p.zones.join(', ')}${values.dnsProviders?.providers.find((d) => d.id === p.provider)?.journaledOnly
      ? ' · Test this DNS profile by issuing a certificate with a test CA.'
      : html` · <span data-dns-result="${p.id}" role="status">${dnsState(p, results)}</span>`}</p>
    ${values.dnsProviders?.providers.some((d) => d.id === p.provider && !d.journaledOnly) &&
      actionButton('Test…', { action: 'test-dns', data: { id: p.id, name: p.name, zones: p.zones.join(' '), challenge: p.challenge || '' } })}`, { page: '#settings/dns' });
  const issuingState = {
    active: 'Active', pending_activation: 'Awaiting activation', waiting_for_signed_certificate: 'Waiting for signed certificate',
  };
  const sourceList = (values) => list(values.caProfiles?.caProfiles, 'No certificate authorities configured.', (p) => {
    const ca = values.issuingCAs?.get(p.id);
    const acme = p.status && p.status !== 'ok' ? p.statusDetail || 'Needs attention'
      : p.accountRegistered ? 'Account registered at the CA' : 'Ready. The first order registers the account.';
    const manage = ca?.pendingGeneration ? 'Upload signed certificate…' : ca && !ca.activeGeneration ? 'Activate CA…' : '';
    return html`<p>${p.adcs ? `Microsoft AD CS · ${p.adcs.template}` : p.source === 'vernimp' ? issuingState[ca?.status] || 'Signing state unavailable' : p.source === 'manual' ? 'Signs uploaded requests' : acme}</p>
      ${(p.source === 'acme' || manage) && html`<div class="actions">${p.source === 'acme' && actionButton('Test directory…', { action: 'test-ca', data: { id: p.id, name: p.name } })}
        ${manage && actionButton(manage, { action: 'setup-issuing-ca', data: { id: p.id } })}</div>`}`;
  }, { page: '#settings/ca' });
  const nonProduction = (profile) => ['lab', 'staging'].includes(profile.environment);

  const usable = (c) => c.currentVersion > 0 && !c.leakedKeyValid && !['expired', 'revoked'].includes(c.state) && Date.parse(c.notAfter) > ui.clock.now();

  function testProfiles(values) {
    const dnsProfiles = values.dnsProfiles?.dnsProfiles.filter(nonProduction) || [];
    const caProfiles = values.caProfiles?.caProfiles.filter((p) => nonProduction(p) && (
      p.source === 'adcs-agent' || p.source === 'acme'
      || (p.source === 'vernimp' && values.issuingCAs?.get(p.id)?.status === 'active')
    )) || [];
    return { caProfiles, dnsProfiles };
  }
  // After a reload nobody knows which certificate the guide made. The newest one of a CA for tests that goes to no
  // system may be it, so the guide names it as that and orders nothing for it.
  function lastWithoutSystem(values) {
    const cas = testProfiles(values).caProfiles;
    return (values.certificates?.certificates || []).filter((c) => nonProduction(c) && !c.source && !c.totalBindings && !c.registrationOnly && !c.registrationFor?.length
      && !(c.notAfter && Date.parse(c.notAfter) <= ui.clock.now()) && cas.some((p) => p.id === c.caProfileId))
      .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))[0];
  }
  const ordering = (job) => ['queued', 'running'].includes(job?.state);
  /** How far it is: its state, what that means, and what a person does about it. `refused`: why the order was not taken. */
  function progress(c, refused) {
    const job = c.latestIssueJob, request = c.adcsRequest?.jobId === job?.id && c.adcsRequest;
    const reason = job && V.causes.sentence(job.cause, job.error);
    const issue = actionButton('Issue…', { action: 'issue', data: { id: c.id } });
    if (c.unknown) {
      const { level, words } = c.currentVersion || job ? progress({ ...c, unknown: false }) : { level: 'grey', words: 'Status unavailable' };
      // Good news counts only while the server confirms it.
      return { level: level === 'green' ? 'grey' : level, words, text: html`${!job && !c.currentVersion && refused} Couldn’t check the ${c.currentVersion ? 'certificate' : 'order'}. Trying again.` };
    }
    if (c.currentVersion) {
      const [tone, words] = ui.certificateState(c);
      return tone === 'error' ? { level: 'red', words, text: 'It was issued, but must not be used. Open it to see why.' }
        : { level: 'green', words: 'Issued', text: html`Valid until ${ui.date(c.notAfter)}. It stays in VERNIMP until you deliver it.` };
    }
    if (job && request?.state === 'pending') return { level: 'waiting', words: 'Waits for approval at the CA', text: 'Somebody who manages the CA has to issue the request there. VERNIMP then fetches the certificate by itself.' };
    if (ordering(job)) return V.repair.waits(job)
      ? { level: 'amber', words: 'Not issued yet', text: html`${reason} VERNIMP tries again ${V.parts.moment(job.nextRunAt)}.`, act: V.repair.control(V.repair.order(job), '') }
      : { level: 'running', words: 'Being issued…', text: 'This can take a few minutes. This line follows by itself.' };
    if (job?.approvalQuestion) return { level: 'amber', words: 'Waits for approval', text: 'Approve the order on the page of the certificate.' };
    if (job && job.state !== 'succeeded') {
      const fix = V.repair.order(job);
      return { level: 'red', words: 'Not issued', text: reason, act: fix?.label ? V.repair.control(fix, '') : job.state === 'cancelled' ? issue
        : V.model.canRetryJob(job, null, c.adcsRequest) && c.actions?.retryOrder?.allowed && actionButton('Retry issuing', { action: 'retry-job', data: { job: job.id, kind: job.kind, label: `Order for ${c.name}` } }) };
    }
    return { level: refused ? 'red' : 'grey', words: 'Not ordered', text: refused || 'The certificate is defined. Nothing was asked of the CA yet.', act: issue };
  }
  const withIssuer = (c, values) => ({ ...c, issuerSource: values.caProfiles?.caProfiles.find((p) => p.id === c.caProfileId)?.source });
  function issuance({ values, made }) {
    const c = values.testCertificate;
    if (!c) return '';
    const { level, words, text, act } = progress(c, made?.refused);
    return html`<ul class="plain setup-rows"><li><div>${!made && 'Last certificate without a system: '}<strong class="break">${c.name}</strong> ${environment(c.environment)}</div>
      <p>${ui.state(level, words)}</p><p class="break">${text}</p>
      <div class="actions">${made && act}${linkButton('Open certificate', `#certificates/${encodeURIComponent(c.id)}`)}</div></li></ul>`;
  }
  // A test certificate proves the source before anything is delivered.
  function testIssuance(data, first) {
    const shown = !!data.values.testCertificate;
    const body = html`<div data-setup-list="issuance" role="status" tabindex="-1">${issuance(data)}</div>
      ${now(editor('test-certificate', data.made ? 'Make another test certificate' : 'Make a test certificate'), !shown)}`;
    return first || shown ? section('Try it with a test certificate', shown ? '' : 'For Display name, try Test portal. Under DNS SANs, enter the name clients use, for example portal.example.test. Issuing leaves the service unchanged.', body)
      : another('Try it with a test certificate', body);
  }
  function scanList(values, runs = new Map()) {
    const restriction = V.discovery.scanRestriction(values.discoverySources?.scanAllowlist);
    const jobs = list(values.discoveryScanJobs?.items, '', (scan) => {
      const run = runs.get(scan.id);
      return html`<p>${run ? html`Scan started. <a href="${run}">View live results</a>` : scan.lastRunState?.replaceAll('_', ' ') || 'No run recorded'}</p>
        <div class="actions">${actionButton('Edit…', { action: 'discovery-edit-scan', data: { id: scan.id } })}
          ${!restriction && actionButton('Run now', { action: 'discovery-run-scan', data: { id: scan.id },
            allowed: !scan.paused && !['queued', 'running'].includes(scan.lastRunState), reason: 'Resume this scan or wait for the current run to finish.' })}</div>`;
    }, { page: '#discovery/scan-jobs' });
    return html`${restriction?.notice}<div class="actions">${linkButton('Monitor endpoints', '#discovery/monitored-endpoints')}
      ${actionButton(restriction ? 'Prepare a scan…' : 'New Discovery scan…', { action: 'discovery-edit-scan', data: { id: '' } })}</div>
      ${jobs}`;
  }
  const testSent = ({ notificationOutbox }) => (id) => notificationOutbox?.messages.find((m) => m.event === 'test' && m.channel_id === id)?.state === 'sent';
  const notificationsList = (values) => {
    const data = notificationData(values);
    const total = data?.channels.length;
    const sent = testSent(values);
    if (data) data.channels = [...data.channels].sort((a, b) => addedFirst(a, b) || sent(a.id) - sent(b.id)).slice(0, total > SHOWN + 1 ? SHOWN : total);
    const rest = total > SHOWN + 1 && html`<p class="setup-rest"><a href="#settings/notifications">Show all ${total} channels</a></p>`;
    return data ? html`${V.views['settings-notifications'].render(data, { embedded: true, rest })}` : html`<p>Could not load the notification settings.</p>`;
  };

  function platform({ health, backupStatus }) {
    const backup = backupStatus?.lastBackup;
    const manual = backupStatus?.manualBackup;
    const unconfirmed = unconfirmedBackup(backupStatus);
    // The page's clock follows the server, so the gap to this computer is what the page had to add.
    const apart = health?.serverTime ? Math.abs(Date.parse(health.serverTime) - Date.now()) : 0;
    return html`${ui.inTenant() ? html`<p>The administrator of the server makes the backups. They cover the whole installation, this tenant included.</p>`
      : unconfirmed ? html`<p class="notice"><strong>Last manual backup unconfirmed.</strong> Check the archive before you start another one.</p>`
      : backup ? html`<p>${backup.authenticated ? 'Verified backup' : 'Recorded backup'} at ${checkedAt(backup.createdAt)}. From now on one is made every day.</p>
          <p><strong>Keep the key separate from the backups.</strong> Copy the newest <code class="break">.vbackup</code> from the <code class="break">backups</code> folder beside the database to another computer. Store <code class="break">/etc/vernimp/kek</code> separately off this server. Keep a copy of the server configuration too.</p>`
      : !backupStatus ? html`<p>Could not load the backup status.</p>`
      : html`<p>Make a backup before adding certificates. VERNIMP also makes a daily backup.</p>`}
      ${!ui.inTenant() && html`${!backup && !unconfirmed && manual?.state === 'ready'
        ? html`<div class="actions">${actionButton('Back up now', { action: 'setup-backup', tone: 'primary' })}</div>`
        : links(['Open Backup', '#settings/backup'])}
        <p id="setup-backup-status" role="status"></p>`}
      ${apart >= 60e3 && html`<div class="notice"><p><strong>The clocks differ by ${ui.span(apart)}.</strong> The server says ${checkedAt(health.serverTime)}. Correct whichever clock is wrong: with a wrong time, CAs refuse orders and sign-in fails.</p>
        <button type="button" data-setup-action="recheck">Check again</button></div>`}
      ${health?.consoleNamesWithoutCertificate?.length ? html`<p class="notice">No certificate for ${health.consoleNamesWithoutCertificate.join(', ')}.</p>` : ''}`;
  }

  function signIn(values, selection) {
    const { signInConfig: config, ldapConfig, tenantLDAPConfig } = values;
    const tenant = ui.inTenant();
    const picked = signInAnswer(values, selection);
    const settings = tenant ? tenantLDAPConfig && { tenantLDAPConfig } : config && { ...config, ldapConfig };
    const embedded = (part) => settings ? V.views['settings-signin'].render(settings, { embedded: true, part }) : html`<p>Could not load the sign-in settings. Local accounts keep working.</p>`;
    const ldap = directory(values);
    return html`${choice('signin', '', [
      ['local', 'Only local accounts', 'People you add in VERNIMP.'],
      !tenant && ['microsoft', 'Microsoft Entra ID', 'The accounts of Microsoft 365 or Azure.'],
      ['ldap', 'LDAP directory', 'Active Directory, OpenLDAP or FreeIPA.'],
    ].filter(Boolean), picked)}
      ${branch('local', picked, html`<p>Add a second administrator, so that one lost password never locks you out.</p>${links(['Open Users', '#settings/users'])}`)}
      ${!tenant && branch('microsoft', picked, embedded('microsoft'), !config?.tenantId)}
      ${branch('ldap', picked, embedded('ldap'), !ldap?.active && !ldap?.canActivate)}`;
  }

  function sources(data) {
    const { values, selection } = data;
    const profiles = values.caProfiles?.caProfiles || [];
    const picked = selection.sources;
    const unavailableCA = html`<p>Could not load the CA settings. <a href="#settings/ca">Open Certificate authorities</a> to try again.</p>`;
    const pick = html`${choice('sources', profiles.length ? 'Which kind?' : '', [
      ['public', 'A public CA', 'Let’s Encrypt and other ACME providers.'],
      ['own', 'A CA of my own, here', 'For a first test without public DNS.'],
      ['adcs', 'Our Microsoft AD CS', 'Your Windows CA signs, through an agent.'],
      ['existing', 'Certificates I already have', 'Found on your systems, or signed by hand.'],
    ], picked)}
      ${branch('public', picked, values.caCatalogue ? html`<p>Start with staging. Browsers won’t trust the test certificate. You’ll prove the name in the next step.</p>
        ${editor('ca', 'Add an ACME CA')}` : unavailableCA)}
      ${branch('own', picked, values.caCatalogue ? html`<p>Name the CA, for example Office test CA. Keep Staging for a private test service. VERNIMP encrypts the CA key. Clients need to trust this CA.</p>${editor('issuing-ca', 'Create a VERNIMP CA')}` : unavailableCA)}
      ${branch('adcs', picked, values.hosts ? editor('adcs', 'Add Microsoft AD CS')
        : html`<p>Could not load the computers. <a href="#agents">Open Agents</a> to check the Windows computer, then return to the setup guide.</p>`)}
      ${branch('existing', picked, html`<p>No source is needed for these. Discovery finds the certificates that your systems use now, and you decide which ones VERNIMP takes over. For a CA that only signs uploaded requests, VERNIMP prepares each request and you return the certificate.</p>
        ${links(['Open Discovery', '#discovery'], ['Create a manual CSR', '#certificates/manual/new'])}`)}`;
    const internal = testProfiles(values).caProfiles.some((p) => p.source !== 'acme');
    return html`${!values.caProfiles && html`<p class="notice">Could not load the certificate authorities.</p>`}
      ${profiles.length > 0 && section('Your sources', '', listHost('sources', sourceList(values)))}
      ${(internal || values.testCertificate) && testIssuance(data, !values.certificates?.certificates.length && profiles.length <= SHOWN)}
      ${needsDNS(values) && signs(values) && !values.dnsProfiles?.dnsProfiles.length && html`<p class="next-step"><strong>Next.</strong> The CA asks for proof that the names are yours.</p>`}
      ${profiles.length ? another('Add another source', pick) : pick}
      ${more(
        !ui.inTenant() && [['Console address', '#settings/address'], 'The name people open, and its certificate. One from a CA that browsers trust ends the warning for everyone.'],
        ui.settingOpen('trust') && [['Review server trust', '#settings/trust'], 'Accept the certificate of this server on one computer.'],
        [['Edit ACME profiles', '#settings/ca'], 'Contact, trust and address of a CA.'],
        [['Manage External Account Binding credentials', '#settings/ca'], 'Some public CAs hand out a key for the first contact.'],
        V.views['settings-acme'] && [['ACME server profiles', '#settings/acme'], 'Let certbot and other clients get certificates from VERNIMP.'],
        V.views['settings-scep'] && [['SCEP and EST profiles', '#settings/scep'], 'Let printers, network devices and managed clients do the same.'],
        serverSettings() && [['EST listener', '#settings/server/listeners?setting=est_listen'], 'Devices that use EST need an address of their own. It is off at first.'],
        serverSettings() && [['Private CAs and test directories', '#settings/server/cas'], 'An ACME CA in your own network needs its address there first, a lab or staging CA its root.'],
        serverSettings() && [['Console access under Server settings', '#settings/server/console'], 'The address and port of the console, the names it answers to and the server address in links.'])}`;
  }

  function dns(data) {
    const { values, dnsResults } = data;
    const profiles = values.dnsProfiles?.dnsProfiles || [];
    const needed = needsDNS(values);
    const staging = values.caProfiles?.caProfiles.some((p) => p.source === 'acme' && p.environment === 'staging');
    const http = values.dnsProviders?.providers.some((p) => p.challenge === 'http-01');
    return html`${staging && !profiles.some(nonProduction) && html`<p>${profiles.length > 0 && 'Only production providers are listed. '}
      ${ui.inTenant() ? 'Staging zones apply only to the first tenant. In an added tenant, a DNS provider counts as production and needs approval. To test without approval, use a CA of your own.'
        : html`For a test, ${serverSettings() ? html`list your test zone in <a href="#settings/server/dns?setting=staging_zones">Staging zones</a>`
          : 'ask the server administrator to list your test zone in Staging zones'} before adding a provider. Otherwise it counts as production.`}</p>`}
      ${needed && !profiles.length && html`<p>Choose your DNS provider for a temporary DNS record. Wildcards require DNS.${http && !ui.inTenant() && html` For other names, choose <strong>HTTP-01 through this server</strong> if port 80 for each name reaches ${serverSettings() ? html`<a href="#settings/server/listeners?setting=http_validation_listen">HTTP-01 checks</a>` : 'this server’s HTTP-01 listener'}.`}</p>`}
      ${profiles.length > 0 && section('Your DNS providers', '', listHost('dns', dnsList(values, dnsResults)))}
      ${profiles.length > 0 && testProfiles(values).caProfiles.length > 0 && testIssuance(data, !values.certificates?.certificates.length && profiles.length <= SHOWN)}
      ${values.dnsProviders?.providers.length ? now(editor('dns', 'Add a DNS provider'), needed && !profiles.length) : html`<p>Could not load the DNS providers. <a href="#settings/dns">Open DNS providers</a> to try again.</p>`}
      ${more(
        [['Replace DNS provider credentials', '#settings/dns'], 'Change the access of a provider you have.'],
        serverSettings() && [['Answer without DNS', '#settings/server/listeners'], 'The CA can also ask port 80 or 443 of this server. That needs its own listener.'],
        serverSettings() && [['DNS servers and staging zones', '#settings/server/dns'], 'Zones that exist only in your network need private DNS servers. Staging needs a zone listed for tests.'])}`;
  }

  function verificationHint(kind) {
    if (V.model.isUnchecked(kind)) return 'VERNIMP cannot see over the network which certificate this service uses. A delivery is never verified.';
    if (kind.read_back_only) return 'Configuration only. A live TLS check is unavailable.';
    const scope = kind.public_endpoint ? 'public endpoint' : 'endpoint';
    if (kind.endpoint_from_target) return `Target supplies the ${scope} for the live check.`;
    if (kind.endpoint_optional) return `Without an endpoint, only configuration is checked. Add ${kind.public_endpoint ? 'a public' : 'an'} endpoint for a live check.`;
    return kind.public_endpoint ? 'Provide a public endpoint for the live check.' : 'Provide an endpoint for the live check.';
  }

  function serviceGuide(catalogue) {
    if (!catalogue) return html`<p>Could not load supported services. Open this step again.</p>`;
    const systems = catalogue.adapters.filter((a) => a.binding_kinds?.length);
    if (!systems.length) return html`<p>No delivery adapters are available. You can still watch a system.</p>`;
    return html`<details class="setup-more" id="setup-services">
      <summary>Find a supported service</summary>
      <label for="setup-service-search">System or service</label>
      <input id="setup-service-search" type="search" placeholder="Search by name" autocomplete="off" spellcheck="false">
      <p class="hint">These options come from installed adapters. Check the target version, permissions and service settings before delivery.</p>
      <p role="status" id="setup-service-status"></p>
      <ul class="plain setup-inventory">${systems.map((a) => html`<li>
        <strong>${a.display_name}</strong>
        <p>${a.capabilities.async_external_actor ? 'Enroll the computer and allow the service locally.' :
          a.capabilities.in_process ? 'Use the local console connection.' : 'Add or reuse a connection.'}</p>
        ${a.binding_kinds.map((kind) => html`<p data-service="${kind.kind}">${kind.description || kind.kind}
          <small>${verificationHint(kind)}${kind.affects_control_channel && ' A change affects the management connection.'}</small></p>`)}
      </li>`)}</ul>
    </details>`;
  }

  function bindServiceSearch(guide) {
    const search = $('#setup-service-search', guide);
    const status = $('#setup-service-status', guide);
    const normalize = (s) => s.toLowerCase().replaceAll('#', '').replace(/[_-]/g, ' ');
    search.oninput = () => {
      const words = normalize(search.value).trim().split(/\s+/);
      let count = 0;
      for (const system of guide.querySelectorAll('li')) {
        const name = $('strong', system).textContent;
        const before = count;
        for (const service of system.querySelectorAll('[data-service]')) {
          const index = normalize(`${name} ${service.dataset.service} ${service.textContent}`);
          service.hidden = !words.every((word) => index.includes(word));
          if (!service.hidden) count++;
        }
        system.hidden = count === before;
      }
      status.textContent = count ? `${count} matching ${count === 1 ? 'service' : 'services'}` :
        'No match. Try the service name or file format. To watch its expiry, open Only watch a system.';
    };
  }

  // A verified binding alone cannot establish client trust. The server may show
  // a failed renewal ahead of the live check, so do not claim success under an incident.
  function deliveryProblem(c) {
    if (c.state === 'expired' || (c.notAfter && Date.parse(c.notAfter) <= ui.clock.now())) return 'This certificate has expired. Check renewal before delivering again.';
    if (c.state === 'revoked' || c.status?.code === 'revoked') return 'This certificate was revoked. Deliver a valid replacement.';
    if (c.leakedKeyValid || c.status?.code === 'leaked') return 'The private key is compromised. Replace it before delivery.';
    if (['old_served', 'wrong_served'].includes(c.trouble?.kind) || ['old', 'other'].includes(c.seen))
      return 'The service answered with another certificate. Check the listener and any proxy, then compare the fingerprints again.';
    if (c.trouble?.kind === 'not_accepted') {
      if (c.trouble.code === 'name') return 'The certificate does not cover the name. Compare the live check’s server name with the DNS names on the certificate.';
      if (c.trouble.code === 'incomplete') return 'The chain is incomplete. Install the missing intermediate certificates on the service and check again.';
      if (c.trouble.code === 'untrusted') return c.environment === 'staging'
        ? 'The fingerprint matches. The chain is not trusted, which is common in staging. Verification stays open. Check the test client’s trusted roots or choose Skip this step to continue.'
        : 'The chain is not trusted. Check the issuing CA and which roots the client trusts.';
      return 'Clients can refuse this certificate. Open it to see why.';
    }
    if (c.trouble?.code === 'device_unreachable') return 'The system is unreachable. Check its address, port and firewall before retrying delivery.';
    if (c.failedBindings) return 'Delivery needs attention. Check the service address, port and name before retrying.';
    if (c.inProgressBindings) return 'Delivery is still in progress.';
    if (c.trouble || ['not_accepted', 'failed', 'not_right'].includes(c.status?.code)) return 'Open the certificate to review the problem and check the live fingerprint, name and chain.';
    if (c.servedNotAfter && Date.parse(c.servedNotAfter) <= ui.clock.now()) return 'The certificate last seen has expired. Check the service again.';
    if (c.status?.code === 'undelivered') return 'This certificate has not been delivered. Open the place to review delivery.';
    if (c.seen === 'stale') return 'The last check is out of date. Run a live check again.';
    if (c.seen === 'never' && !c.unprobedBindings) return 'No live check yet. Review delivery and run a live check.';
    return '';
  }

  function deliveryResult(c) {
    const problem = deliveryProblem(c);
    if (problem) return problem;
    if (c.verifiedBindings) return 'Seen live. Check that the name matches and the chain is trusted too.';
    if (c.unprobedBindings) return 'Installed without a live check. Add a reachable endpoint to see what clients receive.';
    return 'Delivery is not confirmed. Open the place and check whether delivery has started.';
  }

  // The step is the start of "Add a certificate" itself. The rest of that flow has pages of its own.
  function targets(values) {
    const agent = values.secure?.first && values.secure.adapters.some((a) => a.capabilities.async_external_actor);
    const chosen = values.secure?.certificate;
    const tests = values.deliveryTests || [];
    const ready = tests.filter((c) => !c.totalBindings && usable(c));
    const placed = tests.filter((c) => c.totalBindings);
    const pending = tests.filter((c) => !c.totalBindings && !c.currentVersion);
    const rows = (items, label, route, detail) => {
      const group = (part) => html`<ul class="plain setup-rows">${part.map((c) => html`<li>
        <div><a class="break" href="${route}${encodeURIComponent(c.id)}">${label}${c.name}</a> ${environment(c.environment)}</div>
        ${detail && html`<p>${detail(c)}</p>`}</li>`)}</ul>`;
      return html`${group(items.slice(0, SHOWN))}${items.length > SHOWN && html`<details><summary>Show ${items.length - SHOWN} more</summary>${group(items.slice(SHOWN))}</details>`}`;
    };
    return html`${chosen ? html`<p class="break">Use <strong>${chosen.name}</strong> ${environment(chosen.environment)} on a system in the same environment. Choose <strong>Deliver</strong> to approve this version and its private key. <strong>Order and deliver</strong> requests another certificate.</p>`
      : ready.length > 0 && html`<p>Already issued? Choose a certificate to deliver its existing version.</p>
        ${rows(ready, 'Use ', '#secure?certificate=')}`}
      ${!chosen && pending.length > 0 && html`<p>Waiting for a certificate? Check the saved order before requesting another one.</p>
        ${rows(pending, 'Check ', '#certificates/')}
        ${actionButton('Refresh certificates', { action: 'reload-view' })}`}
      ${placed.length > 0 && html`<p>Open the certificate for its places and renewal date. In <a href="#activity?show=deliveries">Deliveries</a>, open the delivery to compare fingerprints.</p>
        ${rows(placed, '', '#certificates/', deliveryResult)}`}
      ${(chosen || ready.length > 0) && html`<p>For a live check, enter the address and TLS port clients use, for example 443. ${serverSettings() && html`Allow only the test addresses in <a href="#settings/server/devices">Device networks</a> before connecting.`}</p>`}
      ${agent && html`<p>For a computer, choose <strong>Windows or Linux server</strong>, then <strong>Get the agent</strong>. For a live check, choose a service this server can reach.</p>`}
      ${!values.certificates ? html`<p class="notice">Could not load <a href="#certificates">Certificates</a>. Check the saved order before adding a system.</p>`
        : values.waitingFor ? '' : values.chosenId && !chosen ? html`<p class="notice">Could not load the <a href="#certificates/${encodeURIComponent(values.chosenId)}">chosen certificate</a> and its systems. Check it before starting another order.</p>`
        : values.secure ? V.views.secure.render(values.secure, { embedded: true }) : html`<p class="notice">Could not load your systems. <a href="#secure">Open Add a certificate…</a> to try again.</p>`}
      ${another('Only watch a system', html`<p>VERNIMP warns you before its certificate expires. Nothing is delivered.</p>${listHost('scans', scanList(values))}`)}
      ${serviceGuide(values.adapters)}
      ${more(
        [['Device addresses', '#settings/devices'], 'The networks VERNIMP may contact.'],
        [['Manage connections', '#consumers/connections'], 'Credentials, identity and pinned keys of appliances and cloud services.'],
        [['Open Agents', '#agents'], 'Every server with an agent. Confirm new ones here.'],
        serverSettings() && [['Address for agents', '#settings/server/listeners?setting=worker_listen'], 'Agents need an address of this server to connect to. It is off at first.'],
        serverSettings() && [['Computers that may join', '#settings/server/agents'], 'Whether a server may ask to join without a code.'],
        serverSettings() && [['Networks of lab, staging and production', '#settings/server/devices'], 'An address in none of them is refused.'])}`;
  }

  function notifications(values) {
    const channels = values.notificationChannels?.channels;
    const kinds = values.notificationKinds?.kinds.length;
    return html`${!channels ? html`<p>Could not load the notification settings.</p>` : !channels.length && html`<p>The first channel also gets rules for failures, approvals and a weekly summary.</p>`}
      ${channels?.length > 0 && listHost('notifications', notificationsList(values))}
      ${kinds ? now(editor('channel', 'Add a notification channel'), channels?.length === 0) : html`<p>No notification channel types are available.</p>`}
      ${more([['Weekly mail', '#reports/weekly'], 'One mail that says whether anything needs you. Read it, send one to yourself, or turn it off.'],
        [['Configure monitoring', '#settings/monitoring'], 'Be told when VERNIMP itself stops.'])}`;
  }

  function policies(state, values) {
    const { mcpSettings: mcp, approvals, productionAgentUpdates, policy, cleanup } = values;
    const open = steps.filter((step) => state.steps[step.id] === 'deferred' && step.id !== state.step && !notNeeded(step.id, values));
    const standing = approvals?.approvals.filter((item) => item.kind === 'standing' && item.state === 'active').length;
    const agentModes = { automatic: 'Installed automatically', manual: 'Wait for a person', off: 'Off' };
    const periods = Object.values(cleanup?.certificates?.policy || {});
    const limited = periods.some((p) => p.keyDays !== null || p.recordDays !== null);
    const hours = Math.round(policy?.renewalSpacingMinutes / 60);
    return html`${definitions([
      ...(policy ? [
        ['Renewal', policy.renewalSharePercent ? `Starts when ${policy.renewalSharePercent}% of the lifetime is left` : 'Starts when the CA recommends it, otherwise after two thirds of the lifetime'],
        ['A renewal fails', `${policy.renewalAttempts} attempts, ${hours} ${hours === 1 ? 'hour' : 'hours'} apart, then an alert`],
        ['A delivery fails', policy.autoRollback ? 'Tries to restore the previous certificate where possible' : 'Waits for a person'],
        ['A certificate expires', `Alert ${policy.expiryAlertDays ?? 14} days before`],
      ] : [['Renewal', 'Could not be loaded']]),
      ['Expired certificates', !cleanup ? 'Could not be loaded' : limited ? 'Deleted after the period you set' : 'Kept without limit'],
      ...(api.ENDPOINTS.productionAgentUpdates ? [['Agent updates in production', agentModes[productionAgentUpdates?.default] || 'Could not be loaded']] : []),
      ['Production', html`Asks first, unless a <a href="#certificates">certificate</a> has <strong>Unattended renewal</strong> approved.`],
      ['AI assistants (MCP)', mcp == null ? 'Could not be loaded' : !mcp.enabled ? 'No access' : `Access on. ${mcp.productionApprovalRequired ? 'Production needs an approval in the console' : 'Production needs no approval in the console'}`],
    ])}
      ${open.length > 0 && html`<p id="setup-deferred"><strong>Left for later:</strong> ${open.map(({ href, label }, i) => html`${i > 0 && ', '}${ui.settingLink(href, label)}`)}.</p>`}
      ${another('Change renewal or retention', html`<div class="setup-branch">${policy && editor('policy', 'Edit renewal policy')}${cleanup && editor('retention', 'Edit certificate retention')}</div>`)}
      ${more(
        [['Default renewal time', '#settings/policy'], 'How early every certificate is renewed.'],
        [['Review standing approvals', '#approvals'], !approvals ? 'Could not load approvals.' : standing ? `${standing} active. Check which places each one covers.` : 'None active. Approve automatic renewal and delivery on the certificate.'],
        [['MCP access and approval settings', '#settings/mcp'], 'What AI assistants may do.'],
        [ui.inTenant() ? ['Production agent updates', '#settings/updates'] : ['Platform update schedule and repository access', '#settings/updates'], 'When VERNIMP and its agents update.'],
        api.ENDPOINTS.productionAgentUpdates && [['Agents', '#agents'], 'Agent updates in lab and staging.'],
        [['Certificate retention on devices', '#consumers/retention'], 'How long replaced certificates stay on your systems.'],
        [['Cleanup', '#settings/cleanup'], 'How long old job records stay.'],
        [['Discovery networks and expiry warning', '#discovery/sources'], 'Where VERNIMP may look for certificates.'],
        [['Open Teams', '#settings/teams'], ui.inTenant() ? 'Assign local users permission to a team’s certificates. LDAP groups cannot give team access in a tenant.' : 'Let a group see or manage only its own certificates.'],
        [['Certificate requests', '#settings/users'], 'Who may ask for a certificate and who approves. People with the role Requester ask under Requests.'],
        serverSettings() && [['Request rules, scan networks and update source', '#settings/server'], 'Rules that approve requests by themselves.'],
        [['Customer report sender', '#settings/reports'], 'Name and address in reports to customers.'])}`;
  }

  function content(data) {
    const { state, values } = data;
    switch (state.step) {
      case 'platform':
        return platform(values);
      case 'signin':
        return listHost('signin', signIn(values, data.selection));
      case 'sources':
        return sources(data);
      case 'dns':
        return dns(data);
      case 'targets':
        return targets(values);
      case 'notifications':
        return notifications(values);
      case 'policies':
        return policies(state, values);
    }
  }

  const button = (action, label, primary = false) => html`<button type="button" data-setup-action="${action}"
    class="${primary ? 'primary' : ''}">${label}</button>`;
  function screen(data) {
    const { state } = data;
    const index = steps.findIndex((step) => step.id === state.step);
    const active = steps[index];
    const first = index === 0;
    const last = index === steps.length - 1;
    return html`<div class="setup-layout" data-setup-step="${active.id}">
      <section class="setup-rail" aria-label="Guide progress">
        <div class="setup-rail-header">
          <p class="setup-progress-label">Step ${index + 1} of ${steps.length}</p>
          <button type="button" id="setup-rail-toggle" aria-label="Show steps, current: ${active.label}" aria-expanded="false" aria-controls="setup-steps">${active.label}<span class="setup-chevron" aria-hidden="true"></span></button>
        </div>
        <progress value="${index + 1}" max="${steps.length}" aria-label="Current setup step"></progress>
        <ol class="setup-steps" id="setup-steps">${steps.map((step, i) => {
          const current = i === index;
          const spared = !current && notNeeded(step.id, data.values);
          const saved = !spared && state.steps[step.id] === 'saved';
          const status = current ? last && state.finished ? 'Finished' : 'In progress' : spared ? 'Not needed' : statusText[state.steps[step.id]];
          return html`<li ${current && html`aria-current="step"`}>
            <span class="setup-step-number" aria-hidden="true">${!current && saved ? '✓' : i + 1}</span>
            <span>${step.label}<small class="${!current && (spared || state.steps[step.id] === 'deferred') ? '' : 'visually-hidden'}">${status}</small></span>
          </li>`;
        })}</ol>
      </section>
      <section class="panel setup-panel" aria-labelledby="setup-heading">
        <h2 id="setup-heading" tabindex="-1">${active.id === 'platform' && ui.inTenant() ? 'Backups of this tenant' : active.heading}</h2>
        ${listHost('goal', goal(data))}
        ${content(data)}
        <p class="error-text" id="setup-error" role="alert" tabindex="-1" hidden></p>
        <p id="setup-status" role="status"></p>
        <div class="setup-footer">
          ${button('pause', 'Finish later')}
          <div class="setup-step-actions">
            ${!first && button('back', 'Back')}
            ${last ? button('finish', 'Finish & open Overview', true)
              : html`<button type="button" id="setup-next" data-setup-action="${wayOn(data).action}">${wayOn(data).label}</button>`}
          </div>
        </div>
      </section>
    </div>`;
  }

  const page = (data) => html`${V.settingsTitle('setup', data.state.step === steps[0].id && INTRO)}${screen(data)}`;

  function bind(root, data) {
    const layout = $('.setup-layout', root);
    if (!layout) return;
    const status = $('#setup-status', layout);
    const error = $('#setup-error', layout);
    const controls = [...layout.querySelectorAll('button[data-setup-action]')];
    const nextButton = $('#setup-next', layout); // the last step has none
    const railToggle = $('#setup-rail-toggle', layout);
    const scanRuns = new Map();
    const savingForms = new Set();
    let busy = false;
    let refreshVersion = 0;
    railToggle.onclick = () => {
      const expanded = railToggle.getAttribute('aria-expanded') === 'false';
      railToggle.setAttribute('aria-expanded', expanded);
      railToggle.setAttribute('aria-label', `${expanded ? 'Hide' : 'Show'} steps, current: ${steps.find((step) => step.id === data.state.step).label}`);
    };
    function syncControls() {
      for (const control of controls) control.disabled = busy || savingForms.size > 0;
    }
    layout.addEventListener('vernimp:form-busy', (event) => {
      if (event.detail) savingForms.add(event.target);
      else {
        savingForms.delete(event.target);
        if (event.target.querySelector('[data-ca-done]')) syncPrimary();
      }
      syncControls();
    });
    const shown = (el) => !el.parentElement.closest('[hidden], details:not([open])');
    // Show the form of the branch in view without another click.
    function openBranch(scope = layout) {
      const host = [...scope.querySelectorAll('[data-setup-open]:not([hidden])')].find(shown);
      const form = host && $('[data-setup-editor]', host);
      if (form) form.open = true;
    }
    // The goal and the way on are always drawn together, from the evidence in view.
    function syncPrimary() {
      put($('[data-setup-list="goal"]', layout), goal(data));
      if (!nextButton) return;
      const { action, label } = wayOn(data);
      nextButton.dataset.setupAction = action;
      if (action === 'defer') {
        nextButton.type = 'button';
        nextButton.textContent = label;
        nextButton.classList.remove('primary');
        nextButton.removeAttribute('form');
        return;
      }
      const activeForm = [...layout.querySelectorAll('[data-setup-editor][open] form')].find(shown);
      // A directory still needs its test after saving, so this step is never left by saving.
      // A test certificate has a result to wait for, so its own button makes it.
      const saves = activeForm && data.state.step !== 'signin' && !activeForm.closest('[data-setup-editor-host="test-certificate"]');
      nextButton.type = saves ? 'submit' : 'button';
      nextButton.textContent = saves ? 'Save & continue' : activeForm ? 'Continue without it' : label;
      // The form in view has the main button.
      const task = [...layout.querySelectorAll('.primary')].some((el) => el !== nextButton && shown(el) && !el.disabled);
      nextButton.classList.toggle('primary', !activeForm && !task);
      if (saves) nextButton.setAttribute('form', activeForm.id);
      else nextButton.removeAttribute('form');
    }
    layout.addEventListener('toggle', (event) => {
      if (event.target.matches('.setup-more') && event.target.open) openBranch(event.target);
      if (event.target.matches('[data-setup-editor], .setup-more')) syncPrimary();
    }, true);
    layout.addEventListener('change', (event) => {
      const id = event.target.dataset?.setupPick;
      if (!id) return;
      data.selection[id] = event.target.value;
      for (const part of event.target.closest('fieldset').parentElement.querySelectorAll(':scope > [data-setup-branch]')) {
        part.hidden = part.dataset.setupBranch !== event.target.value;
        for (const form of part.querySelectorAll('[data-setup-editor]')) form.open = false;
      }
      openBranch(event.target.closest('fieldset').parentElement);
      syncPrimary();
    });
    const onSaved = (_result, submitter) => {
      if (!layout.isConnected || V.app.expired) return;
      // The last step is ended only by Finish, so there is no progress to record.
      if (data.state.step === steps.at(-1).id) return redraw(data.state, { success: 'Settings saved.' });
      return act(submitter === nextButton ? 'continue' : 'save', true);
    };
    const editors = [
      ['ca', 'settings-ca-new', data.values.caCatalogue],
      ['adcs', 'settings-ca-adcs', data.values.hosts],
      ['issuing-ca', 'issuing-ca-new', data.values.caCatalogue],
      ['dns', 'settings-dns-new', data.values.dnsProviders],
      ['policy', 'settings-policy', data.values.policy],
    ];
    for (const [id, view, settings] of editors) {
      const host = $(`[data-setup-editor-host="${id}"]`, layout);
      const taken = { ca: data.values.caProfiles?.caProfiles, dns: data.values.dnsProfiles?.dnsProfiles }[id]?.map((p) => p.name);
      if (host) V.views[view].bind(root, settings, {}, { host, onSaved, labelledBy: `setup-${id}-title`, defaultEnvironment: 'staging', brief: true, taken });
    }
    const retentionHost = $('[data-setup-editor-host="retention"]', layout);
    if (retentionHost) V.views['settings-cleanup'].bindRetention(retentionHost, data.values.cleanup.certificates, { onSaved, labelledBy: 'setup-retention-title' });
    const channelHost = $('[data-setup-editor-host="channel"]', layout);
    if (channelHost) V.views['settings-notifications'].bindChannel(channelHost, data.values.notificationKinds, { onSaved, labelledBy: 'setup-channel-title', brief: true, taken: data.values.notificationChannels?.channels.map((c) => c.name) });
    const certificateHost = $('[data-setup-editor-host="test-certificate"]', layout);
    if (certificateHost) V.views['certificate-new'].bind(root, testProfiles(data.values), {}, {
      host: certificateHost, labelledBy: 'setup-test-certificate-title', test: true, brief: true,
      async onSaved({ id }, _submitter, { name, environment, caProfileId }) {
        const certificate = { id, name, environment, caProfileId };
        // The form is the confirmation. If the server asks for an approval, the usual dialog opens.
        data.made = { certificate };
        try {
          await V.views.certificate.order(withIssuer(certificate, data.values));
        } catch (problem) {
          if (problem.status === 401) return;
          data.made.refused = V.forms.explain(problem);
        }
        if (layout.isConnected && !V.app.expired) await showTest();
      },
    });
    const showTest = () => redraw(data.state, { focus: '[data-setup-list="issuance"]' });
    /** Reads the test certificate again while its order runs, less often after each failure. A dialog is left alone. */
    async function follow() {
      if (data.values.waitingFor) {
        const pending = data.values.waitingFor;
        while (layout.isConnected) {
          await new Promise((done) => setTimeout(done, 3000));
          if (!layout.isConnected || V.app.expired) return;
          if ($('#modal').open) continue;
          const next = await readTest(pending, data.made);
          if (!layout.isConnected || V.app.expired || $('#modal').open) return;
          if (next?.unknown) return; // the saved order and Refresh remain available
          if (next?.currentVersion || !ordering(next?.latestIssueJob)) return redraw(data.state);
        }
        return;
      }
      const current = () => data.values.testCertificate;
      let failures = 0;
      while (current() && (current().unknown || (!current().currentVersion && ordering(current().latestIssueJob)))) {
        await new Promise((done) => setTimeout(done, 2000 * 2 ** Math.min(failures, 5)));
        if (!layout.isConnected) return;
        if (V.app.expired || $('#modal').open) continue;
        const next = await readTest(current(), data.made);
        // The form made another one meanwhile. Its order draws the page anew.
        if (!layout.isConnected || (data.made && data.made.certificate.id !== current().id)) return;
        if (V.app.expired || $('#modal').open) continue;
        failures = next?.unknown ? failures + 1 : 0;
        data.values.testCertificate = next;
        const line = issuance(data);
        if (line.text !== shownLine) redrawList('issuance', line);
        shownLine = line.text;
      }
    }
    let shownLine = issuance(data).text;
    follow();
    function bindSignIn() {
      const { signInConfig, ldapConfig, tenantLDAPConfig } = data.values;
      if (data.state.step === 'signin' && (signInConfig || tenantLDAPConfig)) V.views['settings-signin'].bind(layout, { ...signInConfig, ldapConfig, tenantLDAPConfig }, {}, { onSaved, brief: true });
    }
    bindSignIn();
    const secure = data.values.secure;
    if (secure) V.views.secure.bind(layout, secure, { certificate: secure.certificate?.id }, { embedded: true });
    V.setupGuide.open = true;
    openBranch();
    syncPrimary();
    // Which parts a step shows depends on what exists. A list alone is refreshed in place.
    const shape = (values) => JSON.stringify(rowsOf(values).map((rows) => !!rows?.length).concat(verdict({ ...data, values }).met));
    V.actions.scope(layout, {
      async backup(el) {
        const manual = data.values.backupStatus?.manualBackup;
        if (busy || manual?.state !== 'ready' || !manual.revision) return;
        busy = true;
        el.disabled = true;
        syncControls();
        error.hidden = true;
        $('#setup-backup-status', layout).textContent = 'Creating and checking the archive…';
        let failure = '';
        try {
          const archive = await api.call('createBackup', { body: { revision: manual.revision } });
          if (!archive?.authenticated) throw new Error();
        } catch (problem) {
          if (problem.status === 401) return;
          failure = problem.updateHold ? 'A platform update is running. Try again when it is finished.'
            : problem.status === 409 ? problem.message.replace(/^conflict: /, '').replace(/^./, (c) => c.toUpperCase())
            : 'The server did not confirm the backup. Open Settings → Backup and check the last archive before you start another one.';
        } finally {
          busy = false;
        }
        if (layout.isConnected) await redraw(data.state, failure ? { conflict: failure } : { success: 'Backup created and verified.' });
      },
      get data() {
        return {
          ...notificationData(data.values), signInConfig: data.values.signInConfig, ldapConfig: data.values.ldapConfig, tenantLDAPConfig: data.values.tenantLDAPConfig,
          scans: data.values.discoveryScanJobs?.items || [], allowlist: data.values.discoverySources?.scanAllowlist, policy: data.values.discoveryPolicy,
          testCertificates: data.values.testCertificate ? [withIssuer(data.values.testCertificate, data.values)] : [],
        };
      },
      ordered: () => showTest(),
      tested(id, result) {
        data.dnsResults.set(id, result);
        const output = $(`[data-dns-result="${CSS.escape(id)}"]`, layout);
        if (output) put(output, dnsState(data.values?.dnsProfiles?.dnsProfiles?.find((p) => p.id === id) || { id }, data.dnsResults));
      },
      scanned(id, path) {
        scanRuns.set(id, path);
        return refresh();
      },
      reload: ['sources', 'dns'].includes(data.state.step) ? () => redraw(data.state, { success: 'Refreshed.' }) : refresh,
    });
    const services = $('#setup-services', layout);
    if (services) bindServiceSearch(services);
    /** Draws a list again. The focus stays on the same button or link of it. */
    function redrawList(name, markup) {
      const host = $(`[data-setup-list="${name}"]`, layout);
      if (!host) return;
      const focused = host.contains(document.activeElement) && document.activeElement !== host && document.activeElement;
      const same = (el) => focused.dataset.action ? el.dataset.action === focused.dataset.action && el.dataset.id === focused.dataset.id : focused.href && el.href === focused.href;
      put(host, markup);
      if (focused && (focused.dataset.action || focused.href)) ([...host.querySelectorAll('[data-action], a')].find(same) || (host.hasAttribute('tabindex') ? host : nextButton))?.focus();
    }
    async function refresh() {
      const version = ++refreshVersion;
      const { values } = await load(data.state, data.selection, data.made);
      if (!layout.isConnected || V.app.expired || version !== refreshVersion) return;
      markAdded(values, data.values);
      if (shape(values) !== shape(data.values)) return redraw(data.state, { focus: '#setup-heading' });
      data.values = values;
      for (const [name, render] of [
        ['signin', (values) => signIn(values, data.selection)], ['sources', sourceList],
        ['scans', (values) => scanList(values, scanRuns)], ['notifications', notificationsList],
      ]) {
        redrawList(name, render(values));
      }
      bindSignIn();
      if (data.state.step === 'signin') openBranch();
      syncPrimary();
    }
    function showError(text) {
      error.hidden = false;
      error.textContent = text;
      error.focus();
    }
    async function redraw(state, { focus = '#setup-heading', success = '', conflict = '' } = {}) {
      const next = await load(state, data.selection, data.made);
      if (!layout.isConnected || V.app.expired) return;
      markAdded(next.values, data.values);
      next.dnsResults = data.dnsResults;
      V.current.data = next;
      put(root, page(next));
      bind(root, next);
      if (conflict) {
        const notice = $('#setup-error', root);
        notice.hidden = false;
        notice.textContent = conflict;
      }
      if (success) $('#setup-status', root).textContent = success;
      $(conflict ? '#setup-error' : focus, root)?.focus();
      if (focus === '#setup-heading' && !conflict) window.scrollTo(0, 0);
    }
    async function act(action, settingsSaved = false) {
      if (busy || (savingForms.size > 0 && !settingsSaved)) return;
      busy = true;
      error.hidden = true;
      syncControls();
      status.textContent = action === 'recheck' ? 'Checking…' : 'Saving…';
      try {
        if (action === 'recheck') {
          await redraw(await api.call('setupGuide'), { focus: '[data-setup-action="recheck"]', success: 'Checked again.' });
          return;
        }
        const body = { version: data.state.version };
        let state = action === 'finish'
          ? await api.call('finishSetupGuide', { body })
          : await api.call('saveSetupGuide', { body: { ...body, action } });
        // Without a public CA there is nothing to prove, so that step is passed over in both directions.
        if (state.step === 'dns' && data.state.step !== 'dns' && !needsDNS({ caProfiles: await read('caProfiles') })) {
          state = await api.call('saveSetupGuide', { body: { version: state.version, action: action === 'back' ? 'back' : 'defer' } });
        }
        if (!layout.isConnected) return;
        if (action === 'pause' || action === 'finish') {
          V.setupGuide.open = false;
          location.hash = '#overview';
          return;
        }
        await redraw(state, action === 'save'
          ? { focus: settingsSaved ? '#setup-heading' : '[data-setup-action="save"]', success: settingsSaved ? 'Settings saved.' : 'Progress saved.' }
          : {});
      } catch (failure) {
        if (!layout.isConnected) return;
        if (failure.setupGuideCurrent) {
          await redraw(failure.setupGuideCurrent, { conflict: `${settingsSaved ? 'Settings saved. ' : ''}Another administrator changed the setup guide. Review the current step before saving again.` });
        } else if (failure.status !== 401) {
          const message = failure.unreachable
            ? 'The server did not confirm the change. Reopen the setup guide to see the last saved progress.'
            : failure.message;
          if (settingsSaved) await redraw(data.state, { conflict: `Settings saved. Setup progress could not be updated. ${message}` });
          else showError(message);
        }
      } finally {
        busy = false;
        if (layout.isConnected) {
          syncControls();
          status.textContent = '';
        }
      }
    }
    for (const control of controls) control.onclick = () => {
      if (control.type !== 'submit') act(control.dataset.setupAction);
    };
  }

  V.actions.register('setup-backup', (el) => V.actions.context(el)?.backup(el));

  V.views['settings-setup'] = {
    title: 'Setup guide',
    section: 'settings',
    parent: ['settings/ca', 'Settings'],
    form: true,
    // A step retried on this page reads the page again. It is still the same visit.
    load: async () => available() ? load(await api.call('setupGuide'), {}, V.current.name === 'settings-setup' ? V.current.data?.made : null) : null,
    render: (data) => data ? page(data)
      : title('Setup guide', api.isSample() ? 'Open the live console to run the setup guide.' : 'Only administrators can run the setup guide.'),
    bind,
  };
})();
