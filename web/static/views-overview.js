// Overview, alerts, and certificate facts shared with Reports.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, chip, when, ago, title, empty, panel, date, dateTime, may, roleReason, linkButton, clock } = V.ui;
  const { model, api } = V;
  const views = (V.views = V.views || {});
  const load = (name, params) => api.call(name, { params });
  const certificateLink = (id) => '#certificates/' + encodeURIComponent(id);
  const count = (n, singular, plural = singular + 's') => `${n} ${n === 1 ? singular : plural}`;

  const approvalNeeded = (c) => !c.source && !c.paused && c.renewalSource !== 'manual' &&
    Boolean(c.approvalNeededBy && c.renewalStartsAt);
  const bindingFields = { total: 'totalBindings', verified: 'verifiedBindings', unprobed: 'unprobedBindings',
    failed: 'failedBindings', inProgress: 'inProgressBindings', notVerified: 'notVerifiedBindings' };
  const bindingCounts = (c) => Object.fromEntries(Object.entries(bindingFields).map(([key, field]) => [key, c[field] || 0]));
  function bindingTotal(certificates) {
    const total = bindingCounts({});
    for (const c of certificates) {
      for (const [key, field] of Object.entries(bindingFields)) total[key] += c[field] || 0;
    }
    return total;
  }
  // Bindings without a live check (the Windows store, read-back places) are never counted as verified
  // or as failing it: the denominator is only what a live probe can check.
  const verifiedText = ({ total, verified, unprobed }) => unprobed >= total
    ? `${count(total, 'binding')} · no live check`
    : `${verified} of ${count(total - unprobed, 'binding')} verified live`;
  const otherBindings = ({ unprobed, failed, inProgress, notVerified }) =>
    [unprobed && `${unprobed} without live check (read back only)`, failed && `${failed} failed`,
      inProgress && `${inProgress} in progress`, notVerified && `${notVerified} not verified`].filter(Boolean).join(' · ');
  function bindingStatus(c) {
    const counts = bindingCounts(c);
    const rest = otherBindings(counts);
    return counts.total ? html`${verifiedText(counts)}${rest && html`<small>${rest}</small>`}` : 'No bindings';
  }
  V.certificateSummary = { certificateLink, count, bindingTotal, bindingStatus, approvalNeeded };

  // In tenant mode the server keeps the alerts about the installation apart from those of the tenant and shows them
  // to platform administrators only. They bring their own next step and page: the general advice for the same cause
  // names settings that no tenant has.
  const installationMark = () => V.ui.label('Installation');
  /** What an alert about the installation says, without the general wording for its cause. */
  const installationText = (a) => html`${a.message && a.message !== a.cause?.summary && html`<p class="worklist-context">${V.ui.localTimes(a.message)}</p>`}<p class="worklist-context"><strong>Next step.</strong> ${a.nextStep}</p>`;
  /**
   * The alerts this session may see: those of the tenant and, for a platform administrator, those of the installation.
   * `missing` names the half that could not be read, so that a list never looks complete when it is not.
   */
  V.readAlerts = async () => {
    const platform = V.ui.canManageTenants?.() === true;
    const member = V.ui.role?.() !== 'requester';
    const [own, shared] = await Promise.allSettled([member ? load('alerts') : { alerts: [] }, platform ? load('installationAlerts') : { alerts: [] }]);
    if (own.status === 'rejected' && (!platform || shared.status === 'rejected')) throw own.reason;
    const missing = own.status === 'rejected' ? 'tenant' : shared.status === 'rejected' ? 'installation' : '';
    const marked = (shared.value?.alerts || []).map((a) => ({ ...a, installation: true }));
    return { alerts: [...marked, ...(own.value?.alerts || [])], missing, error: own.reason };
  };
  const missingNote = (missing) => missing && html`<p class="notice" role="status">${missing === 'tenant'
    ? 'The alerts of this tenant could not be loaded. Only alerts about the installation are shown.'
    : 'The alerts about the installation could not be loaded. Only alerts of this tenant are shown.'}</p>`;

  // The server names the page where an alert is solved and what its button is called, in the words of the messages.
  // An object that was removed has no page any more, and the alert list itself needs no button.
  const canOpen = (page) => page && page !== 'alerts' && V.ui.hrefOpen('#' + page) &&
    !(page.startsWith('settings/') && (V.ui.role() === 'scoped' || (page === 'settings/secret-stores' && !may('manage'))));
  const objectHref = (a) => {
    if (a.objectRemoved || !canOpen(a.page)) return '';
    const binding = a.objectType === 'consumer' && !a.page.includes('?') && a.cause?.evidence?.bindingId;
    return '#' + a.page + (binding ? '?binding=' + encodeURIComponent(binding) : '');
  };
  const openWords = (a) => `Open ${a.pageName || 'it'}`;
  /** What an alert is about. The name of a removed object says so, because it leads nowhere. */
  const alertObject = (a) => (a.objectName || `${a.objectRemoved ? '' : 'a '}${objectWord(a)}`) + (a.objectRemoved ? ' (removed)' : '');
  /** A problem and what has it. An object that the title already names is not said twice. */
  const alertTitle = (a, subject = alertObject(a)) => !subject || (a.objectType === 'system' && a.title.toLowerCase().includes(subject.toLowerCase())) ? a.title : `${a.title}: ${subject}`;
  /** The kind of object an alert is about, for the filter. */
  const objectWord = (a) => model.objectWord(a.objectType);
  /** id -> name for the objects an alert's evidence mentions, from what the page has loaded. */
  const namerOf = ({ hosts = [], connectionProfiles = [], certificates = [], consumers = [], caProfiles = [], dnsProfiles = [] } = {}) => {
    const names = new Map();
    for (const h of hosts) names.set(h.id, h.hostname);
    for (const list of [connectionProfiles, certificates, consumers, caProfiles, dnsProfiles])
      for (const item of list) names.set(item.id, item.name);
    return (id) => names.get(id) || String(id);
  };

  // Older consumer alerts may name their certificate only in the message.
  const approvalTarget = (a, certificates) => {
    if (!['approval_due', 'approval_missing'].includes(a.condition) || a.state !== 'open') return '';
    if (a.cause?.evidence?.first) return ''; // A first delivery is approved with its place. The cause has the button.
    if (a.certificateId) return a.certificateId;
    if (a.objectType === 'certificate') return a.objectId;
    const named = (String(a.message).match(/\b(?:ra)?crt_[0-9a-f]+\b/g) || []).find((id) => certificates.some((c) => c.id === id && c.environment === 'production'));
    return named || '';
  };
  function latestOrders(jobs = []) {
    const orders = new Map();
    // The feed is newest first. Keep the newest job unless an interrupted
    // submission needs collection (oldest first), or an order is active.
    const active = (job) => ['queued', 'running'].includes(job?.state);
    for (const job of jobs) {
      if (job.kind !== 'issue' || job.subjectType !== 'certificate') continue;
      const current = orders.get(job.subjectId);
      if (!current || (!active(current) && (active(job) || job.issueRecovery === 'collect')))
        orders.set(job.subjectId, job);
    }
    return orders;
  }
  // An open alert can outlive the order. The current schedule or a parked job
  // must still call for a standing grant before an administrator can offer one.
  function standingTarget(id, uncovered, orders) {
    if (!id || uncovered.has(id)) return id;
    const order = orders.get(id);
    return order?.approvalQuestion?.action === 'standing' && order.approvalQuestion.certificateId === id &&
      model.canRetryJob(order) ? id : '';
  }

  function approvalButton(id, certificates, orders, forRenewal = true) {
    const job = orders.get(id);
    const certificate = certificates.find(c => c.id === id);
    const once = forRenewal && job?.approvalQuestion?.action === 'standing' && V.approvals.renewalButton(certificate, job);
    const label = certificate?.approvalGap === 'deliver' ? 'Approve delivery…' : 'Approve unattended renewal…';
    return once || html`<button type="button" class="primary" data-action="standing-approval" data-id="${id}">${label}</button>`;
  }

  /** The screen-level explanation an alert earns: today, the one about another device at an address. */
  function alertExtra(a, { connectionProfiles = [], deployments = [], hosts = [], backup = null }) {
    if (V.hostCertificates?.evidenceOf(a)) return V.hostCertificates.alertExtra(a);
    if (a.condition === 'host_silent') {
      if (a.message?.includes('Last seen:') || a.cause?.summary?.includes('Last seen:')) return '';
      const h = hosts.find((h) => h.id === a.objectId);
      return h && html`<p>${h.hostname}: ${h.last_seen ? html`last contact ${when(h.last_seen)}.` : 'no contact yet.'}</p>`;
    }
    if (a.condition === 'backup_stale' && backup?.lastBackup) return html`<p>Last verified backup: ${when(backup.lastBackup.createdAt)}.</p>`;
    if (String(a.condition).split(':')[0] !== 'device_identity' || a.objectType !== 'connection_profile') return '';
    const profile = connectionProfiles.find((p) => p.id === a.objectId);
    const endpoint = profile ? `${profile.host}:${profile.port}` : '';
    const stopped = deployments.find((d) => d.failure?.code === 'device_identity_changed' && d.failure.evidence?.endpoint === endpoint);
    return V.causes.identityExplainer({ profile, endpoint, answered: stopped?.failure.evidence?.device || '' });
  }

  function retryJobForAlert(a, { jobs = [], deployments }, orders = latestOrders(jobs)) {
    if (a.state !== 'open' || a.condition !== 'approval_missing') return;
    // A consumer alert can describe a new version that has no delivery job yet.
    // Never infer its retry from an earlier delivery to the same consumer.
    let j;
    if (a.objectType === 'certificate') j = orders.get(a.objectId);
    else if (a.objectType === 'job') j = jobs.find((job) => job.id === a.objectId);
    else if (a.objectType === 'deployment')
      j = jobs.find((job) => job.subjectType === 'deployment' && job.subjectId === a.objectId);
    if (j?.approvalQuestion?.action !== 'retry' || j.approvalQuestion.jobId !== j.id) return;
    if (j.kind === 'issue' && orders.get(j.subjectId) !== j) return;
    const d = j.subjectType === 'deployment' && deployments?.find((item) => item.id === j.subjectId);
    if (model.canRetryJob(j, d)) return { ...j, mode: d?.mode, target: d?.certificateName && d?.consumerName
      ? `${d.certificateName} on ${d.consumerName}` : a.objectName };
  }

  /** The page where the cause of an alert is solved. The row shows it as its button. */
  const repairLink = (cause, ctx) => {
    const step = cause && V.causes.nextOf(cause, ctx);
    return step?.want === 'link' && step.href && canOpen(step.href.slice(1)) ? step : null;
  };
  const approvalHelp = 'Ask an administrator to review the approval on the certificate.';
  function handoff(a, approval, retry) {
    if (may('manage')) return '';
    if (approval) return approvalHelp;
    if (a.condition === 'notification_failed') return 'Ask an administrator to check the channel and send a test message.';
    if (a.condition === 'issuance_failed' && a.cause?.code === 'issuance_failed' && !a.cause.nextStep?.startsWith('Ask an administrator') && retry?.allowed === false)
      return 'Ask an administrator to review the order if it still needs attention.';
    if (a.condition.startsWith('deploy_failed:') && V.ui.role() === 'viewer') return 'Ask an operator or administrator to review the delivery before retrying it.';
    return '';
  }
  function attemptText(a) {
    if (a.held) return 'Order processing is paused. Ask an administrator to check the server.';
    if (a.state === 'running') return 'An order is in progress.';
    if (!a.nextRunAt) return 'An order is queued.';
    return past(a.nextRunAt, clock.now()) ? html`The queued attempt is overdue. It was due ${when(a.nextRunAt)}.`
      : html`Next attempt: ${when(a.nextRunAt)}.`;
  }
  const samePage = (a, b) => !!a && !!b && a.split('?')[0] === b.split('?')[0];
  /** An alert of a consumer about one certificate names both, like a stopped delivery does. */
  function subjectOf(a, certificates, deployments) {
    const name = a.objectType === 'consumer' && !a.objectRemoved && certificates.find((c) => c.id === alertCertificate(a, certificates, deployments))?.name;
    return name ? `${name} on ${alertObject(a)}` : alertObject(a);
  }

  const canResumeDevice = (a) => a.condition === 'scep_acme_withheld' && a.objectType === 'certificate' &&
    a.state === 'open' && a.clearToken && !a.installation && V.ui.role() === 'admin' && canHide();

  function alertList(alerts, certificates = [], extras = {}) {
    const nameOf = namerOf(extras);
    const canManage = may('manage');
    const orders = latestOrders(extras.jobs);
    const byJob = new Map((extras.jobs || []).map((j) => [j.id, j]));
    const retry = new Map(certificates.map((c) => [c.id, c.actions?.retryOrder]));
    const uncovered = new Set(certificates.filter(approvalNeeded).map((c) => c.id));
    // What another alert in this list explains and repairs only points there.
    const waiting = waitingWork(alerts.filter((a) => a.state === 'open'), certificates, extras.deployments || []);
    const row = (a, parts) => V.parts.workRow({ level: a.state === 'closed' ? 'grey' : a.severity === 'error' ? 'red' : 'amber', ...parts,
      left: html`${a.state === 'closed' ? html`Closed ${ago(a.closedAt)}` : html`Since ${V.parts.moment(a.openedAt)}`}${a.occurrences > 1 && html`<br />Seen ${a.occurrences} times`}`,
      mark: html`data-alert="${String(a.condition).split(':')[0]}" data-alert-object="${a.objectId}" data-alert-id="${a.id}" tabindex="-1"` });
    return html`<ul class="work-rows alert-rows">
      ${alerts.map((a) => {
        const open = a.state === 'open';
        if (a.together) {
          const i = a.together, act = repairOf(i);
          return row(a, { level: i.level, title: i.title, text: i.summary, action: act && html`<a class="next" href="${act.href}">${act.label}</a>`, more: causeDetails(i, act, clock.now()), key: i.id });
        }
        if (waiting.has(a.id) && !a.orderAttempt) {
          const of = waiting.cause(a.id);
          return row(a, { level: 'waiting', title: alertTitle(a, subjectOf(a, certificates, extras.deployments)), text: `Waits for “${alertTitle(of)}”.`,
            action: objectHref(a) && html`<a class="next" href="${objectHref(a)}">${openWords(a)}</a>` });
        }
        const approval = approvalTarget(a, certificates);
        const target = standingTarget(approval, uncovered, orders);
        const order = a.condition === 'issuance_failed' ? byJob.get(a.orderJob) : a.objectType === 'certificate' && orders.get(a.objectId);
        const attempt = open && a.orderAttempt;
        const automatic = attempt || a.cause?.evidence?.redelivery?.state === 'scheduled';
        const recovery = open && !automatic && order && order.subjectId === a.objectId && (approval || a.condition === 'issuance_failed') && model.issueRecovery(order);
        const help = open && !automatic && handoff(a, approval, retry.get(a.objectId));
        const extra = open && html`${alertExtra(a, extras)}${attempt && html`<p>${attemptText(attempt)}</p>`}${help && html`<p class="cause-next">${help}</p>`}`;
        const href = attempt ? '#jobs/' + encodeURIComponent(attempt.id) : a.place ? '#deployments/' + a.place.deliveryId : objectHref(a);
        const hrefLabel = attempt ? 'Open order' : a.place ? 'Open delivery' : openWords(a);
        const problem = a.cause;
        const cause = { text: problem?.evidence?.detail === a.message ? '' : a.message, line: true, tone: a.severity === 'error' ? 'error' : 'warning',
          href, hrefLabel, nameOf, ...(a.place && V.pieces.serviceOf(a.place.kind, a.place.params, { id: a.place.hostId, hostname: a.place.hostname })),
          step: open && !automatic && !approval && !help &&
            !V.hostCertificates?.evidenceOf(a) && (!recovery || !!V.causes.profileStep(problem)), extra, key: a.id };
        const repair = !a.installation && cause.step && repairLink(problem, cause);
        if (a.installation) return row(a, { title: html`${alertTitle(a)} ${installationMark()}`, text: a.cause?.summary, body: open && installationText(a), action: open && href && html`<a class="next" href="${href}">${hrefLabel}</a>` });
        return row(a, { title: alertTitle(a, subjectOf(a, certificates)), body: html`${V.causes.block(problem, cause)}
              ${recovery && html`<p>${model.issueGuidance[recovery]} <a href="#jobs/${order.id}">Open order</a></p>`}`,
          action: html`${canManage && retryJobForAlert(a, extras, orders)
                ? html`<button type="button" class="primary" data-action="approve-alert-job" data-id="${a.id}">Approve and retry…</button>`
                : canManage && target && approvalButton(target, certificates, orders, a.objectType === 'certificate' && a.objectId === target)}
              ${V.hostCertificates?.alertButtons(a)}
              ${repair && V.causes.stepButton(repair)}
              ${href && !samePage(repair?.href, href) && html`<a class="next" href="${href}">${hrefLabel}</a>`}
              ${canResumeDevice(a) && html`<button type="button" data-action="resume-device-enrollment" data-id="${a.id}" data-revision="${a.clearToken}">Resume enrollment…</button>`}` });
      })}
    </ul>`;
  }

  // ---- the work queue ---------------------------------------------------------------------------
  /** The certificate an alert is about: named outright, the alert's object, or the id after the colon of its condition. */
  function alertCertificate(a, certificates, deployments = []) {
    if (a.certificateId) return a.certificateId;
    if (a.objectType === 'certificate') return a.objectId;
    if (a.objectType === 'deployment') return deployments.find((d) => d.id === a.objectId)?.certificateId || '';
    const id = String(a.condition).split(':')[1];
    if (!id) return '';
    if (certificates.some((c) => c.id === id)) return id;
    return certificates.find((c) => c.bindingIds?.includes(id))?.id || '';
  }

  /**
   * The failed deliveries and orders whose cause has an open alert of its own: a rejected credential, another
   * device at the address. They are one problem with one repair, so they are named there and are no items.
   */
  function waitingWork(open, certificates, deployments) {
    const causes = new Map(open.filter((a) => !a.installation && ['connection_profile', 'dns_profile', 'ca_profile'].includes(a.objectType))
      .map((a) => [`${a.objectType}/${a.objectId}/${a.cause?.code}`, a.id]));
    const by = new Map();
    const held = new Map();
    for (const a of open) {
      const kind = String(a.condition).split(':')[0];
      const ev = a.cause?.evidence;
      if (a.installation || !ev || !['deploy_failed', 'issuance_failed'].includes(kind)) continue;
      const id = [['connection_profile', ev.connectionProfileId], ['dns_profile', ev.dnsProfileId], ['ca_profile', ev.caProfileId]]
        .filter(([, profile]) => profile).map(([type, profile]) => causes.get(`${type}/${profile}/${a.cause.code}`)).find(Boolean);
      if (!id) continue;
      held.set(a.id, id);
      by.set(id, [...(by.get(id) || []), { name: subjectOf(a, certificates, deployments), order: kind === 'issuance_failed', certificateId: alertCertificate(a, certificates, deployments) }]);
    }
    return { by, has: (id) => held.has(id), cause: (id) => open.find((a) => a.id === held.get(id)) };
  }

  /** Renews unattended with nothing in the way: automatic, current, scheduled and covered by approval. */
  const unattended = (c, own) => !own.length && !c.source && !c.paused && c.renewalSource !== 'manual' && c.renewalSource !== 'held' &&
    c.currentVersion > 0 && Number.isFinite(Date.parse(c.renewalStartsAt)) && !approvalNeeded(c) && !['expired', 'revoked'].includes(c.state);

  // ---- what a person puts aside for their own account -------------------------------------------
  // Overview hides one warning ("Hide for me"). The alert stays open on the server and on the Alerts page, and returns
  // when it changes. A busy button stays focusable (aria-disabled, not disabled) so keyboard focus is not dropped
  // mid-request; `hiding`, the token on its way, is what refuses a second click.
  const canHide = () => !!V.app?.session && !V.app.expired && !V.api?.isSample?.();
  let hiding = '', hideError;
  const hideLabel = (clearToken) => hiding === clearToken ? 'Hiding…' : 'Hide for me';
  const syncHideButtons = () => {
    for (const button of globalThis.document?.querySelectorAll('[data-action="hide-ct-warning"]') || []) {
      button.setAttribute('aria-disabled', String(!!hiding));
      button.setAttribute('aria-busy', String(hiding === button.dataset.revision));
      button.textContent = hideLabel(button.dataset.revision);
    }
  };
  /** Sends the token of the warning on screen, one at a time, then reads everything that counts it again. */
  async function hide(clearToken, report) {
    if (hiding || !canHide()) return false;
    hiding = clearToken;
    report('');
    syncHideButtons();
    try {
      await V.api.call('clearAlerts', { body: { tokens: [clearToken] } });
      await Promise.allSettled([V.app.refreshAlerts?.(), V.app.reload?.()]);
      return true;
    } catch (error) {
      report(error?.unreachable ? 'No answer from the server. Refresh Overview to check whether the warning was hidden.'
        : 'Couldn’t hide this warning. ' + (V.forms?.explain ? V.forms.explain(error) : error?.message || 'Try again.'));
      return false;
    } finally {
      hiding = '';
      syncHideButtons();
    }
  }

  /** Computers that went silent together are one item here as well, found by the name of each and by each of their alerts. */
  const silentTogether = (i) => i.cause?.code === 'computers_silent';
  const togetherOf = (incidents = []) => new Map(incidents.filter(silentTogether).flatMap((i) => i.alerts.map((a) => [a.id, i])));
  function joinSilent(alerts, incidents) {
    const of = togetherOf(incidents), drawn = new Set();
    return alerts.flatMap((a) => {
      const i = a.state === 'open' && of.get(a.id);
      if (!i) return [a];
      if (drawn.has(i)) return [];
      drawn.add(i);
      return [{ ...a, id: i.alerts[0].id, together: i, title: i.title, objectName: '', message: i.summary, openedAt: i.since || a.openedAt, occurrences: 1 }];
    });
  }

  let focusedAlertNavigation;
  views.alerts = {
    section: 'alerts',
    title: 'Alerts',
    load: async () => {
      const read = await V.readAlerts();
      // Without a role that reads this tenant, or with the tenant closed, the alerts of the installation are all there is.
      if (read.missing === 'tenant' || V.ui.role() === 'requester')
        return { ...read, certificates: [], deployments: [], jobs: [], hosts: [], connectionProfiles: [], backup: null };
      const names = ['certificates', 'deployments', 'jobs'];
      const scoped = V.ui.role() === 'scoped';
      const split = !!V.app?.session?.activeTenantId;
      if (!scoped) names.push('connectionProfiles');
      // Split sessions have no platform backup status. The host route exists only with a worker listener.
      const [backup, ...data] = await Promise.all([
        scoped || split ? null : load('backupStatus'),
        load('hosts').catch((error) => {
          if (split && error.status === 404) return { hosts: [] };
          throw error;
        }),
        ...names.map((n) => load(n)),
      ]);
      // Only the server knows which of many silent computers belong together.
      const many = read.alerts.filter((a) => a.state === 'open' && a.condition === 'host_silent').length > 3;
      return Object.assign({ ...read, backup, connectionProfiles: [] }, ...data, many ? await load('incidents') : {});
    },
    render({ alerts: read, missing, certificates, connectionProfiles, deployments, hosts, backup, jobs, incidents }) {
      const alerts = joinSilent(read, incidents);
      const extras = { connectionProfiles, deployments, hosts, backup, jobs, certificates };
      const groups = (shown, filtered) => {
        const open = shown.filter((a) => a.state === 'open'), closed = shown.filter((a) => a.state !== 'open');
        const only = V.tables.params('alert', spec).state === 'closed';
        return html`${open.length ? alertList(open, certificates, extras) : only || missing ? ''
          : filtered ? empty('No open alerts match', 'Change the search or the filters to see more.')
          : empty('No open alerts', V.ui.canManageTenants?.() ? 'This list covers the current tenant and the installation.' : V.app?.session?.activeTenantId
            ? 'This list covers the current tenant. Backups cover the whole installation and are managed on the server.'
            : 'Nothing needs attention. Failed renewals, failed deliveries and unexpected certificates appear here.')}
        ${closed.length > 0 && html`<div class="folds">${V.parts.fold('closed-alerts', 'Closed', count(closed.length, 'alert'), alertList(closed), only)}</div>`}`;
      };
      const spec = {
        caption: 'Alerts', noun: 'alerts', placeholder: 'Problem, name or cause', sort: '-updated', pageSize: Infinity, layout: groups,
        search: (a) => [a.title, alertObject(a), a.message, a.cause?.summary, a.severity, a.together?.systems.map((s) => s.name)], ids: (a) => a.together ? a.together.alerts.flatMap((x) => [x.objectId, x.id]) : [a.objectId, a.id],
        filters: [
          { id: 'state', label: 'Show', all: 'All', value: (a) => a.state === 'open' ? 'open' : 'closed', options: [['open', 'Open'], ['closed', 'Closed']], scope: true },
          { id: 'severity', label: 'Filter by severity', all: 'All severities', value: (a) => a.severity, words: (s) => s === 'error' ? 'Error' : 'Warning' },
          { id: 'object', label: 'Filter by subject', all: 'All subjects', value: objectWord, words: (word) => word[0].toUpperCase() + word.slice(1) },
        ],
        period: { label: 'Opened', value: (a) => a.openedAt },
        columns: [
          { id: 'opened', label: 'Opened', type: 'date', locked: true, value: (a) => a.openedAt },
          { id: 'updated', label: 'Updated', type: 'date', locked: true, value: (a) => a.updatedAt },
          { id: 'severity', label: 'Severity', type: 'severity', locked: true, value: (a) => a.state === 'closed' ? 0 : a.severity === 'error' ? 2 : 1 },
          { id: 'name', label: 'Name', locked: true, value: alertObject },
        ],
      };
      return html`${title('Alerts')}${missingNote(missing)}<section class="panel panel-flush alert-list" aria-label="Alerts">${alerts.length ? V.tables.list('alert', alerts, spec) : groups([], false)}</section>`;
    },
    bind(main) {
      if (focusedAlertNavigation === V.current.token) return;
      const params = new URLSearchParams(location.hash.split('?', 2)[1]);
      const asked = params.get('alert');
      const id = togetherOf(V.current.data?.incidents).get(asked)?.alerts[0].id || asked;
      const ca = params.get('ca');
      if (!id && !ca) return;
      const row = [...main.querySelectorAll('[data-alert-id]')].find((item) =>
        id ? item.dataset.alertId === id : item.dataset.alert === 'clock_offset' && item.dataset.alertObject === ca);
      if (row) {
        focusedAlertNavigation = V.current.token;
        const fold = row.closest('details.fold');
        if (fold) fold.open = true;
        requestAnimationFrame(() => { if (row.isConnected) row.focus(); });
      }
    },
  };

  V.actions.register('resume-device-enrollment', (el) => {
    const { id, revision } = el.dataset;
    const alert = V.current.data?.alerts?.find((a) => a.id === id && a.clearToken === revision);
    if (!alert || !canResumeDevice(alert)) return;
    return V.pieces.confirmAction({
      heading: 'Resume enrollment?',
      body: html`<p>Resume enrollment for <strong>${alertObject(alert)}</strong> only after correcting the CA or template.</p>
        <p>This closes the alert. The next authorized request can place a new order. It does not revoke the withheld certificate.</p>
        <p>If the key was compromised, the device needs a new key.</p>`,
      confirm: 'Resume enrollment',
      request: () => ['resumeDeviceEnrollment', { params: { id }, body: { clearToken: revision } }],
      hasKey: false,
      done: 'Enrollment resumed.',
      after: () => Promise.allSettled([V.app.refreshAlerts?.(), V.app.reload()]),
    });
  });
  V.actions.register('approve-alert-job', (el) => {
    const data = V.current.data;
    const a = data.alerts.find((a) => a.id === el.dataset.id);
    const j = a && retryJobForAlert(a, data);
    if (j) V.actions.run('retry-job', { dataset: { job: j.id, kind: j.kind, mode: j.mode, question: j.approvalQuestion, recovery: j.issueRecovery, label: j.target } });
  });
  V.actions.register('hide-ct-warning', async (el) => {
    const { revision } = el.dataset;
    const { name, token, data } = V.current;
    // A redraw or a new login must never substitute a newer revision for the one shown.
    if (name !== 'overview' || !revision || !data?.incidents?.some((i) => !i.hidden && i.clearToken === revision)) return;
    const done = await hide(revision, (text) => {
      if (V.current.token !== token) return;
      hideError = text ? { token, revision, text } : null;
      const host = globalThis.document?.getElementById('ct-hide-error-' + revision);
      if (host) host.textContent = text;
    });
    const doc = globalThis.document;
    if (!done || V.current.token !== token || !doc || doc.activeElement !== doc.body) return;
    const heading = doc.getElementById('panel-needs-attention') || doc.getElementById('status-heading');
    if (heading) {
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    }
  });
  V.alertList = alertList;
  /** The button that repairs an incident, in the words of the overview, for a page that lists some of them. */
  V.incidentAction = (i, tone) => drawAct(repairOf(i), tone === 'primary');

  // ---- the overview ----------------------------------------------------------------------------------
  // Three answers: is something wrong, what has to be done, until when. GET /incidents lists all that needs somebody, most
  // urgent first, and counts it. The page shows both as they are. It infers nothing.
  const DAY = 864e5;
  const { inDays } = V.ui;
  const past = (at, now) => Date.parse(at) <= now;
  const endWords = (at, now) => `${past(at, now) ? 'ended' : 'ends'} on ${date(at).replace(/ /g, '\u00a0')}`;
  const daysLeft = (at, now) => {
    const days = V.ui.calendarDays(at);
    return days > 1 ? html`<strong>${days}</strong> days left` : `${past(at, now) ? 'Ended' : 'Ends'} ${inDays(at)}`;
  };

  // What a repair is about, from the end of the row's id. The title then says what happened to which thing.
  const REPAIRS = {
    credential: (name) => `${name} rejects its credential`,
    unreachable: (name) => `${name} does not answer`,
    identity: (name) => `${name} answers as another device`,
    busy: (name) => `${name} accepts no more requests for now`,
    address: (name) => `The address of ${name} is not allowed`,
  };
  // Devices of one profile with the same reason are one row. Its page lists exactly them.
  const manyDevices = (i) => i.id.startsWith('devices:');
  function causeTitle(i) {
    const kind = i.id.split(':').at(-1);
    const { type, name } = i.object;
    if (manyDevices(i)) return { title: i.title };
    if (Object.hasOwn(REPAIRS, kind) && name) return { title: REPAIRS[kind](name), said: true };
    const [c] = i.certificates;
    if (kind === 'failed' && c) return { title: i.id.startsWith('certificate:') ? `${c.name} could not be renewed`
      : `${c.name} was not delivered${i.systems.length === 1 ? ` to ${i.systems[0].name}` : ''}` };
    if (kind === 'approval' && c) return { title: `${c.name} waits for an approval` };
    if (!name || type === 'system' || i.title.toLowerCase().includes(name.toLowerCase())) return { title: i.title };
    return { title: `${name}: ${i.title}` };
  }
  /** What is at stake: which certificates end, and when. */
  function atStake(i, title, now) {
    const { certificates: list, firstEnd } = i;
    if (manyDevices(i)) return firstEnd ? `The first one ${endWords(firstEnd, now)}.` : '';
    if (!firstEnd || !list.length) return list.length > 1 ? `${list.length} certificates depend on it.` : '';
    if (list.length > 1) return `${list.length} certificates depend on it. The first one ${endWords(firstEnd, now)}.`;
    return `${title.includes(list[0].name) ? 'It' : list[0].name} ${endWords(firstEnd, now)}.`;
  }

  const alertHref = (i) => i.alerts.length > 0 && '#alerts?alert=' + encodeURIComponent(i.alerts[0].id);
  const pageHref = (i) => canOpen(i.page) ? '#' + i.page : '';
  /** A connection, a delivery target and a host are pages of one system. */
  const target = (i, href) => i.systems.length === 1 && i.systems[0].id && /^#(consumers|hosts|systems)\//.test(href) ? '#systems/' + encodeURIComponent(i.systems[0].id) : href;

  /**
   * The one button of a cause, as { label, action, data } or { label, href }: its repair where this person may do it,
   * else the page that shows it, else its alert. Without a page the row itself says what to do. Only this function chooses.
   */
  function repairOf(i) {
    if (manyDevices(i)) return { label: `Show ${i.devices} certificates`, href: '#' + i.page };
    const manage = may('manage') && !api.isSample() && !i.installation;
    const fix = V.repairDialog && manage && V.repair.step(i.cause, i.object);
    if (fix) return { label: fix.label, action: 'open-repair', data: { incident: i.id, name: i.object.name } };
    if (manage && i.id.endsWith(':approval') && i.certificates.length === 1 && !i.cause?.evidence?.first) {
      // An order that already waits asks its own question, which a standing approval may not answer.
      const [job] = i.jobs;
      if (!job) return { label: i.cause?.evidence?.action === 'deliver' ? 'Approve delivery…' : 'Approve renewal…', action: 'standing-approval', data: { id: i.certificates[0].id } };
      return V.repairDialog ? { label: 'Approve renewal…', action: 'open-repair', data: { incident: i.id, name: i.object.name } }
        : { label: `Open ${job.kind === 'deploy' ? 'delivery' : 'order'}`, href: '#jobs/' + encodeURIComponent(job.id) };
    }
    const step = manage && V.causes.nextOf({ ...i.cause, nextStep: i.nextStep, page: i.page, pageName: i.pageName }, {});
    if (step?.action) return { label: step.label, action: step.action, data: step.data };
    const href = pageHref(i);
    const system = target(i, href);
    if (V.systems && system !== href) return { label: 'Open system', href: system };
    if (step?.want === 'link' && step.href && V.ui.hrefOpen(step.href)) return { label: step.label, href: step.href };
    return href ? { label: `Open ${i.pageName || 'it'}`, href } : alertHref(i) ? { label: 'Open alert', href: alertHref(i) } : null;
  }
  const drawAct = (act, primary) => act && (act.action ? V.ui.button(act.label, { ...act, tone: primary ? 'primary' : '' }) : linkButton(act.label, act.href, primary ? 'primary' : ''));

  const MANY = 10;
  const listOf = (items, all) => html`${items.slice(0, MANY).map((item, k) => html`${k > 0 && ', '}${item}`)}${items.length > MANY && html` and <a href="${all}">${items.length - MANY} more</a>`}`;
  /** Everything else that is known about a cause, one click away. Each page is linked once, the button's not at all. */
  function causeDetails(i, act, now) {
    const linked = new Set([target(i, act?.href || '')]);
    const fresh = (href) => href && !linked.has(target(i, href)) && linked.add(target(i, href));
    const link = (href, name) => fresh(href) ? html`<a href="${href}">${name}</a>` : name;
    const line = (label, value) => value && html`<div><dt>${label}</dt><dd>${value}</dd></div>`;
    // One thing that the button already opens needs no line of its own.
    const list = (label, items, href, draw, all = `#${label.toLowerCase()}s`) => items.length > 0 && !(items.length === 1 && linked.has(target(i, href(items[0])))) &&
      line(label + (items.length === 1 ? '' : 's'), listOf(items.map(draw), all));
    // The page of one system comes with views-systems.js.
    const systemLink = (s) => s.id && V.systems ? '#systems/' + encodeURIComponent(s.id) : '';
    const certificates = !manyDevices(i) && list('Certificate', i.certificates, (c) => certificateLink(c.id), (c) => html`${link(certificateLink(c.id), c.name)}${c.endsAt && i.certificates.length > 1 && ` (${endWords(c.endsAt, now)})`}`);
    const systems = silentTogether(i) ? list('Computer', i.systems, systemLink, (s) => link(systemLink(s), s.name), '#systems?show=agents&state=Silent')
      : list('System', i.systems, systemLink, (s) => link(systemLink(s), s.name));
    const page = pageHref(i), { clearToken } = i;
    return html`${i.nextStep && page && html`<p class="cause-do">${i.nextStep}</p>`}
      <dl class="cause-facts">${certificates}${systems}
        ${V.causes.facts(i.cause).map(([label, value]) => line(label, value))}
        ${line('Since', !silentTogether(i) && i.since && when(i.since))}
      </dl>
      ${fresh(page || alertHref(i)) && html`<p><a href="${page || alertHref(i)}">Open ${page ? i.pageName || 'it' : 'alert'}</a></p>`}
      ${i.installation && html`<p class="muted">This is about the whole installation, not about one tenant.</p>`}
      ${clearToken && !i.hidden && canHide() && html`<p><button type="button" data-action="hide-ct-warning" data-revision="${clearToken}"
        aria-disabled="${String(!!hiding)}" aria-busy="${String(hiding === clearToken)}">${hideLabel(clearToken)}</button></p>
        <p class="muted">The alert stays open and returns if it changes. Hiding it leaves the issuances unacknowledged.</p>
        <p class="error-text" id="ct-hide-error-${clearToken}" role="alert">${hideError?.token === V.current?.token && hideError?.revision === clearToken ? hideError.text : ''}</p>`}`;
  }

  const forApproval = (i) => i.id.startsWith('certificate:') && i.id.endsWith(':approval');
  /** Which approval a certificate waits for, and until when. */
  function needsApproval(i, certificates, now) {
    const c = forApproval(i) && certificates.find((x) => x.id === i.object.id);
    const what = c?.approvalNeededBy && { renew: 'Its renewal', deliver: 'Its automatic delivery', both: 'Its renewal and automatic delivery' }[c.approvalGap];
    return what && `${what} ${past(c.approvalNeededBy, now) ? 'needed' : c.approvalGap === 'both' ? 'need' : 'needs'} an approval by ${date(c.approvalNeededBy)}.`;
  }

  /** One row per cause, as the server groups and orders them. */
  const causeRows = ({ incidents, certificates }, now) => incidents.map((i) => {
    const { title, said } = causeTitle(i);
    const own = (i.installation ? V.ui.localTimes(i.summary) : needsApproval(i, certificates, now) || V.causes.sentence(i.cause, i.summary))?.replace(/[^.!?…]$/, '$&.');
    const act = repairOf(i);
    return { key: i.id, level: i.level, failed: i.failed, end: i.firstEnd, hidden: i.hidden, restored: i.cause.code === 'restored',
      title: i.installation ? html`${title} ${installationMark()}` : title,
      text: [!said && own, forApproval(i) && !may('manage') && approvalHelp, silentTogether(i) && i.since && `No contact since ${dateTime(i.since)}.`, !pageHref(i) && i.nextStep, atStake(i, title, now), i.nextAttemptAt && !past(i.nextAttemptAt, now) && `VERNIMP tries again on ${dateTime(i.nextAttemptAt)}.`].filter(Boolean).join(' '),
      act, more: causeDetails(i, act, now) };
  });

  /** The first panel answers the question of the page: the number of the server, and the sources that gave no answer. */
  function answerOf(open, { count: waiting, certificates, counts, silent }, now, overdue) {
    if (waiting || silent.length) {
      const first = open.map((r) => r.end).filter(Boolean).sort((a, b) => Date.parse(a) - Date.parse(b))[0];
      return [[waiting > 0 && `${count(waiting, 'thing')} ${waiting === 1 ? 'needs' : 'need'} ${may('manage') ? 'you' : 'attention'}`, silent.length > 0 && `${count(silent.length, 'check')} did not answer`].filter(Boolean).join(', '),
        [first ? `The first certificate ${endWords(first, now)}, ${inDays(first)}.` : waiting > 0 && !open.some((r) => r.failed) && 'No renewal or delivery has failed.',
          silent.length > 0 && `Not read: ${silent.join(', ')}.`, !waiting && 'What did answer needs nobody.'].filter(Boolean).join(' ')];
    }
    if (overdue) return ['An approval is overdue', may('manage') ? 'Check the deadline under Coming up.' : approvalHelp];
    const total = certificates.length, right = certificates.filter((c) => c.seen === 'right');
    const seen = right.map((c) => c.lastCheckedAt).filter(Boolean).sort().at(-1), of = counts?.devices ? ' of servers and services' : '';
    return [may('manage') ? 'Nothing needs you' : 'Nothing needs attention', !total ? 'No certificate of a device waits for somebody.' : !right.length ? 'No renewal or delivery has failed. No certificate is confirmed live right now.'
      : html`${right.length === total ? (total === 1 ? `The one certificate${of} is served` : `${total === 2 ? 'Both' : `All ${total}`} certificates${of} are served`) : `${right.length} of ${total} certificates${of} are served`} as expected${seen && html`, last seen live ${when(seen)}`}.`];
  }

  // The first button that repairs something is the main one. Without one it is the first button. Who may only read has none.
  const mainOf = (rows) => may('manage') && (rows.find((r) => r.act?.action) || rows.find((r) => r.act));

  function needs(rows, now, main, [heading, sub], right) {
    const draw = (row) => V.parts.workRow({ level: row.level, title: row.title, text: row.text, left: row.end && daysLeft(row.end, now), action: drawAct(row.act, row === main), more: row.more, key: row.key });
    const shown = rows.filter((r) => !r.hidden);
    const limit = shown.length > MANY ? MANY - 2 : shown.length;
    const rest = rows.slice(limit);
    const hidden = rows.length - shown.length;
    const nextEnd = shown[limit]?.end;
    const label = [shown.length > limit && `${shown.length - limit} more${nextEnd ? `, the next one ${past(nextEnd, now) ? 'ended' : 'ends'} ${inDays(nextEnd)}` : ''}`, hidden && `${hidden} hidden by you`].filter(Boolean).join(', ');
    return html`<section class="panel panel-flush" aria-labelledby="panel-needs-attention" ${rows.some((r) => r.restored) && 'data-restored'}>
      <div class="panel-title"><h2 id="panel-needs-attention" tabindex="-1">${right ? V.parts.state('green', heading) : heading}</h2>${sub && html`<p>${sub}</p>`}</div>
      ${limit > 0 && html`<ul class="work-rows">${shown.slice(0, limit).map(draw)}</ul>`}
      ${rest.length > 0 && html`<details class="needs-more" data-detail="needs-more"><summary>${label}</summary><ul class="work-rows">${rest.map(draw)}</ul></details>`}</section>`;
  }

  // ---- the state of everything, one cell for each part ------------------------------------------
  const partOf = (n, total, one, many) => n < total ? `${n} of ${total} ${n === 1 ? one : many}` : n === 1 ? `The only one ${one}` : `${n === 2 ? 'Both' : `All ${n}`} ${many}`;
  const byTime = (a, b) => Date.parse(a) - Date.parse(b);
  const oldWords = (at) => { const hours = Math.floor((clock.now() - Date.parse(at)) / 36e5); return hours < 1 ? 'less than an hour old' : hours < 48 ? `${count(hours, 'hour')} old` : `${Math.floor(hours / 24)} days old`; };
  const renewsItself = (c) => c.renewal === 'renew' && c.next.kind === 'renew';
  // What a source of Safety speaks of, and its page.
  const SAFETY = { 'the backup': ['Backup', '#settings/backup'], 'backup copies': ['Backup copy', '#settings/installation'], 'notification channels': ['Failures', '#settings/notifications'], 'who is told about the installation': ['Server alerts', '#settings/installation'] };
  const SIGNS = { green: 'In order', red: 'Failed', amber: 'Needs a look' };
  /**
   * The one rule for every sign. Red and amber come only from the rows of the list below that are about this part, and
   * are never worse than those. Green needs that all that is counted here is good. The rest has no sign.
   */
  const signOf = (rows, good) => rows.some((i) => i.level === 'red') ? 'red' : rows.length ? 'amber' : good ? 'green' : 'grey';

  /** The cells: each one claim, its proof, and the page behind it with as many rows as the claim counts. Without such a page it is no link. */
  function cellsOf({ certificates, counts, systems = [], backup, notificationChannels: channels, notificationRules: rules = [], installation, incidents, silent }, now) {
    const about = (is) => incidents.filter((i) => !i.hidden && is(i)), alerted = (is) => about((i) => i.alerts.some(is));
    const cell = (topic, href, rows, good, claim, proof) => ({ topic, href, claim, level: signOf(rows, good), proof: rows.length ? `${causeTitle(rows[0]).title}${rows.length > 1 ? `, and ${rows.length - 1} more` : ''}` : proof });
    /** How many of a list the server calls right. The page behind it filters by the same word. */
    const counted = (key, list, words, proof) => {
      const right = list.filter((x) => x.status.code === 'ok'), ids = new Set(list.map((x) => x.id)), page = '#' + key, whole = list.length === { certificates, systems }[key].length;
      return cell(key === 'systems' ? 'Systems' : counts?.devices ? LISTS.services : 'Certificates', right.length ? page + '?state=ok' : whole && page, about((i) => i[key].some((x) => ids.has(x.id))),
        right.length === list.length && !list.some((x) => x.leakedKeyValid), right.length < list.length ? partOf(right.length, list.length, 'is in order', 'are in order') : partOf(right.length, list.length, `is ${words}`, `are ${words}`), proof);
    };
    const [next] = certificates.filter(renewsItself).map((c) => c.next.at).filter((at) => at && !past(at, now)).sort(byTime);
    const used = systems.filter((s) => s.certificates > 0), checked = used.map((s) => s.lastCheckedAt).filter(Boolean).sort(byTime).at(-1);
    // A reader of single teams gets no word about the agents.
    const computers = systems.some((s) => s.agent) ? systems.filter((s) => s.via === 'agent') : [], called = computers.map((s) => s.agent?.lastSeenAt).filter(Boolean).sort(byTime).at(-1);
    const quiet = alerted((a) => a.condition === 'host_silent'), quietIds = new Set(quiet.flatMap((i) => i.alerts.map((a) => a.objectId)));
    const report = computers.filter((s) => s.agent?.state === 'active' && s.agent.lastSeenAt && !quietIds.has(s.hostId)).length;

    // What Safety knows, as { what, says, good } and the page where that is changed. A tenant has no backup of its own. The alert about an old backup can be turned
    // off, so only one of the last 7 days is good. Only a rule without a limit sends every failure.
    const kept = (href, made, what, none) => ({ href, what, says: made ? `${what} is ${oldWords(made)}` : none, good: !!made && now - Date.parse(made) <= 7 * DAY });
    const told = (href, list, what, sent) => ({ href, what, says: sent.length ? `${what} go to ${count(sent.length, 'channel')}` : list.length ? 'No rule sends every failure' : `${what} appear only here`, good: sent.length > 0 });
    const every = rules.filter((r) => r.events.includes('failure') && !r.team_id && !r.environment && !r.certificate_ids?.length).flatMap((r) => r.channel_ids), works = (c) => !c.private_addresses_pending;
    const unsafe = alerted((a) => /backup/.test(a.condition) || a.objectType === 'notification_channel'), [first] = unsafe;
    // The claim is about the same thing as the first alert, and then the server names the page.
    const subject = first && (!first.alerts.some((a) => a.objectType === 'notification_channel') ? 'Backup' : first.installation ? 'Server alerts' : 'Failures'), same = (f) => !!first && f.what.startsWith(subject);
    const unread = silent.filter((source) => SAFETY[source]).map((source) => ({ what: SAFETY[source][0], href: SAFETY[source][1], says: 'Not everything answered', good: false }));
    const facts = [backup && kept('#settings/backup', backup.lastBackup?.authenticated && backup.lastBackup.createdAt, 'Backup', 'No verified backup yet'), installation?.backup && kept('#settings/installation', installation.backup.lastCopyAt, 'Backup copy', 'No backup copy yet'),
      installation?.channels && told('#settings/installation', installation.channels, 'Server alerts', installation.channels.filter(works)), channels && told('#settings/notifications', channels, 'Failures', channels.filter((c) => works(c) && every.includes(c.id))),
      unread.find(same) || unread[0]].filter(Boolean).sort((a, b) => same(b) - same(a) || a.good - b.good);
    return [
      certificates.length > 0 && counted('certificates', certificates, 'valid and seen live', next && `The next one renews on ${date(next)}`),
      counts?.devices > 0 && devicesCell(counts, about((i) => i.devices > 0)),
      silent.includes('systems') ? { topic: 'Systems', href: '#systems', level: 'grey', claim: 'Did not answer', proof: 'Nothing is known about it right now' } : used.length > 0 && counted('systems', used, 'checked and right', checked && html`Last checked ${ago(checked)}`),
      computers.length > 0 && cell('Computers', '#systems?type=agent', quiet, report === computers.length, partOf(report, computers.length, 'reports in', 'report in'), called && html`Last contact ${ago(called)}`),
      facts.length > 0 && cell('Safety', same(facts[0]) && pageHref(first) || facts[0].href, unsafe, facts.every((f) => f.good), facts[0].says, facts[1]?.says),
    ].filter(Boolean);
  }

  // Nobody sees a device use its certificate. In order means issued and valid, and the cell says no more than that.
  const LISTS = { services: 'Servers and services', devices: 'Clients and devices' };
  const OTHERS = { ended: ['ended'], ending: ['ends soon', 'end soon'], waiting: ['waits for somebody', 'wait for somebody'], revoked: ['is revoked', 'are revoked'] };
  function devicesCell({ devices, deviceStates: by }, rows) {
    const href = (state) => `#certificates?list=devices${state && `&state=${state}`}`, right = by.in_order;
    const others = Object.entries(OTHERS).filter(([state]) => by[state] > 0).map(([state, [one, many = one]]) => html`<a href="${href(state)}">${by[state]} ${by[state] === 1 ? one : many}</a>`);
    return { topic: LISTS.devices, href: href(right ? 'in_order' : ''), level: signOf(rows, right + by.revoked === devices), claim: right < devices ? partOf(right, devices, 'is in order', 'are in order') : partOf(right, devices, 'is issued and valid', 'are issued and valid'),
      proof: others.length ? others.map((part, n) => html`${n > 0 && ', '}${part}`) : 'Installation on the device is not seen' };
  }

  const standing = (data, now) => html`<ul class="standing${data.counts?.devices > 0 && data.certificates.length > 0 ? ' is-split' : ''}" aria-label="State">${cellsOf(data, now).map(({ topic, level, claim, proof, href }) => {
    const words = html`<span class="visually-hidden">${topic}: </span>${claim}`;
    return html`<li>${V.parts.state(level, SIGNS[level] && html`<span class="visually-hidden">${SIGNS[level]}</span>`)}<span class="standing-topic" aria-hidden="true">${topic}</span>
      ${href && V.ui.hrefOpen(href) ? html`<a href="${href}">${words}</a>` : html`<strong>${words}</strong>`}<span class="standing-proof">${proof}</span></li>`;
  })}</ul>`;

  // ---- what comes next --------------------------------------------------------------------------
  // Why a certificate does not renew by itself, in the words of the server. The list of certificates filters by the same.
  const RULES = { approve: ['after an approval'], by_client: ['by the client that asked for it', 'by the clients that asked for them'], by_hand: ['renewed by hand'], paused: ['paused'], on_hold: ['on hold'], none: ['without a planned renewal'] };
  const COMING = 10;

  /** How many renew by themselves, and what the others wait for. */
  function renewalCounts(certificates) {
    const by = (rule) => certificates.filter((c) => (c.renewal === 'renew' || RULES[c.renewal] ? c.renewal : 'none') === rule);
    // What waits for a repair does not renew by itself before somebody has done it.
    const total = certificates.length, above = by('renew').filter((c) => c.next.kind === 'repair').length, itself = by('renew').length - above, left = total - itself;
    if (!total || above === total) return '';
    const [approval] = by('approve').map((c) => c.approvalNeededBy).filter((at) => at && !past(at, clock.now())).sort(byTime);
    const reasons = [above > 0 && `${above} in the list above`, ...Object.entries(RULES).map(([rule, [one, many = one]]) => { const n = by(rule).length; return n > 0 &&
      html`<a href="#certificates?state=${rule}">${n} ${n === 1 ? one : many}</a>${rule === 'approve' && approval && ` (the first by ${date(approval)})`}`; })].filter(Boolean);
    const says = total === 1 ? `The one certificate ${left ? 'does not renew' : 'renews'} by itself` : left ? `${itself || 'None'} of ${total} ${itself > 1 ? 'renew by themselves' : 'renews by itself'}` : `${total === 2 ? 'Both' : `All ${total}`} renew by themselves`;
    return html`<p class="feed-lead"><span id="renews-itself">${says}</span>.${left > 0 && html` ${itself > 0 && `The other ${left === 1 ? 'one' : left}: `}${reasons.map((r, k) => html`${k > 0 && ', '}${r}`)}.`}</p>`;
  }

  /**
   * The next event of a certificate, as the server names it: { at, kind, says, note, end }. A renewal that VERNIMP does by
   * itself is `own`, an order or a delivery under way is `work`, and what waits for somebody is `wait`.
   */
  function eventOf(c, now) {
    const end = c.servedNotAfter || c.notAfter, ends = end && !past(end, now) && date(end), { kind, at } = c.next, on = at && !past(at, now) && date(at), delivery = c.next.about === 'delivery';
    const event = (time, sort, says, note) => ({ at: time, kind: sort, says, note, end });
    if (kind === 'running') return event('', 'work', 'Now', c.next.waitsFor ? `waits for ${c.next.waitsFor} to make the key` : delivery ? 'is being delivered' : 'a new version is on order');
    if (kind === 'attempt') return event(on ? at : '', 'work', on ? `Tries again ${on}` : 'Tries again now', delivery ? 'to deliver it' : 'to get a new version');
    if (kind === 'ca_decides') return event('', 'wait', 'Waits for approval at the CA', ends && `ends ${ends}`);
    if (renewsItself(c)) return event(on ? at : '', 'own', on ? `Renews ${on}` : 'Renews now', ends && `would end ${ends}`);
    // The list above has it, or its client renews it.
    if (kind === 'repair' || kind === 'by_client') return null;
    if (kind === 'approve' && !on) return event(at, 'wait', at ? `Approval is overdue since ${date(at)}` : 'Needs an approval', end && `${ends ? 'ends' : 'ended'} ${date(end)}`);
    if (kind === 'approve') return event(at, 'wait', 'Needs an approval', `for its ${delivery ? 'delivery' : 'renewal'}, by ${on}`);
    if (!ends) return null; // It is over.
    if (kind === 'by_hand' && on) return event(at, 'wait', 'Renew it by hand', `from ${on}`);
    return event(end, 'wait', `Ends ${ends}`, { by_hand: 'renewed by hand', paused: 'its renewal is paused', on_hold: 'its renewal is on hold' }[c.renewal] || 'no renewal is planned');
  }

  const month = new Intl.DateTimeFormat('en-GB', { month: 'short' });
  /** The next events of the certificates, on one axis from today on. */
  function comingUp({ certificates, counts, incidents }, now) {
    const time = (e) => e.at ? Date.parse(e.at) : now;
    const overdue = (e) => e.kind === 'wait' && !!e.at && past(e.at, now);
    // An overdue approval with a row above does not stand here again.
    const asked = new Set(incidents.filter((i) => !i.hidden && forApproval(i)).map((i) => i.object.id)), above = (c) => c.next.kind === 'approve' && (!c.next.at || past(c.next.at, now)) && asked.has(c.id);
    const events = certificates.filter((c) => !above(c)).map((c) => { const e = eventOf(c, now); return e && { ...e, name: c.name, href: certificateLink(c.id), place: !c.systems.length ? (c.registrationFor?.length ? `${c.registrationFor[0].protocol.toUpperCase()} profile${c.registrationFor[0].name && ` ${c.registrationFor[0].name}`}` : c.registrationOnly ? 'SCEP registration' : 'No system yet') : c.systems.length === 1 ? c.systems[0].name : `${c.systems.length} systems` }; }).filter(Boolean)
      .sort((a, b) => time(a) - time(b) || Number(overdue(b)) - Number(overdue(a)) || a.name.localeCompare(b.name)), rows = events.slice(0, COMING), itself = renewalCounts(certificates);
    if (!rows.length && !itself) return '';
    const later = events.slice(COMING);
    const missed = later.filter(overdue).length;
    const more = later.filter((e) => !overdue(e) && time(e) <= now + 30 * DAY).length;

    // Up to the last event. The ends that the renewals prevent are shown too, as long as they do not squeeze the events.
    const last = Math.max(now + 60 * DAY, ...rows.map(time)), to = Math.max(last, Math.min(now + (last - now) * 1.6, Math.max(...rows.map((e) => Date.parse(e.end) || 0)))) + 3 * DAY, x = (t) => Math.max(0, Math.min(100, (t - now) / (to - now) * 100)), pct = (t) => `${x(t).toFixed(2)}%`;
    // Ticks stand at fixed months, whatever today is. They name the year as soon as a month could come twice.
    const step = [1, 2, 3, 6, 12, 24, 60, 120].find((m) => (to - now) / DAY / 30.4 / m <= 7) || 240, today = new Date(now), ticks = [];
    for (let m = (Math.floor((today.getFullYear() * 12 + today.getMonth()) / step) + 1) * step, t; +(t = new Date(Math.floor(m / 12), m % 12, 1)) < to; m += step)
      ticks.push([pct(+t), x(+t) > 8 && x(+t) < 94 && [step < 12 && month.format(t), (step >= 12 || to - now > 330 * DAY) && t.getFullYear()].filter(Boolean).join(' ')]);
    const line = (cls, a, b) => x(b) > x(a) && html`<line class="${cls}" x1="${pct(a)}" x2="${pct(b)}" y1="0" y2="0" />`;
    const track = (e) => {
      const at = time(e), end = Date.parse(e.end) || at;
      return html`<svg class="coming-line" aria-hidden="true">${ticks.map(([p]) => html`<line class="coming-month" x1="${p}" x2="${p}" y1="0" y2="100%" />`)}<svg y="50%" overflow="visible">
        ${line('is-' + e.kind, now, at)}${line('coming-rest', at, end)}${end > at && end < to && html`<line class="coming-end" x1="${pct(end)}" x2="${pct(end)}" y1="-6" y2="6" />`}
        <svg x="${pct(at)}" overflow="visible"><circle class="is-${e.kind}" r="6" /></svg></svg></svg>`;
    };
    const has = (kind) => rows.some((e) => e.kind === kind);
    const key = [has('own') && ['own', 'VERNIMP renews it by itself'], has('work') && ['work', 'VERNIMP is working on it'], has('wait') && ['wait', 'Waits for somebody'], rows.some((e) => Date.parse(e.end) > time(e)) && ['end', 'Would end without the renewal']].filter(Boolean);
    return panel('Coming up', html`${itself}
      ${rows.length > 0 ? html`<div class="coming"><div class="coming-axis" aria-hidden="true"><span></span><svg height="18"><text x="0" y="13">Today</text>${ticks.map(([p, words]) => words && html`<text x="${p}" dx="6" y="13">${words}</text>`)}</svg><span></span></div>
        <ol>${rows.map((e) => html`<li><div class="coming-name"><a href="${e.href}" title="${e.name}">${e.name}</a><small>${e.place}</small></div>${track(e)}<div class="coming-when">${e.at ? html`<time datetime="${e.at}">${e.says}</time>` : e.says}<small>${e.note}</small></div></li>`)}</ol></div>
        ${missed > 0 && html`<p class="feed-lead coming-more"><a href="#certificates?state=approve">${missed} more overdue ${missed === 1 ? 'approval' : 'approvals'}</a></p>`}
        ${later.length > missed && html`<p class="feed-lead coming-more">${more > 0 ? `${more} more in the next 30 days.` : 'Nothing else in the next 30 days.'}</p>`}
        <p class="coming-key" aria-hidden="true">${key.map(([kind, words]) => html`<span class="is-${kind}">${words}</span>`)}</p>` : html`<p class="feed-lead">${certificates.some(above) ? 'What waits for an approval is in the list above.' : 'No date is known yet for the next one.'}</p>`}`,
    { id: 'panel-renews', flush: true, actions: html`<a href="#certificates">${counts?.devices ? LISTS.services : 'All certificates'}</a>` });
  }

  const hour = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' }), dayMonth = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' });
  /** "05:22", "yesterday, 22:10" or "22 Dec, 04:10", with the full date behind it. */
  const doneAt = (iso) => { const days = V.ui.calendarDays(iso);
    return html`<time datetime="${iso}" title="${dateTime(iso)}">${days ? `${days < -1 ? dayMonth.format(new Date(iso)) : inDays(iso)}, ` : ''}${hour.format(new Date(iso))}</time>`; };

  /** What was done by itself. One version of a certificate is one sentence, however many jobs it took. */
  function doneLately(jobs, counts) {
    const done = new Map();
    for (const j of jobs || []) {
      const c = j.result?.certificate;
      if (!['issue', 'deploy'].includes(j.kind) || !c || j.result.category === 'devices') continue;
      const key = j.result.versionId || j.id;
      const one = done.get(key) || { c, to: new Map(), delivered: 0, seen: 0, at: j.updatedAt };
      if (j.kind === 'issue') one.renewed = true;
      else {
        one.delivered++;
        one.to.set(j.result.system?.id, j.result.system?.name);
        if (j.result.seenAt) one.seen++;
      }
      done.set(key, one);
    }
    const what = ({ renewed, delivered, to, seen }) => {
      const where = to.has(undefined) ? '' : to.size === 1 ? ` to ${[...to.values()][0]}` : ` to ${to.size} systems`;
      return `was ${[renewed && 'renewed', delivered > 0 && `delivered${where}`].filter(Boolean).join(' and ')}${delivered > 0 && seen === delivered ? ', seen live' : ''}`;
    };
    const n = counts?.devicesIssued, devices = n > 0 && html`<p class="feed-lead"><a href="#certificates?list=devices&period=7">${n} ${n === 1 ? 'device' : 'devices'}</a> got a certificate.</p>`;
    return panel('Done in the last 7 days', html`${!jobs ? html`<p class="feed-lead">What was done could not be read.</p>`
      : done.size ? html`<ul class="feed">${[...done.values()].slice(0, 8).map((one) => html`<li>${V.parts.state('green', '')}<span><a href="${certificateLink(one.c.id)}">${one.c.name}</a> ${what(one)}</span><span class="feed-end">${doneAt(one.at)}</span></li>`)}</ul>`
        : !devices && html`<p class="feed-lead">No renewal or delivery finished by itself.</p>`}${devices}`,
    { id: 'panel-done', flush: true, actions: html`<a href="#activity?show=jobs">All</a>` });
  }

  /** Nothing is managed yet: the page offers the ways to begin. */
  function begin(guide) {
    const manage = may('manage');
    const way = (href, name, text) => V.ui.hrefOpen(href) && html`<li><a href="${href}"><strong>${name}</strong><span>${text}</span></a></li>`;
    if (!manage) return html`<p>${roleReason('manage')}</p>`;
    const guided = guide?.finished === false && guide.fresh !== false;
    return html`<ul class="ways">
      ${guided ? way('#settings/setup', 'Continue the setup', 'It leads to the first certificate step by step.') : way('#secure', 'Add the first certificate', 'Name the system. VERNIMP asks for the rest.')}
      ${guided && way('#secure', 'Add the first certificate', 'Name the system. VERNIMP asks for the rest.')}
      ${way('#discovery', 'See what is out there', 'Search a network for certificates. Nothing is changed.')}</ul>`;
  }

  /** What is good to know and needs nobody now. */
  function footLine({ discovery, periods }) {
    const period = (p) => { const late = V.blackouts.late(p).length, wait = p.effects.length - late;
      return `${late ? `, ${count(late, 'certificate')} ${late === 1 ? 'ends' : 'end'} before a new version can be delivered` : ''}${wait ? `, ${count(wait, 'new version')} ${wait === 1 ? 'waits' : 'wait'}` : ''}`; };
    const near = (periods || []).filter((p) => p.state === 'active' || (p.state === 'upcoming' && Date.parse(p.startsAt) - clock.now() < 14 * DAY));
    const parts = [
      ...near.map((p) => html`<a href="#settings/blackouts">${p.name}</a>: nothing new is delivered to ${p.allSystems ? 'any system' : p.systems.length === 1 ? p.systems[0].name : `${p.systems.length} systems`} ${p.state === 'active' ? '' : html`from ${V.ui.when(p.startsAt)} `}until ${V.ui.when(p.endsAt)}${period(p)}`),
      discovery?.total > 0 && html`<a href="#discovery?match=outside">${count(discovery.total, 'certificate')}</a> found outside VERNIMP`,
      discovery?.expiredInUse > 0 && html`<a href="#discovery?match=expired">${count(discovery.expiredInUse, 'certificate')}</a> outside VERNIMP ${discovery.expiredInUse === 1 ? 'has expired and is' : 'have expired and are'} still in use`,
    ].filter(Boolean);
    return parts.length > 0 && panel('Good to know', html`<p class="feed-lead">${parts.map((part, n) => html`${n > 0 && '. '}${part}`)}</p>`, { id: 'panel-note', flush: true });
  }

  views.overview = {
    section: 'overview',
    title: 'Overview',
    async load() {
      const [manage, platform] = [may('manage'), V.ui.canManageTenants?.() === true];
      // A source that says "not for you" has answered. Any other failure is named in the heading.
      const silent = [];
      const ask = (what, reading) => reading.catch((error) => { if (error.status !== 403) silent.push(what); return null; });
      const [{ certificates, counts }, { incidents, count: waiting }, inventory, finished, backup, notify, discovery, blackouts, serverChannels, copies] = await Promise.all([
        load('certificatesOf', { category: 'services' }), load('incidents'), ask('systems', load('systems')),
        ask('what was done', load('finishedJobs', { since: new Date(clock.now() - 7 * DAY).toISOString() })),
        V.ui.inTenant() ? null : ask('the backup', load('backupStatus')), ask('notification channels', Promise.all([load('notificationChannels'), load('notificationRules')])), ask('discovery', V.discovery.summary()), ask('blackout periods', load('blackouts')),
        ...platform ? [ask('who is told about the installation', load('installationChannels')), ask('backup copies', load('installationBackup'))] : [],
      ]);
      const guide = manage && !certificates.length && !counts?.devices && !api.isSample() ? await ask('the setup guide', load('setupGuide')) : null;
      return { certificates: certificates.filter((c) => !c.archived), counts, incidents, count: waiting, systems: inventory?.systems, jobs: finished?.jobs, backup, notificationChannels: notify?.[0].channels, notificationRules: notify?.[1].rules,
        discovery, periods: blackouts?.blackouts, silent: silent.sort(), installation: platform ? { channels: serverChannels?.channels, backup: copies } : null, guide };
    },
    busy: (data) => data.certificates.some((c) => c.next.kind === 'running'),
    render(data) {
      const now = clock.now();
      const { certificates, counts, silent } = data, some = certificates.length > 0 || counts?.devices > 0;
      const rows = causeRows(data, now), open = rows.filter((r) => !r.hidden);
      const fresh = !rows.length && !some && !silent.length && !data.count;
      // The certificate and incident lists are separate reads. A missed deadline
      // can already be visible in Coming up before its incident appears.
      const overdue = !data.count && certificates.some((c) => c.next.kind === 'approve' && c.next.at && past(c.next.at, now));
      const main = mainOf(open);
      return html`<div class="overview">
        ${title('Overview', counts?.devices > 0 ? html`<a href="#certificates?list=all">${count(counts.total, 'certificate')} in all</a>` : fresh && 'No certificate is managed yet. Start with one system, and VERNIMP renews its certificate from then on.', may('manage') && some && linkButton('Add a certificate…', '#secure', main ? '' : 'primary'))}
        ${some && standing(data, now)}
        ${!fresh && needs(rows, now, main, answerOf(open, data, now, overdue), !data.count && !silent.length && !overdue)}${!some && begin(data.guide)}
        <div class="overview-low">${comingUp(data, now)}${some && doneLately(data.jobs, counts)}</div>
        ${footLine(data)}
      </div>`;
    },
  };
})();
