// Overview, alerts, and certificate facts shared with Reports.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, chip, when, ago, title, empty, panel, table, environment, date, dateTime, utcText, span, clock, may, roleReason, linkButton,
    certificateStatus, pausedNearExpiry } = V.ui;
  const { model, api } = V;
  const views = (V.views = V.views || {});
  const load = (name, params) => api.call(name, { params });
  const certificateLink = (id) => '#certificates/' + encodeURIComponent(id);
  const count = (n, singular, plural = singular + 's') => `${n} ${n === 1 ? singular : plural}`;
  const manualRollback = (d) => d.state === 'rolled_back' && V.causes.tone(d.failure, 'warning') === 'info';

  const approvalNeeded = (c) => !c.source && !c.paused && c.renewalSource !== 'manual' &&
    Boolean(c.approvalNeededBy && c.renewalStartsAt);
  function approvalText(c, now) {
    const gap = c.approvalGap === 'deliver' ? 'Renewal is covered. Automatic delivery still needs approval.' : 'The next renewal is not covered.';
    const deadline = Date.parse(c.approvalNeededBy) <= now ? 'The approval deadline was' : 'Review standing approval before';
    return `${gap} ${deadline} ${dateTime(c.approvalNeededBy)}.`;
  }
  const clockAlertHref = (caId) => `#alerts?ca=${encodeURIComponent(caId)}`;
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
  const INSTALLATION = 'installation:';
  const INSTALLATION_PAGES = { alerts: 'alerts', 'settings/tenants': 'tenants', 'settings/installation': 'installation alerts' };
  const installationPage = (a) => Object.hasOwn(INSTALLATION_PAGES, a.page) ? a.page : 'alerts';
  const installationMark = () => chip('neutral', 'Installation');
  /** What an alert about the installation says, without the general wording for its cause. */
  const installationText = (a) => html`${a.message && a.message !== a.cause?.summary && html`<p class="worklist-context">${a.message}</p>`}<p class="worklist-context"><strong>Next step.</strong> ${a.nextStep}</p>`;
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
    const marked = (shared.value?.alerts || []).map((a) => ({ ...a, installation: true, clearToken: a.clearToken && INSTALLATION + a.clearToken }));
    return { alerts: [...marked, ...(own.value?.alerts || [])], missing, error: own.reason };
  };
  const missingNote = (missing) => missing && html`<p class="notice" role="status">${missing === 'tenant'
    ? 'The alerts of this tenant could not be loaded. Only alerts about the installation are shown.'
    : 'The alerts about the installation could not be loaded. Only alerts of this tenant are shown.'}</p>`;

  const objectHref = (a) => {
    if (a.installation) return '#' + installationPage(a);
    const href = ({
      certificate: `#certificates/${a.objectId}`,
      consumer: `#consumers/${a.objectId}` + (a.cause?.evidence?.bindingId ? '?binding=' + encodeURIComponent(a.cause.evidence.bindingId) : ''),
      deployment: `#deployments/${a.objectId}`,
      job: `#jobs/${a.objectId}`,
      ca_profile: '#settings/ca',
      dns_profile: '#settings/dns',
      connection_profile: a.condition === 'connection_certificate_expiry' ? `#consumers/connections/${a.objectId}` : '#consumers/connections',
      notification_channel: `#settings/notifications/${a.objectId}`,
      worker_host: `#hosts/${a.objectId}`,
      agent_release: '#settings/updates',
      release: '#settings/updates',
      approval: a.certificateId ? `#certificates/${a.certificateId}` : '#approvals',
      acme_profile_account: `#settings/acme/${encodeURIComponent(a.objectId.split('/')[0])}`,
      scep_profile: `#settings/scep/${encodeURIComponent(a.objectId)}`,
      discovery_ct_watch: '#discovery/ct-watches',
      // The page of a tenant has only its LDAP directories, and these alerts are about Microsoft sign-in.
      sign_in: V.ui.inTenant() ? '#alerts' : '#settings/signin',
      system: a.objectId === 'est' ? '#settings/scep' : ['restored', 'backup_stale'].includes(a.condition) ? '#settings/backup' : /^update_/.test(a.condition) ? '#settings/updates' : '#alerts',
    })[a.objectType] || '#alerts';
    return V.ui.hrefOpen(href) ? href : '#alerts';
  };
  V.alertHref = objectHref;
  const OBJECT_WORDS = { certificate: 'certificate', consumer: 'consumer', ca_profile: 'CA profile', dns_profile: 'DNS provider', connection_profile: 'target connection', deployment: 'delivery', job: 'job', worker_host: 'host', agent_release: 'update settings', release: 'platform updates', sign_in: 'sign-in settings', acme_profile_account: 'ACME profile', scep_profile: 'enrollment profile' };
  /** Where the button of an alert leads, in words: the update alerts lead to the updates page, not to "it". */
  const objectWord = (a) => a.installation ? INSTALLATION_PAGES[installationPage(a)] :
    a.objectType === 'system' && ['backup_stale', 'restored'].includes(a.condition) ? 'backup' :
    a.objectType === 'system' && /^update_/.test(a.condition) ? 'updates' : a.objectType === 'approval' ? (a.certificateId ? 'certificate' : 'approvals') : OBJECT_WORDS[a.objectType] || 'it';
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
    if (a.certificateId) return a.certificateId;
    if (a.objectType === 'certificate') return a.objectId;
    const named = (String(a.message).match(/crt_[0-9a-f]+/g) || []).find((id) => certificates.some((c) => c.id === id && c.environment === 'production'));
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
    const label = certificate?.approvalGap === 'deliver' ? 'Review delivery approval…' : 'Approve unattended renewal…';
    return once || html`<button type="button" class="primary" data-action="standing-approval" data-id="${id}">${label}</button>`;
  }

  /** The screen-level explanation an alert earns: today, the one about another device at an address. */
  function alertExtra(a, { connectionProfiles = [], deployments = [], hosts = [], backup = null }) {
    if (a.condition === 'host_silent') {
      const h = hosts.find((h) => h.id === a.objectId);
      return html`<p>${h ? `${h.hostname}: ` : ''}${h?.last_seen ? html`last contact ${when(h.last_seen)}. ` : ''}Check that the agent is running and can reach the worker HTTPS address. Deliveries wait for the host to ask.</p>`;
    }
    if (a.condition === 'worker_lease_unknown') return html`<p>The host took a step but did not report the outcome. VERNIMP reads the result back before repeating a write.</p>`;
    if (a.condition === 'backup_stale' && backup?.lastBackup) return html`<p>Last verified backup: ${when(backup.lastBackup.createdAt)}.</p>`;
    if (String(a.condition).split(':')[0] !== 'device_identity' || a.objectType !== 'connection_profile') return '';
    const profile = connectionProfiles.find((p) => p.id === a.objectId);
    const endpoint = profile ? `${profile.host}:${profile.port}` : '';
    const stopped = deployments.find((d) => d.failure?.code === 'device_identity_changed' && d.failure.evidence?.endpoint === endpoint);
    // The server's note is already a fact of the cause above; it is repeated only where there is no cause.
    return V.causes.identityExplainer({ profile, endpoint, answered: stopped?.failure.evidence?.device || '', note: a.cause ? '' : a.message });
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

  function alertList(alerts, certificates = [], extras = {}) {
    const nameOf = namerOf(extras);
    const canManage = may('manage');
    const orders = latestOrders(extras.jobs);
    const uncovered = new Set(certificates.filter(approvalNeeded).map((c) => c.id));
    return html`<ul class="worklist">
      ${alerts.map((a) => {
        const open = a.state === 'open';
        const approval = approvalTarget(a, certificates);
        const target = standingTarget(approval, uncovered, orders);
        const order = a.objectType === 'certificate' && orders.get(a.objectId);
        const recovery = open && order && (approval || a.condition === 'issuance_failed') && model.issueRecovery(order);
        const extra = open ? alertExtra(a, extras) : '';
        const href = objectHref(a);
        const hrefLabel = `Open ${objectWord(a)}`;
        if (a.installation) return html`<li class="worklist-row" data-alert="${a.condition}" data-alert-object="${a.objectId}" data-alert-id="${a.id}" tabindex="-1">
            ${a.state === 'closed' ? chip('neutral', 'Closed') : a.severity === 'error' ? chip('error', 'Error') : chip('warning', 'Warning')}
            <div class="worklist-body">
              <div class="worklist-title">${a.title}: ${a.objectName || a.objectId} ${installationMark()}</div>
              <p class="worklist-context">${a.cause?.summary}</p>${open && installationText(a)}
            </div>
            <div class="worklist-wait">
              ${a.state === 'closed' ? html`Closed ${ago(a.closedAt)}` : html`Opened ${ago(a.openedAt)}`}
              ${a.occurrences > 1 && html`<br />Seen ${a.occurrences} times`}
            </div>
            <div class="worklist-buttons">${open && href !== '#alerts' && html`<a class="button" href="${href}">${hrefLabel}</a>`}</div>
          </li>`;
        return html`<li class="worklist-row" data-alert="${String(a.condition).split(':')[0]}" data-alert-object="${a.objectId}" data-alert-id="${a.id}" tabindex="-1">
            ${a.state === 'closed' ? chip('neutral', 'Closed') : a.severity === 'error' ? chip('error', 'Error') : chip('warning', 'Warning')}
            <div class="worklist-body">
              <div class="worklist-title">${a.title}: ${a.objectName || a.objectId}</div>
              ${V.causes.block(a.cause, {
                text: a.cause?.evidence?.detail === a.message ? '' : a.message,
                tone: a.severity === 'error' ? 'error' : 'warning', href, hrefLabel, nameOf,
                credentialHref: a.objectType === 'dns_profile' ? '#settings/dns' : '#consumers/connections',
                step: open && !approval && !extra && (!recovery || !!V.causes.profileStep(a.cause)), extra, key: a.id,
              })}
              ${recovery && html`<p>${model.issueGuidance[recovery]} <a href="#jobs/${order.id}">Open order</a></p>`}
            </div>
            <div class="worklist-wait">
              ${a.state === 'closed' ? html`Closed ${ago(a.closedAt)}` : html`Opened ${ago(a.openedAt)}`}
              ${a.occurrences > 1 && html`<br />Seen ${a.occurrences} times`}
            </div>
            <div class="worklist-buttons">
              ${canManage && retryJobForAlert(a, extras, orders)
                ? html`<button type="button" class="primary" data-action="approve-alert-job" data-id="${a.id}">Approve and retry…</button>`
                : canManage && target && approvalButton(target, certificates, orders, a.objectType === 'certificate' && a.objectId === target)}
              <a class="button" href="${href}">${hrefLabel}</a>
            </div>
          </li>`;
      })}
    </ul>`;
  }

  // ---- the work queue ---------------------------------------------------------------------------
  // Only an unknown-issuance warning on a CT watch can leave the personal queue.
  // A failed poll, a higher severity or a warning tied to a managed certificate must stay.
  const isCTWarning = (a) => a.state === 'open' && a.objectType === 'discovery_ct_watch' &&
    a.condition === 'discovery_ct_external_certificate' && a.severity === 'warning' && !a.certificateId &&
    (!a.cause?.severity || a.cause.severity === 'warning');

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

  /** What needs a person, most severe first, each with its cause and where to go. */
  function attentionItems({ certificates, deployments, consumers, approvals = [], backup, jobs = [] }, open, now, setupDone, orders, latest) {
    const items = [];
    const rank = { error: 0, warning: 1, info: 2 };
    const alerted = new Set();
    const extensionAlerts = new Set(open.filter(a => a.objectType === 'certificate' && a.condition === 'renewal_not_extended').map(a => a.objectId));
    const uncovered = new Set(certificates.filter(approvalNeeded).map((c) => c.id));
    const nameOfCertificate = (id) => certificates.find((c) => c.id === id)?.name || '';
    const notice = new Map();
    // One prompt per certificate that waits for an approval, however many alerts point at it.
    const prompted = new Set();
    for (const a of open) {
      if (a.installation) {
        items.push({ tone: a.severity === 'error' ? 'error' : 'warning', installation: true, title: `${a.title}: ${a.objectName || a.objectId}`,
          cause: a.cause?.summary, more: installationText(a), href: objectHref(a), label: `Open ${objectWord(a)}`, at: a.openedAt, atLabel: 'Opened',
          key: a.id, condition: a.condition, short: a.title });
        continue;
      }
      const retry = retryJobForAlert(a, { jobs, deployments }, orders);
      const approval = approvalTarget(a, certificates);
      const target = retry ? '' : standingTarget(approval, uncovered, orders);
      if (a.condition === 'approval_due' && !target) continue;
      alerted.add(a.objectType + a.objectId);
      if (target) {
        if (uncovered.has(target)) {
          const previous = notice.get(target);
          if (!previous || rank[a.severity] < rank[previous.severity]) notice.set(target, a);
          continue;
        }
        if (prompted.has(target)) continue;
        prompted.add(target);
      }
      // The address that answers as another device is explained on the Alerts screen, where the ways out are.
      const condition = String(a.condition).split(':')[0];
      const identity = condition === 'device_identity';
      const caClock = a.condition === 'clock_offset' && a.objectType === 'ca_profile';
      const certificateId = alertCertificate(a, certificates, deployments);
      const ctWarning = isCTWarning(a);
      // A consumer alert about one certificate names both, like a stopped delivery does.
      const pair = a.objectType === 'consumer' && nameOfCertificate(certificateId);
      const subject = pair ? `${pair} on ${a.objectName || a.objectId}` : a.objectName || (ctWarning && a.cause?.evidence?.domain);
      const heading = a.condition === 'backup_stale' ? 'Backup needed' : `${a.title}${subject ? ': ' + subject : ''}`;
      const backupAt = a.condition === 'backup_stale' && backup?.lastBackup?.createdAt;
      items.push({ tone: a.severity === 'error' ? 'error' : a.severity === 'info' ? 'info' : 'warning', title: heading, why: a.cause,
        cause: backupAt ? `Last verified backup: ${date(backupAt)}. ${a.message}` : a.message,
        href: ctWarning ? `#discovery/ct-watches/${encodeURIComponent(a.objectId)}?class=unknown` : caClock ? clockAlertHref(a.objectId) : identity ? '#alerts' : objectHref(a),
        label: ctWarning ? 'View issuances' : caClock ? 'Open CA profile alert' : identity ? 'Open alerts' : `Open ${objectWord(a)}`,
        hiddenCT: ctWarning && isClearedByMe(a),
        hideRevision: ctWarning && canClear() && clearTokens([a])[0],
        at: a.openedAt, atLabel: 'Opened',
        approve: target, retry, key: a.id, condition, short: a.title, certificateId,
        caProfileId: a.objectType === 'ca_profile' ? a.objectId : '', dnsProfileId: a.objectType === 'dns_profile' ? a.objectId : '',
        everyCertificate: a.condition === 'restored' });
    }
    const deliveryWork = new Set();
    // A consumer can host several certificates. Only its corresponding
    // delivery failure replaces the work item for a stopped delivery.
    const deliveryAlerts = new Set(open.filter(a => a.objectType === 'consumer' && a.condition?.startsWith('deploy_failed:'))
      .map(a => a.objectId + '/' + a.condition.slice('deploy_failed:'.length)));
    const liveAlerts = new Map(open.filter(a => a.objectType === 'consumer' && a.condition?.startsWith('not_serving:'))
      .map(a => [a.objectId + '/' + a.condition.slice('not_serving:'.length), a]));
    const endpointAlerts = new Set([...liveAlerts.values()].filter(a => a.cause?.evidence?.bindingId).map(a => a.condition.slice('not_serving:'.length)));
    for (const d of latest) {
      if (!model.isParked(d) && (d.state !== 'rolled_back' || manualRollback(d))) continue;
      deliveryWork.add(d.certificateId);
      const key = d.consumerId + '/' + d.certificateId;
      if (deliveryAlerts.has(key) || alerted.has('deployment' + d.id)) continue;
      // The same live check can also stop a delivery. An earlier check
      // with a different cause must not hide a new failure on this pair.
      const live = liveAlerts.get(key);
      if (live && ((d.error && d.error === live.message) ||
        (d.failure?.code && d.failure.code === live.cause?.code && d.failure.evidence?.bindingId &&
          d.failure.evidence.bindingId === live.cause.evidence?.bindingId))) continue;
      const tone = V.causes.tone(d.failure, model.isParked(d) ? 'error' : 'warning');
      const rolledBack = d.state === 'rolled_back';
      items.push({
        tone,
        title: `${rolledBack ? 'Rolled back' : 'Delivery stopped'}: ${d.certificateName} on ${d.consumerName}`,
        why: d.failure,
        key: d.id,
        cause: d.error || d.cause || 'No cause was recorded.',
        href: `#deployments/${d.id}`,
        label: 'Open delivery',
        at: d.updatedAt, atLabel: rolledBack ? 'Rolled back' : 'Stopped',
        short: rolledBack ? 'Rolled back' : 'Delivery stopped', certificateId: d.certificateId,
      });
    }
    for (const c of certificates) {
      const action = { href: certificateLink(c.id), label: 'Open certificate', certificateId: c.id };
      const grant = V.approvals.standingOf(approvals, c.id)[0];
      const ending = grant?.expiresAt && V.approvals.soon(grant) ? grant : null;
      const expiryNote = ending ? `The current standing approval expires on ${dateTime(ending.expiresAt)}. Replace it before expiry.` : '';
      if (c.failedBindings > 0 && !deliveryWork.has(c.id) && !(c.failedBindings === 1 && endpointAlerts.has(c.id))) {
        items.push({ ...action, tone: 'error', title: `${c.name}: ${count(c.failedBindings, 'binding')} failed`,
          cause: 'Review the certificate’s delivery and probe results.', short: `${count(c.failedBindings, 'binding')} failed` });
      }
      // The server's state can lag the clock by a sweep; a passed expiry date is expired either way.
      if ((c.state === 'expired' || (c.state !== 'revoked' && Date.parse(c.notAfter) <= now)) && !open.some((a) => a.objectId === c.id && a.condition === 'expired')) {
        items.push({ ...action, tone: 'error', title: `${c.name} expired`, cause: `Expired on ${date(c.notAfter)}. Check the certificate and its consumer bindings.`,
          at: c.notAfter, atLabel: 'Expired', overdue: true, short: 'Expired' });
      }
      if (c.state === 'revoked' && !open.some((a) => a.objectType === 'certificate' && a.objectId === c.id && a.condition === 'revoked')) {
        items.push({ ...action, tone: 'error', title: `${c.name} revoked`, cause: 'Issue a replacement and deliver it to the bindings that use this certificate.', short: 'Revoked' });
      }
      if (pausedNearExpiry(c, now)) {
        items.push({ ...action, tone: 'warning', title: `${c.name}: expiry while paused`,
          cause: `Expires on ${dateTime(c.notAfter)}. Review whether to resume renewal.`, at: c.notAfter, atLabel: 'Expires', short: 'Expires while paused' });
      }
      const admitted = V.approvals.admittedRenewal(c, orders.get(c.id), approvals) ||
        V.approvals.awaitingRenewal(c, orders.get(c.id), approvals);
      if (uncovered.has(c.id) && !(admitted && c.totalBindings === 0)) {
        const alert = notice.get(c.id);
        const overdue = Date.parse(c.approvalNeededBy) <= now;
        const delivery = admitted || c.approvalGap === 'deliver';
        // The title says what is missing, never that the renewal is merely scheduled.
        const what = delivery ? 'delivery approval' : 'renewal approval';
        items.push({ ...action, tone: overdue && alert?.severity !== 'error' ? 'warning' : alert?.severity || 'info', condition: alert?.condition || 'approval-next-step',
          title: `${c.name}: ${what} ${overdue ? 'overdue' : 'needed'}`,
          cause: `${admitted ? 'This renewal is approved once. Review delivery approval for the configured bindings.' : approvalText(c, now)}${expiryNote ? ' ' + expiryNote : ''}`,
          approve: c.id, standingOnly: admitted, at: c.approvalNeededBy, atLabel: 'Deadline', overdue,
          short: `${what[0].toUpperCase() + what.slice(1)} ${overdue ? 'overdue' : 'needed'}`, key: 'approval-' + c.id });
      } else if (ending && !prompted.has(c.id)) {
        items.push({ ...action, tone: 'warning', condition: 'standing-ending', title: `${c.name}: standing approval expires soon`, cause: expiryNote,
          review: c.id, at: ending.expiresAt, atLabel: 'Expires', short: 'Standing approval expires soon', key: 'standing-' + c.id });
      }
      const job = orders.get(c.id);
      const manual = c.renewalSource === 'manual';
      const stopped = !manual && model.isParked(job);
      if (!c.source && (stopped || (!c.paused && c.state === 'renewal_due')) && !uncovered.has(c.id) && !prompted.has(c.id) &&
          !alerted.has('certificate' + c.id) && !['clock_offset', 'renewal_too_soon', 'renewal_not_extended'].includes(c.renewalProblem)) {
        if (manual || !['queued', 'running'].includes(job?.state)) {
          const profileStep = stopped && V.causes.profileStep(job.cause);
          const guidance = stopped && model.issueGuidance[model.issueRecovery(job)];
          items.push({ ...action, tone: stopped || manual ? 'warning' : 'info', condition: stopped ? 'order-stopped' : 'renewal-due',
            profileStep,
            title: `${c.name}: ${manual ? 'manual renewal due' : stopped ? 'order needs attention' : 'renewal due'}`,
            cause: manual ? 'Review the CSR and arrange signing and upload with your CA.'
              : profileStep ? [V.causes.sentence(job.cause), guidance].filter(Boolean).join(' ')
              : stopped ? guidance || V.causes.sentence(job.cause, job.error) || 'Review the latest order before retrying.'
              : 'Check the renewal schedule and latest order on the certificate.',
            at: stopped ? job.updatedAt || job.createdAt : c.renewalStartsAt, atLabel: stopped ? 'Stopped' : 'Window opened',
            short: manual ? 'Manual renewal due' : stopped ? 'Order stopped' : 'Renewal due' });
        }
      }
      if (!c.paused && c.renewalProblem === 'clock_offset' &&
          !open.some((a) => a.objectType === 'ca_profile' && a.objectId === c.caProfileId && a.condition === 'clock_offset')) {
        items.push({ tone: 'warning', title: `${c.name}: unattended renewal paused`, certificateId: c.id, short: 'Check CA clock',
          cause: 'Review the certificate authority’s clock alert.', href: clockAlertHref(c.caProfileId), label: 'Open CA profile alert' });
      }
      if (!c.paused && c.renewalProblem === 'renewal_not_extended' && !extensionAlerts.has(c.id)) {
        items.push({ ...action, tone: 'warning', title: `${c.name} · Renewal on hold`, short: 'Renewal on hold',
          cause: 'The expiry date did not advance. An administrator needs to review the CA subscription and profile.' });
      }
      if (!c.paused && c.renewalProblem === 'renewal_too_soon' && !alerted.has('certificate' + c.id)) {
        items.push({ ...action, tone: 'warning', title: `${c.name}: review renewal`, short: 'Review early renewal',
          cause: 'The certificate authority requested another early renewal.' });
      }
      // A current certificate that renews by itself but has no renewal date would expire unnoticed.
      if (!c.source && !c.paused && !manual && c.currentVersion > 0 && c.renewalSource !== 'held' && !c.renewalProblem &&
          !['expired', 'revoked'].includes(c.state) && !Number.isFinite(Date.parse(c.renewalStartsAt)) && !alerted.has('certificate' + c.id)) {
        items.push({ ...action, tone: 'warning', title: `${c.name}: no renewal scheduled`, short: 'No renewal scheduled',
          cause: 'The server has no renewal date for this certificate. Check its CA profile and renewal settings.' });
      }
    }
    for (const c of consumers.filter((x) => x.attention))
      if (!alerted.has('consumer' + c.id)) items.push({ tone: V.causes.tone(c.attentionCause, 'warning'), title: `${c.name} needs attention`, why: c.attentionCause, key: c.id, cause: c.attention, href: `#consumers/${c.id}`, label: 'Open consumer', short: 'Consumer needs attention' });
    if (setupDone)
      for (const c of certificates)
        if (c.currentVersion > 0 && c.totalBindings > 0 && !c.verifiedBindings && !c.unprobedBindings &&
            !deployments.some((d) => d.certificateId === c.id))
          items.push({ tone: 'info', title: `${c.name} has no deliveries`, cause: 'Check the configured bindings and start a delivery.', href: certificateLink(c.id), label: 'Open certificate', certificateId: c.id, short: 'Not delivered yet' });
    // Most severe first; within a tone, what a person can approve now, then the earliest date.
    const time = (i) => Date.parse(i.at) || Infinity;
    return items.sort((a, b) => rank[a.tone] - rank[b.tone] || Number(Boolean(b.approve)) - Number(Boolean(a.approve)) || time(a) - time(b));
  }
  const TONE_RANK = { error: 0, warning: 1, info: 2 };
  /** The work items that hold up one certificate: its own, and those of its CA profile, its DNS profiles or a restore. */
  const itemsOf = (c, items) => items.filter((i) => i.certificateId === c.id || i.everyCertificate ||
    (i.caProfileId && i.caProfileId === c.caProfileId) || (i.dnsProfileId && c.dnsProfiles?.some((p) => p.id === i.dnsProfileId)));

  const TONE_CHIP = { error: ['error', 'Error'], warning: ['warning', 'Warning'], info: ['info', 'Next step'] };
  const toneChip = (i) => (i.why && i.tone === 'info' ? ['info', 'Note'] : TONE_CHIP[i.tone]);
  const setupLabels = {
    certificate: 'Add a certificate',
    consumer: 'Add a consumer and bind the certificate',
    deliver: 'Check the delivery',
  };
  const setupLabel = (step) => setupLabels[step.key] || step.label;
  const setupLists = { ca: '#settings/ca', dns: '#settings/dns', connection: '#consumers/connections',
    certificate: '#certificates', consumer: '#consumers' };
  const setupAccess = (step) => ['issue', 'deliver'].includes(step.key) ? 'deploy' : 'manage';
  function setupAction(step) {
    const named = (label) => html`${label}<span class="visually-hidden"> · ${setupLabel(step)}</span>`;
    if (step.done) return linkButton(named('Review'), setupLists[step.key] || step.href);
    if (step.needs) return html`<span class="muted setup-wait">Waiting</span>`;
    const level = setupAccess(step);
    if (!may(level)) return html`<span class="muted setup-wait">${level === 'manage' ? 'Administrator required' : 'Operator required'}</span>`;
    return linkButton(named(step.state === 'next' ? 'Start' : 'Open'), step.href);
  }

  function setupPanel(setup, guide) {
    return panel(
      'First certificate and delivery',
      html`<ol class="overview-setup">
          ${setup.steps.map(
            (s, i) =>
              html`<li class="setup-step is-${s.state}" ${s.state === 'next' && html`aria-current="step"`}>
                <span class="setup-mark" aria-hidden="true">${s.state === 'done' ? '✓' : i + 1}</span>
                <div class="setup-copy">
                  <strong>${setupLabel(s)}</strong>
                  <span class="setup-state">${s.state === 'done' ? 'Done' : s.state === 'next' ? 'Next' : 'To do'}</span>
                  ${!s.done && html`<p class="muted">${s.needs || s.note}</p>`}
                </div>
                ${setupAction(s)}
              </li>`,
          )}
        </ol>`,
      { id: 'setup-heading', actions: may('manage') && guide?.finished === false && guide.fresh !== false &&
        html`<a class="button" href="#settings/setup" data-continue-setup>Open setup guide</a>` },
    );
  }

  const notificationPrompt = () => { try { return localStorage.getItem('vernimp-notification-setup') !== 'later'; } catch { return !V.notifyLater; } };
  V.actions.register('skip-notifications', () => {
    V.notifyLater = true;
    try { localStorage.setItem('vernimp-notification-setup', 'later'); } catch { /* no storage */ }
    V.app.reload();
  });

  // ---- dates ---------------------------------------------------------------------------------------
  /** "in 12 days" or "3 days ago", counted from the page's clock. */
  const relative = (iso, now) => {
    const left = Date.parse(iso) - now;
    return left >= 0 ? `in ${span(left)}` : `${span(left)} ago`;
  };
  /**
   * A labelled relative date with the exact local time under it and the UTC time on hover, so a person
   * reads "Expires in 12 days" first and can still quote the exact moment. Overdue dates say so in words.
   */
  const dated = (label, iso, now, { overdue = false, soon = false, inline = false } = {}) =>
    html`<span class="overview-date${overdue ? ' is-overdue' : soon ? ' is-soon' : ''}">${label && label + ' '}<time datetime="${iso}" title="${utcText(iso)}" aria-label="${relative(iso, now)}, ${utcText(iso)}">${relative(iso, now)}</time>${
      inline ? html` <span class="overview-date-exact">(${dateTime(iso)})</span>` : html`<small>${dateTime(iso)}</small>`}</span>`;

  function expiresCell(c, now) {
    if (!c.notAfter) return html`<span class="muted">Not issued</span>`;
    const left = Date.parse(c.notAfter) - now;
    if (left <= 0 || c.state === 'expired') return dated('Expired', c.notAfter, now, { overdue: true });
    return dated('Expires', c.notAfter, now, { soon: c.state === 'renewal_due' && !c.source });
  }
  function renewalCell(c, now) {
    if (c.source) return html`<span class="muted">By its client</span>`;
    if (c.paused) return 'Paused';
    if (c.renewalSource === 'held') return 'On hold';
    if (!c.renewalStartsAt) return html`<span class="muted">Not scheduled</span>`;
    const manual = c.renewalSource === 'manual';
    const started = Date.parse(c.renewalStartsAt) <= now;
    if (manual && started && c.state === 'renewal_due') return dated('Upload due since', c.renewalStartsAt, now);
    return dated(started ? 'Window opened' : manual ? 'CSR prepared' : 'Starts', c.renewalStartsAt, now);
  }

  /** The status of one certificate in the inventory: its worst work item, or its own state when nothing waits. */
  function statusCell(c, own, { jobsUnavailable, orders }) {
    if (own.length) {
      const worst = own[0];
      const more = own.length - 1;
      const label = worst.short || worst.title;
      return html`<a class="overview-status is-${worst.tone}" href="${worst.href}" aria-label="${label} for ${c.name}">${chip(worst.tone, label)}</a>${more > 0 && html`<small>and ${count(more, 'other item')}</small>`}`;
    }
    const job = orders.get(c.id);
    const notes = [
      ['queued', 'running'].includes(job?.state) && 'Order in progress',
      c.renewalSource === 'manual' && !c.source && 'Manual signing',
      c.acmePreauthorizedOnly && 'Relies on existing CA validation',
      jobsUnavailable && !c.source && 'Order status unavailable',
    ].filter(Boolean);
    return html`${certificateStatus(c)}${notes.length > 0 && html`<small>${notes.join(' · ')}</small>`}`;
  }

  /** Renews unattended with nothing in the way: automatic, current, scheduled and covered by approval. */
  const unattended = (c, own) => !own.length && !c.source && !c.paused && c.renewalSource !== 'manual' && c.renewalSource !== 'held' &&
    c.currentVersion > 0 && Number.isFinite(Date.parse(c.renewalStartsAt)) && !approvalNeeded(c) && !['expired', 'revoked'].includes(c.state);

  function certificateList(rows, now, context) {
    if (!rows.length) return empty('No certificates configured', 'Add a certificate to track its renewal dates and bindings.',
      may('manage') && linkButton('Add certificate', '#certificates/new'));
    const limit = 10;
    const manage = V.certificateActions?.managesInventory();
    return html`${table(['Certificate', 'Expires', 'Renewal', 'Delivery', 'Status', ...(manage ? [V.ui.fit('Actions')] : [])], rows.slice(0, limit).map(({ c, own }) => [
        html`<a class="break" href="${certificateLink(c.id)}"><strong>${c.name}</strong></a><small class="break">${environment(c.environment)} ${c.caProfile}</small>`,
        expiresCell(c, now),
        renewalCell(c, now),
        html`${bindingStatus(c)}${c.pausedBindings > 0 && html`<small>${count(c.pausedBindings, 'paused binding')}</small>`}`,
        statusCell(c, own, context),
        ...(manage ? [V.certificateActions.certificateRowActions(c)] : []),
      ]), 'Certificates: those with open work first, then by soonest expiry')}
      ${rows.length > limit && html`<p class="muted panel-note">Showing ${limit} of ${count(rows.length, 'certificate')}. <a href="#certificates">View all certificates</a></p>`}`;
  }

  function discoveryResults(summary) {
    const findings = Object.entries(summary.byFinding);
    return panel('Discovery results', html`<p>${count(summary.total, 'result')} outside the managed certificate inventory.</p>
      ${findings.length > 0 && html`<ul class="plain overview-discovery-findings">${findings.map(([finding, total]) => {
        const label = V.causes.CODES[finding]?.short || 'Certificate finding';
        const query = new URLSearchParams({ match: 'outside', finding });
        return html`<li><a href="#discovery?${query}">${label[0].toUpperCase() + label.slice(1)}</a> · ${count(total, 'result')}</li>`;
      })}</ul>`}
      <div class="actions">${linkButton('Open discovery', '#discovery?match=outside')}</div>`, { actions: chip('info', count(summary.total, 'result')) });
  }

  /** Backup and notifications share one shape: what it is, a status chip in words, one sentence, where to go. */
  const serviceCard = (heading, [tone, state], text, actions) =>
    panel(heading, html`<p>${text}</p>${actions && html`<div class="actions">${actions}</div>`}`, { actions: chip(tone, state) });

  function backupCard(backup, open, now) {
    const last = backup?.lastBackup;
    const stale = open.some((a) => a.condition === 'backup_stale');
    const link = linkButton('Open backup', '#settings/backup');
    if (!backup) return serviceCard('Backup', ['neutral', 'Unavailable'], 'Backup status unavailable.', link);
    if (backup.manualBackup?.lastResult?.outcome === 'unconfirmed') {
      return serviceCard('Backup', ['warning', stale ? 'Overdue' : 'Unconfirmed'], 'The last manual backup is unconfirmed. Check the archive and audit history.', link);
    }
    if (!last) return serviceCard('Backup', ['warning', 'No backup'], 'No verified backup recorded.', link);
    const verified = last.authenticated;
    return serviceCard('Backup', stale ? ['warning', 'Overdue'] : verified ? ['success', 'Verified'] : ['warning', 'Unverified'],
      html`${verified ? 'Last verified backup' : 'Last recorded backup'} ${dated('', last.createdAt, now)}`, link);
  }

  function notificationsCard(channels, open) {
    const manage = may('manage');
    const link = (label) => linkButton(label, '#settings/notifications');
    if (!Array.isArray(channels)) return manage && serviceCard('Notifications', ['neutral', 'Unavailable'], 'Notification channels could not be read.', link('Open notifications'));
    if (!channels.length) {
      const prompt = manage && notificationPrompt();
      return serviceCard('Notifications', [prompt ? 'warning' : 'neutral', 'No channel'],
        'Alerts appear only in this console. Add a channel so renewal and delivery failures reach someone.',
        manage && html`${link('Add notification channel')}${prompt && html`<button type="button" data-action="skip-notifications">Dismiss reminder</button>`}`);
    }
    const failing = new Set(open.filter((a) => a.objectType === 'notification_channel').map((a) => a.objectId));
    const broken = channels.filter((ch) => failing.has(ch.id) || ch.private_addresses_unusable).length;
    if (broken) return serviceCard('Notifications', ['warning', 'Check channel'],
      `${broken} of ${count(channels.length, 'channel')} cannot deliver alerts.`, link('Open notifications'));
    return serviceCard('Notifications', ['success', 'Active'], `Alerts go to ${count(channels.length, 'channel')}.`, link('Open notifications'));
  }

  /** The installation as a whole: whether anyone hears of its alerts, and its last backup copy. */
  function installationCard({ channels, backup }, open) {
    const link = (label) => linkButton(label, '#settings/installation');
    if (!Array.isArray(channels) || !backup) return serviceCard('Installation', ['neutral', 'Unavailable'], 'The settings for installation alerts could not be read.', link('Open installation alerts'));
    const copy = V.installation.copyText(backup);
    if (!channels.length) return serviceCard('Installation', ['warning', 'No channel'],
      html`Alerts about the server appear only in this console. Add a channel so that they reach someone. ${copy}`, link('Add a channel for installation alerts'));
    const failing = new Set(open.filter((a) => a.objectType === 'notification_channel').map((a) => a.objectId));
    const broken = channels.filter((ch) => failing.has(ch.id) || ch.private_addresses_unusable).length;
    const stale = open.some((a) => a.condition === 'backup_stale');
    return serviceCard('Installation', broken ? ['warning', 'Check channel'] : stale ? ['warning', 'Backup needed'] : ['success', 'Active'],
      html`${broken ? `${broken} of ${count(channels.length, 'channel')} cannot deliver alerts about the server.` : `Alerts about the server go to ${count(channels.length, 'channel')}.`} ${copy}`,
      link('Open installation alerts'));
  }

  /**
   * The top of the page: are the certificates ready to renew unattended, and how many items need a
   * person. The number is the length of the work list below, never a separate rule.
   */
  function readinessSummary({ setup, activeOrder, items, hiddenCT, rows, now, jobsUnavailable }) {
    const tally = (tone) => items.filter((i) => i.tone === tone).length;
    const [errors, warnings, info] = ['error', 'warning', 'info'].map(tally);
    const readyRows = jobsUnavailable ? [] : rows.filter((r) => unattended(r.c, r.own));
    const ready = readyRows.length;
    const blocked = rows.filter((r) => r.own.length).length;
    const quiet = rows.filter((r) => !r.own.length).map((r) => r.c);
    const groups = [
      [quiet.filter((c) => c.paused && !c.source).length, 'paused'],
      [quiet.filter((c) => c.renewalSource === 'manual' && !c.paused && !c.source).length, 'with manual signing'],
      [quiet.filter((c) => c.source).length, 'renewed by their client'],
      [quiet.filter((c) => !c.source && !c.paused && c.renewalSource === 'held').length, 'on hold'],
      [quiet.filter((c) => !c.source && !c.paused && !c.currentVersion && !['manual', 'held'].includes(c.renewalSource)).length, 'not issued yet'],
      [quiet.filter((c) => c.currentVersion > 0 && c.renewalSource !== 'held' && approvalNeeded(c)).length, 'approved once'],
    ];
    const unknown = quiet.length - ready - groups.reduce((sum, [n]) => sum + n, 0);
    if (unknown) groups.push([unknown, 'awaiting verification']);
    const others = groups.filter(([n]) => n).map(([n, words]) => `${n} ${words}`);
    // Only a certificate with nothing in its way is named as the next unattended renewal.
    const nextRenewal = readyRows.filter((r) => Date.parse(r.c.renewalStartsAt) > now).map((r) => r.c)
      .sort((a, b) => Date.parse(a.renewalStartsAt) - Date.parse(b.renewalStartsAt))[0];
    const hiddenNote = hiddenCT > 0 && html`<p>${count(hiddenCT, 'CT warning')} you hid ${hiddenCT === 1 ? 'is' : 'are'} still open. <a href="#alerts?group=cleared">View cleared alerts</a></p>`;
    const readiness = rows.length > 0 && html`<p><strong>Renewal readiness:</strong> ${ready} of ${count(rows.length, 'certificate')} ready for unattended renewal${
      blocked ? ` · ${blocked} ${blocked === 1 ? 'needs' : 'need'} action` : ''}${others.length ? ` · ${others.join(' · ')}` : ''}.${
      jobsUnavailable ? ' Order status is unavailable, so a stopped order may be missing here.' : ''}</p>
      ${nextRenewal && html`<p>Next unattended renewal: <a href="${certificateLink(nextRenewal.id)}">${nextRenewal.name}</a>, ${dated('', nextRenewal.renewalStartsAt, now, { inline: true })}</p>`}`;
    if (setup && !activeOrder && !items.length) return html`<section class="overview-readiness status-banner is-setup" aria-labelledby="status-heading">
      <div class="overview-readiness-copy"><h2 id="status-heading">Prepare your first delivery</h2>
        <p>${setup.doneCount} of ${setup.steps.length} steps complete. <strong>${setupLabel(setup.next)}.</strong></p>${readiness}${hiddenNote}</div>
      ${setup.next.needs ? html`<span class="muted">${setup.next.needs}</span>`
        : may(setupAccess(setup.next)) ? linkButton(setupLabel(setup.next), setup.next.href, 'primary')
        : html`<span class="muted">${roleReason(setupAccess(setup.next))}</span>`}
    </section>`;
    const state = errors ? 'is-problem' : warnings || jobsUnavailable ? 'is-warning' : hiddenCT ? '' : 'is-fine';
    const heading = items.length ? `${count(items.length, 'item')} ${items.length === 1 ? 'needs' : 'need'} attention`
      : jobsUnavailable ? 'Order status unavailable' : activeOrder ? 'Certificate order in progress' : hiddenCT ? 'No other work items' : 'No open work items';
    const action = activeOrder ? linkButton('Open job', `#jobs/${activeOrder.id}`) : !items.length && linkButton('Open reports', '#reports');
    // Without work items this is the page's status banner; with them the list below carries the status.
    return html`<section class="overview-readiness ${items.length ? '' : 'status-banner'} ${state}" aria-labelledby="status-heading">
      <div class="overview-readiness-copy">
        <h2 id="status-heading">${heading}</h2>
        ${items.length > 0 && html`<p class="overview-readiness-tally">${[
          errors && chip('error', count(errors, 'error')), warnings && chip('warning', count(warnings, 'warning')),
          info && chip('info', count(info, 'next step'))].filter(Boolean)}</p>`}
        ${readiness}
        ${hiddenNote}
        ${activeOrder && !items.length ? html`<p>${activeOrder.nextRunAt ? html`Next attempt ${when(activeOrder.nextRunAt)}.` : 'This page updates by itself.'}</p>`
          : activeOrder && html`<p>A certificate order is in progress.</p>`}
      </div>
      ${action}
    </section>`;
  }

  const activeOrderOf = ({ jobs }) => jobs?.find((j) => j.kind === 'issue' && j.subjectType === 'certificate' && ['queued', 'running'].includes(j.state));

  /**
   * The cause of one work item. The row says what happened in one sentence and keeps the evidence
   * (fingerprints, endpoints, codes) one click away at every width, so the service, the problem and the
   * button come first.
   */
  function attentionCause(i, nameOf) {
    const ctx = { text: i.why?.evidence?.detail === i.cause ? '' : i.cause, tone: i.tone, step: false, key: i.key, nameOf };
    const box = V.causes.block(i.why, ctx);
    if (!i.why || !V.causes.facts(i.why, ctx).length) return box;
    const said = V.causes.sentence(i.why, i.cause) || i.cause;
    return html`${said && html`<p class="worklist-context">${said}</p>`}
      <details class="worklist-evidence" data-detail="attention-${i.key}"><summary>Technical details</summary>${box}</details>`;
  }

  /** The action a person with this role can take on the item now, and the direct link to its object. */
  function itemButtons(i, certificates, orders, canManage) {
    const act = i.retry && canManage ? html`<button type="button" class="primary" data-action="approve-alert-job" data-id="${i.key}">Approve and retry…</button>`
      : i.approve && canManage ? approvalButton(i.approve, certificates, orders, !i.standingOnly)
      : i.review && canManage ? html`<button type="button" class="primary" data-action="standing-approval" data-id="${i.review}">Review standing approval…</button>`
      : '';
    const profile = i.profileStep || V.causes.profileStep(i.why);
    const repair = profile?.href && html`<a class="button" href="${profile.href}">${profile.label}</a>`;
    const listOnly = repair && ['#settings/dns', '#settings/ca'].includes(i.href);
    return html`${act}${repair}${!listOnly && (act || repair ? html`<a class="overview-link" href="${i.href}">${i.label}</a>` : html`<a class="button" href="${i.href}">${i.label}</a>`)}
      ${i.hideRevision && html`<button type="button" data-clear-alerts data-action="hide-ct-warning" data-id="${i.key}" data-revision="${i.hideRevision}"
        aria-label="Hide for me: ${i.title}" aria-describedby="ct-hide-note-${i.key}"
        aria-disabled="${String(!!clearing)}" aria-busy="${String(clearBusy(i.hideRevision))}">${clearLabel(i.hideRevision)}</button>`}`;
  }

  views.overview = {
    holdRefresh: V.ui.rowMenuOpen,
    section: 'overview',
    title: 'Overview',
    async load() {
      const names = ['reportCertificates', 'consumers', 'deployments', 'caProfiles', 'dnsProfiles', 'connectionProfiles'];
      const data = Object.assign({}, ...await Promise.all([V.readAlerts(), ...names.map((n) => load(n))]));
      if (data.missing === 'tenant') throw data.error;
      const discovery = V.discovery.summary().catch(() => null);
      // The approvals decide what will stop by itself; the overview is still useful without them.
      const checkJobs = data.certificates.some((c) => !c.source && c.renewalSource !== 'manual') ||
        data.alerts.some((a) => a.state === 'open' && a.condition === 'approval_missing');
      const [backup, notify, { approvals }, { hosts }, guide, { jobs, jobsUnavailable }] = await Promise.all([
        V.ui.inTenant() ? null : load('backupStatus').catch(() => null), load('notificationChannels').catch(() => null), load('approvals').catch(() => ({ approvals: [] })),
        load('hosts').catch(() => ({ hosts: [] })),
        !api.isSample() && may('manage') ? load('setupGuide').catch(() => null) : null,
        checkJobs ? load('jobs').catch(() => ({ jobs: [], jobsUnavailable: true })) : { jobs: [] },
      ]);
      const installation = V.ui.canManageTenants?.() ? await V.installation.summary() : null;
      return { ...data, installation, backup, notificationChannels: notify?.channels, approvals, hosts: hosts || [], jobs, jobsUnavailable, guide, discovery: await discovery };
    },
    busy: (data) => data.deployments.some((d) => model.isActive(d)) || !!activeOrderOf(data),
    render(data) {
      const { certificates, alerts } = data;
      const latest = model.latestDeliveries(data.deployments, certificates);
      const progress = model.setupSteps(data, latest);
      const setup = progress.done || progress.established ? null : progress;
      const now = clock.now();
      // The alert figure and operational status always use the full set.
      const open = alerts.filter((a) => a.state === 'open');
      const clearedCount = open.filter(isClearedByMe).length;
      const orders = latestOrders(data.jobs);
      const allItems = attentionItems(data, open, now, !setup, orders, latest);
      const items = allItems.filter((i) => !i.hiddenCT);
      const hiddenCT = allItems.length - items.length;
      const nameOf = namerOf(data);
      const canManage = may('manage');
      const byExpiry = [...certificates].sort((a, b) => (Date.parse(a.notAfter) || Infinity) - (Date.parse(b.notAfter) || Infinity) || a.name.localeCompare(b.name));
      // The inventory reads its status from the same work items, worst first.
      const rows = byExpiry.map((c) => ({ c, own: itemsOf(c, allItems) }))
        .sort((a, b) => (a.own.length ? TONE_RANK[a.own[0].tone] : 3) - (b.own.length ? TONE_RANK[b.own[0].tone] : 3));
      const next = byExpiry.find((c) => Date.parse(c.notAfter) > now);
      const past = byExpiry.find((c) => c.state === 'expired' || Date.parse(c.notAfter) <= now);
      const focus = next || past;
      const expiry = next ? span(Date.parse(next.notAfter) - now) : past ? 'Expired' : 'No expiry date';
      const bindings = bindingTotal(certificates);
      const expired = byExpiry.filter((c) => c.state === 'expired').length;
      const due = byExpiry.filter((c) => c.state === 'renewal_due' && c.renewalSource !== 'manual').length;
      const upload = byExpiry.filter((c) => c.state === 'renewal_due' && c.renewalSource === 'manual').length;
      const inventoryNote = [due && `${due} due for renewal`, upload && `${upload} due for upload`, expired && `${expired} expired`].filter(Boolean).join(' · ');
      const setupBanner = !items.length && setup && !activeOrderOf(data);
      const actions = canManage && certificates.length > 0 && linkButton('New certificate', '#certificates/new', setupBanner ? '' : 'primary');

      const errors = open.filter((a) => a.severity === 'error').length;
      const shared = open.filter((a) => a.installation).length;
      // A figure that needs action is marked on its tile; its number takes the warning colour.
      const figure = (href, label, value, note, extra = '') =>
        html`<a class="console-figure ${extra}" href="${href}">
          <span class="console-figure-label">${label}</span>
          <strong class="console-figure-value">${value}</strong>
          ${note && html`<small>${note}</small>`}
        </a>`;
      return html`<div class="overview-page">${title('Overview', '', actions)}
        ${missingNote(data.missing)}
        ${readinessSummary({ setup, activeOrder: activeOrderOf(data), items, hiddenCT, rows, now, jobsUnavailable: data.jobsUnavailable })}
        ${items.length > 0 && panel('Needs attention', html`<ul class="worklist">
            ${items.map((i) => html`<li class="worklist-row is-${i.tone}" ${i.condition && html`data-alert="${i.condition}"`}>
                ${chip(...toneChip(i))}
                <div class="worklist-body">
                  <div class="worklist-title">${i.title}${i.installation && html` ${installationMark()}`}</div>
                  ${i.why !== undefined ? attentionCause(i, nameOf) : html`<p class="worklist-context">${i.cause}</p>`}
                  ${i.more}
                  ${i.hideRevision && html`<p class="worklist-context" id="ct-hide-note-${i.key}">The alert stays open and returns if it changes. Hiding it leaves the issuances unacknowledged.</p>
                    <p class="error-text" id="ct-hide-error-${i.key}" role="alert">${ctHideError?.token === V.current?.token && ctHideError?.revision === i.hideRevision ? ctHideError.text : ''}</p>`}
                </div>
                ${i.at ? html`<div class="worklist-wait">${dated(i.atLabel || '', i.at, now, { overdue: i.overdue })}</div>` : html`<div class="worklist-wait" aria-hidden="true"></div>`}
                <div class="worklist-buttons">${itemButtons(i, certificates, orders, canManage)}</div>
              </li>`)}
          </ul>`, { count: items.length, flush: true, id: 'panel-needs-attention' })}
        ${(certificates.length > 0 || !setup) && html`<div class="console-figures" role="group" aria-label="Certificate summary">
          ${figure('#certificates', 'Certificates', certificates.length, inventoryNote || 'View inventory')}
          ${figure(focus ? certificateLink(focus.id) : '#certificates', 'Next expiry', expiry, focus?.name, !next && past ? 'needs-action' : '')}
          ${figure('#deployments', 'Binding verification', bindings.total
            ? (bindings.unprobed >= bindings.total
              ? html`${bindings.total}<span class="overview-figure-unit"> ${bindings.total === 1 ? 'binding' : 'bindings'} · no live check</span>`
              : html`${bindings.verified} of ${bindings.total - bindings.unprobed}<span class="overview-figure-unit"> ${bindings.total - bindings.unprobed === 1 ? 'binding' : 'bindings'} verified live</span>`)
            : 'No bindings', otherBindings(bindings), `overview-binding-figure${bindings.failed ? ' needs-action' : ''}`)}
          ${figure('#alerts', 'Open alerts', open.length, [open.length && count(errors, 'error'), shared && `${shared} about the installation`,
            clearedCount && `${clearedCount} cleared by you, still open`].filter(Boolean).join(' · ') || 'View alert history', errors > 0 ? 'needs-action' : '')}
        </div>`}
        ${setup && setupPanel(setup, data.guide)}
        <div class="overview-certificate-list">${panel('Certificates', certificateList(rows, now, { jobsUnavailable: data.jobsUnavailable, orders }),
          { actions: rows.length > 0 && linkButton('View all certificates', '#certificates') })}</div>
        <div class="overview-services">
          ${data.discovery?.total > 0 && discoveryResults(data.discovery)}
          ${notificationsCard(data.notificationChannels, open.filter((a) => !a.installation))}
          ${!V.ui.inTenant() && backupCard(data.backup, open, now)}
          ${data.installation && installationCard(data.installation, open.filter((a) => a.installation))}
        </div>
        <p class="muted" id="server-about">VERNIMP ${V.app.session?.version || 'version unavailable'}${V.app.build?.commit && html` · Commit <code class="break">${V.app.build.commit}</code>`}${V.app.build?.installedBy && html` · ${V.app.build.installedBy}`}</p>
        </div>`;
    },
  };

  // ---- clearing alerts for the signed-in account ----------------------------------------------
  // Clear all quiets open alerts for this account only. The alert stays open on the server, keeps its
  // cause and actions, and comes back as new when it changes. The badge, drawer and Open group omit it.
  // Overview omits only cleared CT warnings from the queue, never from operational status.
  const isClearedByMe = (a) => a.state === 'open' && a.cleared === true;
  const isUnread = (a) => a.state === 'open' && a.cleared !== true;
  const clearTokens = (shown) => shown.filter(isUnread).map((a) => a.clearToken).filter((t) => typeof t === 'string' && t !== '');
  const canClear = () => !!V.app?.session && !V.app.expired && !V.api?.isSample?.();
  const CLEAR_NOTE = 'Clearing hides these alerts from your count only. They stay open until their condition clears and return here if they change.';
  let clearing = null;
  const clearBusy = (revision) => !!clearing && clearing.revision === revision;
  const clearLabel = (revision) => {
    if (revision) return clearBusy(revision) ? 'Hiding…' : 'Hide for me';
    return clearBusy() ? 'Clearing…' : 'Clear all';
  };
  let ctHideError;
  let pageClearError = { token: null, text: '' };
  // A busy button stays focusable (aria-disabled, not disabled) so keyboard focus is not dropped mid-request;
  // the `clearing` flag is what refuses a second click.
  const syncClearButtons = () => {
    for (const button of globalThis.document?.querySelectorAll('[data-clear-alerts]') || []) {
      const revision = button.dataset.revision;
      button.setAttribute('aria-disabled', String(!!clearing));
      button.setAttribute('aria-busy', String(clearBusy(revision)));
      button.textContent = clearLabel(revision);
    }
  };
  function clearFailure(error, revision) {
    if (error?.unreachable) return revision
      ? 'No answer from the server. Refresh Overview to check whether the warning was hidden.'
      : 'Couldn’t clear alerts. No answer from the server. Refresh alerts to see whether they were cleared.';
    const reason = V.forms?.explain ? V.forms.explain(error) : error?.message || 'Try again.';
    return (revision ? 'Couldn’t hide this warning. ' : 'Couldn’t clear alerts. ') + reason;
  }
  /** Sends the clear tokens of the alerts on screen, once at a time, then reads everything that counts them again. */
  async function clearShown(tokens, report = () => {}, revision) {
    if (clearing || !tokens.length || !canClear()) return false;
    clearing = { revision };
    report('');
    syncClearButtons();
    try {
      const shared = tokens.filter((t) => t.startsWith(INSTALLATION)).map((t) => t.slice(INSTALLATION.length));
      const own = tokens.filter((t) => !t.startsWith(INSTALLATION));
      for (const [name, list] of [['clearInstallationAlerts', shared], ['clearAlerts', own]]) {
        for (let start = 0; start < list.length; start += 10000) {
          await V.api.call(name, { body: { tokens: list.slice(start, start + 10000) } });
        }
      }
    } catch (error) {
      clearing = null;
      syncClearButtons();
      report(clearFailure(error, revision));
      return false;
    }
    try {
      // Clearing the drawer must not replace an unrelated view or its draft.
      const refresh = [V.app.refreshAlerts?.()];
      if (['alerts', 'overview'].includes(V.current?.name)) refresh.push(V.app.reload?.());
      await Promise.allSettled(refresh);
    } finally {
      clearing = null;
      syncClearButtons();
    }
    return true;
  }
  const clearButton = (where) => html`<button type="button" data-clear-alerts data-action="clear-alerts" data-where="${where}"
    aria-disabled="${String(!!clearing)}" aria-busy="${String(clearBusy())}">${clearLabel()}</button>`;
  V.alertClear = { isUnread, isClearedByMe, tokens: clearTokens, canClear, run: clearShown, busy: () => !!clearing, note: CLEAR_NOTE };

  // A brief, read-only view. Each row opens the existing alert with its
  // detailed cause and any actions permitted for that role. `cleared` counts the open alerts this
  // account cleared: they are not shown here, so the drawer never says that nothing is open.
  V.alertPreview = (open, { cleared = 0, missing = '' } = {}) => {
    const note = missingNote(missing);
    const clearedNote = cleared > 0 && html`<p class="alert-cleared-note">${count(cleared, 'alert')} you cleared ${cleared === 1 ? 'is' : 'are'} still open. <a href="#alerts?group=cleared">View cleared alerts</a></p>`;
    if (!open.length && cleared > 0) return html`${note}${empty('No new alerts', html` ${clearedNote}`)}`;
    if (!open.length) return note || empty('No open alerts', 'View all alerts to review resolved issues.');
    const ordered = [...open].sort((a, b) => Number(b.severity === 'error') - Number(a.severity === 'error')
      || (b.updatedAt || '').localeCompare(a.updatedAt || ''));
    return html`${note}<ul class="alert-items">${ordered.map((a) => {
      const error = a.severity === 'error';
      return html`<li><a href="#alerts?alert=${encodeURIComponent(a.id)}" data-alert-id="${a.id}">
        <svg class="nav-icon ${error ? 'alert-error' : 'alert-warning'}" viewBox="0 0 24 24" aria-hidden="true">
          ${error ? html`<circle cx="12" cy="12" r="9" /><path d="m9 9 6 6m0-6-6 6" />`
            : html`<path d="M12 3 2 20h20ZM12 10v4m0 3h.01" />`}
        </svg>
        <span class="alert-summary">
          <strong><span class="visually-hidden">${error ? 'Error' : 'Warning'} · </span>${a.title}</strong>
          <span>${a.objectName || a.objectId}${a.installation && html` ${installationMark()}`}</span>
          ${(a.cause?.summary || a.message) && html`<span class="alert-reason">${a.cause?.summary || a.message}</span>`}
          ${a.updatedAt && html`<small>Updated ${ago(a.updatedAt)}</small>`}
        </span>
        <svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 6 6 6-6 6" /></svg>
      </a></li>`;
    })}</ul>${clearedNote}`;
  };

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
      return Object.assign({ ...read, backup, connectionProfiles: [] }, ...data);
    },
    render({ alerts, missing, certificates, connectionProfiles, deployments, hosts, backup, jobs }) {
      const extras = { connectionProfiles, deployments, hosts, backup, jobs, certificates };
      const subtitle = 'An alert opens once for each object and condition, with its cause, and updates in place until the condition clears.';
      const groups = (shown, filtered) => {
      const open = shown.filter(isUnread);
      const cleared = shown.filter(isClearedByMe);
      const closed = shown.filter((a) => a.state !== 'open');
      // Clear all is about every open alert, so it is not offered beside a part of them.
      const clearable = !filtered && canClear() && clearTokens(open).length > 0;
      const openBody = open.length
        ? html`${clearable && html`<p class="panel-note">${CLEAR_NOTE}</p>`}${alertList(open, certificates, extras)}`
        : filtered ? empty('No open alerts match', 'Change the search or the filters to see more.') : cleared.length
          ? empty('No new alerts', 'The alerts you cleared are still open and listed under Cleared by you. An alert that changes comes back here.')
          : missing ? '' : empty('No open alerts', V.ui.canManageTenants?.() ? 'This list covers the current tenant and the installation.' : V.app?.session?.activeTenantId
            ? 'This list covers the current tenant. Backups cover the whole installation and are managed on the server.'
            : 'Nothing needs attention. Failed renewals, failed deliveries and unexpected certificates appear here.');
      return html`${panel('Open', html`<p class="error-text panel-note" id="alerts-clear-error" role="alert">${pageClearError.token === V.current?.token ? pageClearError.text : ''}</p>${openBody}`,
          { count: open.length, flush: true, actions: clearable && clearButton('page') })}
        ${cleared.length > 0 && panel('Cleared by you', html`<p class="panel-note">These alerts are still open. If an alert changes, it moves back to Open.</p>
          ${alertList(cleared, certificates, extras)}`, { count: cleared.length, flush: true, id: 'panel-cleared-by-you' })}
        ${panel('Closed', closed.length ? alertList(closed) : filtered ? empty('No closed alerts match', 'Change the search or the filters to see more.')
          : empty('No closed alerts', 'Alerts close when their condition clears.'), { count: closed.length, flush: true })}`;
      };
      return html`${title('Alerts', subtitle)}${missingNote(missing)}${alerts.length ? V.tables.list('alert', alerts, {
        caption: 'Alerts', noun: 'alerts', placeholder: 'Search object, problem or cause', sort: '-updated', pageSize: Infinity, layout: groups,
        search: (a) => [a.title, a.objectName, a.message, a.cause?.summary, a.severity], ids: (a) => [a.objectId, a.id],
        filters: [
          { id: 'severity', label: 'Filter by severity', all: 'All severities', value: (a) => a.severity, words: (s) => s === 'error' ? 'Error' : 'Warning' },
          { id: 'object', label: 'Filter by object', all: 'All objects', value: objectWord, words: (word) => word === 'it' ? 'Other' : word[0].toUpperCase() + word.slice(1) },
        ],
        period: { label: 'Opened', value: (a) => a.openedAt },
        columns: [
          { id: 'opened', label: 'Opened', type: 'date', locked: true, value: (a) => a.openedAt },
          { id: 'updated', label: 'Updated', type: 'date', locked: true, value: (a) => a.updatedAt },
          { id: 'severity', label: 'Severity', type: 'severity', locked: true, value: (a) => a.state === 'closed' ? 0 : a.severity === 'error' ? 2 : 1 },
          { id: 'name', label: 'Object', locked: true, value: (a) => a.objectName || a.objectId },
        ],
      }) : groups([], false)}`;
    },
    bind(main) {
      if (focusedAlertNavigation === V.current.token) return;
      const params = new URLSearchParams(location.hash.split('?', 2)[1]);
      const id = params.get('alert');
      const ca = params.get('ca');
      if (!id && !ca && params.get('group') === 'cleared') {
        const heading = main.querySelector('#panel-cleared-by-you');
        if (!heading) return;
        focusedAlertNavigation = V.current.token;
        heading.tabIndex = -1;
        requestAnimationFrame(() => { if (heading.isConnected) heading.focus(); });
        return;
      }
      if (!id && !ca) return;
      const row = [...main.querySelectorAll('[data-alert-id]')].find((item) =>
        id ? item.dataset.alertId === id : item.dataset.alert === 'clock_offset' && item.dataset.alertObject === ca);
      if (row) {
        focusedAlertNavigation = V.current.token;
        requestAnimationFrame(() => { if (row.isConnected) row.focus(); });
      }
    },
  };

  V.actions.register('approve-alert-job', (el) => {
    const data = V.current.data;
    const a = data.alerts.find((a) => a.id === el.dataset.id);
    const j = a && retryJobForAlert(a, data);
    if (j) V.actions.run('retry-job', { dataset: { job: j.id, kind: j.kind, mode: j.mode, question: j.approvalQuestion, recovery: j.issueRecovery, label: j.target } });
  });
  V.actions.register('hide-ct-warning', async (el) => {
    if (V.current.name !== 'overview') return;
    const { id, revision } = el.dataset;
    const { token, data } = V.current;
    const alert = data?.alerts?.find((a) => a.id === id);
    // A redraw or a new login must never substitute a newer revision for the one shown.
    if (!alert || !isCTWarning(alert) || alert.clearToken !== revision) return;
    const done = await clearShown(clearTokens([alert]), (text) => {
      if (V.current.token !== token) return;
      ctHideError = text ? { token, revision, text } : null;
      const host = globalThis.document?.getElementById('ct-hide-error-' + id);
      if (host && V.current.data?.alerts?.some((a) => a.id === id && a.clearToken === revision)) host.textContent = text;
    }, revision);
    const doc = globalThis.document;
    if (!done || V.current.token !== token || !doc || doc.activeElement !== doc.body) return;
    const heading = doc.getElementById('panel-needs-attention') || doc.getElementById('status-heading');
    if (heading) {
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    }
  });
  V.actions.register('clear-alerts', () => {
    if (V.current.name !== 'alerts' || !V.current.data?.alerts) return;
    const shown = V.current.data.alerts.filter(isUnread);
    const token = V.current.token;
    clearShown(clearTokens(shown), (message) => {
      pageClearError = { token, text: message };
      const host = globalThis.document?.getElementById('alerts-clear-error');
      if (host && V.current.token === token) host.textContent = message;
    }).then(() => {
      // When the last clearable alert is gone, so is the button: keep keyboard focus on the Open group.
      const main = globalThis.document?.getElementById('main');
      if (!main || V.current.token !== token || main.contains(globalThis.document.activeElement)) return;
      const target = main.querySelector('[data-clear-alerts]') || main.querySelector('#panel-open');
      if (target && target.tagName === 'H2') target.tabIndex = -1;
      target?.focus({ preventScroll: true });
    });
  });
  V.alertList = alertList;
})();
