// What the API's objects mean for the person using the console: which stage a delivery is at, what the
// next sensible step is, how far set-up has come. Pure functions of the server's data, no markup.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});

  const STAGES = [
    ['issued', 'Issued'],
    ['staged', 'Staged'],
    ['imported', 'Imported'],
    ['bound', 'Bound'],
    ['verified', 'Verified'],
  ];
  // What a record is about, for alerts and the history. `deployment`, `binding` and `consumer` are words of the server.
  const OBJECT_WORDS = { certificate: 'certificate', certificate_version: 'certificate version', consumer: 'system', ca_profile: 'certificate authority', dns_profile: 'DNS provider', dns_record: 'DNS record', connection_profile: 'connection', deployment: 'delivery', binding: 'place on a system',
    job: 'job', worker_host: 'agent', agent_release: 'agent release', release: 'VERNIMP release', sign_in: 'sign-in', acme_profile: 'ACME profile', acme_profile_account: 'ACME profile', scep_profile: 'SCEP or EST profile', approval: 'approval', monitored_endpoint: 'watched service', discovery_ct_watch: 'watch of public logs',
    discovery_ssh_host: 'SSH host', discovery_scan_job: 'scan', discovery_sighting: 'found certificate', found_certificate: 'found certificate', notification_channel: 'notification channel', customer_report: 'report', system_setup: 'setup', tenant: 'tenant', system: 'this server', instance: 'this installation', platform: 'this installation', user: 'user', team: 'team', mcp_token: 'MCP token', certificate_template: 'certificate template', policy: 'policy', ca_reissue: 'replacement of certificates' };
  const objectWord = (type) => OBJECT_WORDS[type] || String(type || '').replaceAll('_', ' ') || 'other';
  const ACTIVE = ['pending', 'running', 'rolling_back'];
  const PARKED = ['failed', 'needs_attention'];

  // A shared adapter can serve several operating systems. With no poll
  // yet, leave the choices visible and let the operator know why.
  function bindingKinds(consumer, adapter) {
    return (adapter?.binding_kinds || []).filter(k =>
      !k.agent_platform || !consumer?.agentPlatform || k.agent_platform === consumer.agentPlatform);
  }

  // Names a person recognises for the places a host agent can serve. The adapter's own description
  // (with its version requirement) stays available as the explanation.
  const PLACE_LABELS = {
    windows_store: 'Windows Certificate Store (Local Computer → Personal)',
    iis: 'IIS website (HTTPS binding)',
    rdgw: 'Remote Desktop Gateway',
    rdp_listener: 'Remote Desktop (RDP) listener',
    ldaps: 'Active Directory LDAPS (TCP 636)',
    winrm_https: 'WinRM over HTTPS',
    sstp: 'SSTP VPN (Routing and Remote Access)',
    rds_role: 'Remote Desktop Services role',
    http_sys_app: 'HTTP.sys application (existing registration)',
    sql_server: 'SQL Server instance',
    reporting_services: 'Report server (SSRS or Power BI)',
    wmsvc: 'IIS Management Service (Web Deploy)',
    adfs: 'AD FS farm',
    wap: 'Web Application Proxy',
    nps: 'Network Policy Server',
    exchange: 'Mail services of Exchange',
    pem_files: 'PEM certificate and key files',
    pkcs12_file: 'PKCS#12 file',
    pkcs12_unit: 'Service that reads a PKCS#12 file',
    nginx: 'nginx',
    apache: 'Apache HTTP Server',
    haproxy: 'HAProxy',
    generic_unit: 'Other systemd service (PEM files)',
    openclaw_gateway: 'OpenClaw Gateway',
    unchecked_unit: 'VPN, RADIUS or database service (no live check)',
  };
  const placeLabel = (kind) => PLACE_LABELS[kind?.kind] || kind?.description || kind?.kind || '';
  /** The Windows store only holds the certificate: no service, no endpoint, read back on the host. */
  const STORE_KIND = 'windows_store';
  // The manifest marks a store place; the kind name covers a server that predates the flag.
  const isStore = (kind) => !!kind && (kind.certificate_store === true || kind.kind === STORE_KIND);
  /** A Linux service whose certificate no probe can see. The agent reads its files back on the host. */
  const isUnchecked = (kind) => kind?.kind === 'unchecked_unit';
  // The agent can hold a change of these services, which would stop a delivery to their neighbours.
  // A binding carries no flag, so its kind decides, for each kind with own_consumer in the manifest.
  const OWN_CONSUMER = { sql_server: 'SQL Server', reporting_services: 'Report server', wmsvc: 'IIS Management Service', adfs: 'AD FS', wap: 'Web Application Proxy', nps: 'Network Policy Server', exchange: 'Exchange' };
  const ownConsumer = (kind) => !!kind && (kind.own_consumer === true || !!OWN_CONSUMER[kind.kind]);
  const ownConsumerName = (kind) => OWN_CONSUMER[kind?.kind] || placeLabel(kind);
  /** Why this consumer cannot take a binding of the kind: reserved | shared | '' */
  function consumerConflict(consumer, kind) {
    const beside = consumer?.bindings || [];
    return beside.some(ownConsumer) ? 'reserved' : ownConsumer(kind) && beside.length ? 'shared' : '';
  }
  /** The same in words: the service this consumer is only for, or the one that needs another. */
  function consumerConflictText(consumer, kind) {
    const conflict = consumerConflict(consumer, kind);
    if (!conflict) return '';
    return conflict === 'reserved' ? `${consumer.name} is reserved for ${ownConsumerName(consumer.bindings.find(ownConsumer))}`
      : `${ownConsumerName(kind)} needs a system of its own`;
  }
  /** Services that share a consumer with other bindings since before each needed its own. */
  function sharedOwnConsumers(consumer) {
    const beside = consumer?.bindings || [];
    return beside.length > 1 ? [...new Set(beside.filter(ownConsumer).map(ownConsumerName))] : [];
  }
  // Services that the inspection reports in its service catalogue, under the name of their binding kind.
  const CATALOGUE_KINDS = ['exchange', 'http_sys_app', 'nps', 'reporting_services', 'sql_server', 'wap', 'wmsvc'];
  // The inspection source that tells whether each Windows service exists on the host.
  const WINDOWS_SOURCES = { iis: 'iis', rdgw: 'rdgw', rdp_listener: 'rdp_listener', ldaps: 'ldaps', winrm_https: 'winrm_https', sstp: 'sstp', rds_role: 'rds_role', adfs: 'adfs' };

  /**
   * What the latest inspection of a host says about its Windows services, from the host detail
   * (`observations.inventory`). state: none (never inspected) | legacy (no service report, older agent) | reported.
   * Only the agent's own words count; nothing here is a live check.
   */
  function windowsInspection(host) {
    const inventory = host?.observations?.inventory;
    if (!inventory) return { state: 'none', at: null, coverage: {}, uses: [] };
    const discovery = inventory.result?.discovery;
    if (!discovery || typeof discovery.coverage !== 'object' || !discovery.coverage) return { state: 'legacy', at: inventory.observed_at || null, coverage: {}, uses: [] };
    return { state: 'reported', at: inventory.observed_at || null, coverage: discovery.coverage, uses: Array.isArray(discovery.uses) ? discovery.uses : [],
      ...(Array.isArray(discovery.services) && { services: discovery.services }) };
  }

  /**
   * Whether one place exists on the host, as far as the inspection can tell.
   * found: the service reported a certificate use | idle: read, but no certificate use reported |
   * absent: the agent established that the service is not there | unknown: not read, not reported or not inspected.
   * The store and kinds without an inspection source are never hidden.
   */
  function placePresence(kind, inspection) {
    // The service catalogue names only what it found.
    if (CATALOGUE_KINDS.includes(kind)) {
      const service = inspection?.services?.find((s) => s.service === kind);
      if (service) return service.uses?.length ? 'found' : 'unknown';
      return inspection?.services && (kind !== 'http_sys_app' || inspection.coverage.http_sys === 'read') ? 'absent' : 'unknown';
    }
    const source = WINDOWS_SOURCES[kind];
    if (!source || inspection?.state !== 'reported') return 'unknown';
    const status = inspection.coverage[source];
    if (status === 'absent') return 'absent';
    if (!['read', 'partial', 'truncated'].includes(status)) return 'unknown';
    return inspection.uses.some((u) => u.provider === source) ? 'found' : 'idle';
  }

  /**
   * The places offered for a new binding, the store first, then what the inspection found, then what it
   * could not confirm. Places the inspection found missing are left out; `hidden` names them.
   */
  function bindingPlaces(kinds, inspection) {
    const rank = { store: 0, found: 1, idle: 2, unknown: 3 };
    const out = [];
    const hidden = [];
    for (const k of kinds) {
      const presence = isStore(k) ? 'store' : placePresence(k.kind, inspection);
      if (presence === 'absent') hidden.push(k);
      else out.push({ ...k, presence });
    }
    out.sort((a, b) => rank[a.presence] - rank[b.presence]);
    return { places: out, hidden };
  }

  /** The place (binding) of a delivery that belongs to one binding. */
  const placeOf = (deployment, bindingId) => deployment?.bindings?.find((p) => p.bindingId === bindingId) || null;
  // The consumer API returns the latest delivery for the certificate. It can predate a
  // binding. Pending work may have no plan yet and imports don't select any binding.
  function bindingDelivery(binding) {
    if (binding?.firstDelivery) return null;
    const d = binding?.deployment;
    if (d?.retired) return null;
    if (!d || d.mode === 'import') return d;
    if (d.bindings?.length || d.state === 'succeeded') return placeOf(d, binding.id) ? d : null;
    return d;
  }
  // Dependency reviews must compare the same endpoint and the same phase.
  // The consumer response keeps deploy and rollback probes separately.
  function dependencyEvidence(b, now) {
    const d = bindingDelivery(b);
    const place = d?.mode === 'deploy' && placeOf(d, b.id);
    const superseded = d?.supersededBy || d?.state === 'superseded' || place?.supersededBy;
    const checks = d?.rollbackEndpoints?.filter((e) => e.bindingId === b.id) || [];
    const rollback = place && (d.state === 'rolled_back' || d.state === 'rolling_back' ||
      place.state === 'restoring' || place.state === 'restored' || checks.length > 0);
    const recorded = (at) => Number.isFinite(Date.parse(at)) && Date.parse(at) <= now;

    function liveCheck(e) {
      if (!e || (e.bindingId && e.bindingId !== b.id)) return { problem: 'No endpoint reported' };
      if (superseded) return { problem: 'Delivery superseded' };
      if (!place) return { problem: 'No matching delivery plan' };
      if (d.state === 'rolling_back' || place.state === 'restoring') return { problem: 'Review rollback' };
      let probe = e;
      if (rollback) {
        const matches = checks.filter((r) => r.host === e.host && r.port === e.port && (r.sni || r.host) === (e.sni || e.host));
        if (matches.length !== 1) return { problem: 'No check after rollback' };
        probe = matches[0];
      }
      if (!recorded(probe.checkedAt)) return { problem: 'No live check recorded' };
      if (probe.error || !probe.servedFingerprint || probe.chainResult === 'unreachable') return { problem: 'Live check failed', probe };
      if (rollback && Date.parse(e.checkedAt) > Date.parse(probe.checkedAt)) return { problem: 'Review check order', probe };
      for (const read of [place, e, probe]) {
        if (read.configuredFingerprint == null && !read.configuredReadAt) continue;
        if (!recorded(read.configuredReadAt)) return { problem: 'Read-back time unknown', probe };
        if (Date.parse(probe.checkedAt) < Date.parse(read.configuredReadAt)) return { problem: 'Check predates read-back', probe };
      }
      return { probe };
    }
    return { d, place, superseded, rollback, recorded, liveCheck };
  }

  const isActive = (d) => !!d && ACTIVE.includes(d.state);
  const isParked = (d) => !!d && !d.retired && PARKED.includes(d.state);
  // The delivery retains its original endpoints. A binding can now name a
  // different service, even with the same number of endpoints.
  const afterReadBack = (e) => Number.isFinite(Date.parse(e.checkedAt)) &&
    (!e.configuredReadAt || Date.parse(e.checkedAt) >= Date.parse(e.configuredReadAt));
  function leafProblem(d, place, endpoints) {
    if (d?.state !== 'succeeded' || d.mode === 'import') return '';
    const current = endpoints.filter(afterReadBack);
    if (current.some((e) => e.servedFingerprint && (e.fingerprintMatch === false ||
        (d.versionFingerprint && e.servedFingerprint !== d.versionFingerprint)))) return 'Another certificate served';
    if (current.some((e) => e.error || !e.servedFingerprint)) return 'Live check failed';
    if (current.length !== endpoints.length || current.some((e) => e.fingerprintMatch !== true) ||
        (!current.length && (place?.verifiable || d.stage === 'verified')) ||
        d.rollbackEndpoints?.some((e) => !place || e.bindingId === place.bindingId)) return 'Not seen yet';
    return '';
  }
  function liveProblem(d, place, endpoints) {
    const observed = endpoints ?? (d.endpoints || []).filter((e) => !place || e.bindingId === place.bindingId);
    const problem = leafProblem(d, place, observed);
    if (problem) return problem;
    if (observed.some((e) => e.nameMatch === false)) return 'Clients can refuse it: wrong name';
    if (observed.some((e) => e.chainResult && e.chainResult !== 'trusted')) return 'Clients can refuse it: chain not trusted';
    if (observed.some((e) => !e.chainResult)) return 'Chain not checked';
    if (observed.some((e) => e.nameMatch !== true)) return 'Name not checked';
    return '';
  }
  function bindingVerified(b) {
    const d = bindingDelivery(b);
    const place = placeOf(d, b.id);
    return d?.state === 'succeeded' && d.mode === 'deploy' && !d.supersededBy && !place?.supersededBy &&
      !place?.readBackOnly && place?.state === 'verified' && place.verifiable && b.endpoints?.length > 0 && !leafProblem(d, place, b.endpoints);
  }
  const drifted = (d) => d.stage === 'verified' && d.endpoints?.some((e) => e.fingerprintMatch === false);
  const hasNoEndpoint = (place) => !!place && place.verifiable === false;
  /** A rollback wrote the place back but nothing could be probed: neither a success nor a failure. */
  const restoredUnverified = (d, place) => (place ? !!place.restoredUnverified : !!d?.bindings?.some((p) => p.restoredUnverified));

  /**
   * The five stages of one delivery to one binding, each with what it is and the evidence the
   * server holds. state: done | current | failed | pending | skipped | noendpoint
   */
  function stages(d, place) {
    const reached = STAGES.findIndex(([key]) => key === d.stage);
    const importOnly = d.mode === 'import';
    const trouble = isParked(d) || d.state === 'rolling_back' || d.state === 'rolled_back';
    return STAGES.map(([key, label], index) => {
      let state;
      if (importOnly && (key === 'bound' || key === 'verified')) state = 'skipped';
      else if (index <= reached) state = 'done';
      else if (index === reached + 1) state = d.state === 'rolled_back' || d.state === 'rolling_back' ? 'undone' : trouble ? 'failed' : d.state === 'succeeded' || d.state === 'superseded' ? 'pending' : 'current';
      else state = 'pending';
      // A read-back-only sibling keeps the delivery at bound even when this listener was checked.
      if (key === 'verified' && d.stage === 'bound' && d.state === 'succeeded' && !importOnly) {
        if (hasNoEndpoint(place) || place?.readBackOnly) state = 'noendpoint';
        else if (place?.verifiable && place.state === 'verified') return { key, label, state: 'done', at: null };
      }
      const at = { issued: d.issuedAt, staged: d.stagedAt, imported: d.importedAt, bound: d.boundAt, verified: d.verifiedAt }[key];
      return { key, label, state, at: state === 'done' ? at : null };
    });
  }

  /** Why a delivery went wrong in one sentence: the server's cause when it sent one, else its old text. */
  const whyText = (d) => V.causes.sentence(d?.failure, '') || d?.error || d?.cause || '';

  /** Stands for the later delivery when the device was replaced instead. */
  const DEVICE_REPLACED = 'device_replaced';
  /** The services that a host held and that go on in deliveries of their own, without those that are done. */
  const openParts = (d) => (d?.separated || []).filter((p) => !p.supersededBy && !['succeeded', 'superseded'].includes(p.state));

  /** No live check can see the place: a missing endpoint, a file, or a setting that only the system itself reports. */
  const CANNOT_SEE = 'Delivered, cannot be seen live';
  /** How a delivery to one binding is described in a word: [tone, text]. `parts.toned` draws it. */
  function deliveryLabel(d, place, endpoints) {
    if (d?.retired) return ['neutral', 'Retired'];
    if (!d) return ['neutral', 'Not delivered yet'];
    if (d.state === 'superseded' || d.supersededBy || place?.supersededBy) return ['neutral', 'Replaced'];
    if (d.state === 'rolling_back') return ['info', 'Rolling back'];
    // The tone of a rolled-back delivery is the server's own judgement of its cause: a restore that was checked
    // is a warning, one an administrator asked for is information, one nobody proved is an error.
    if (d.state === 'rolled_back') {
      const severity = d.failure?.severity;
      if (restoredUnverified(d, place)) return [severity === 'error' ? 'error' : 'neutral', 'Rolled back, not seen live'];
      return [severity === 'info' ? 'neutral' : severity === 'error' ? 'error' : 'warning', 'Rolled back'];
    }
    if (isParked(d)) return d.failure?.code === 'approval_missing' ? ['warning', 'Waits for approval'] : ['error', 'Failed'];
    if (isActive(d)) return ['info', 'In progress'];
    if (d.mode === 'import') return ['neutral', 'Copied, not used'];
    if (!place && openParts(d).length) return [openParts(d).every(isActive) ? 'info' : 'warning', 'Partly delivered'];
    if (place && isStore({ kind: place.kind }) && place.state === 'bound') return ['neutral', 'Installed'];
    if (isUnchecked(place) && place.state === 'bound') return ['neutral', CANNOT_SEE];
    if (place?.readBackOnly && ['bound', 'verified'].includes(place.state)) return ['neutral', CANNOT_SEE];
    if (hasNoEndpoint(place) && d.stage === 'bound') return ['neutral', CANNOT_SEE];
    const problem = liveProblem(d, place, endpoints);
    if (problem) return ['warning', problem];
    if (place?.state === 'verified' || (!place?.state && d.stage === 'verified')) return ['success', 'Seen live'];
    return ['neutral', 'Delivered'];
  }

  /**
   * A binding that has no live TLS check: the Windows store, or a place the server marks as read back
   * only. It is never called verified (only a live probe sets that); once delivered it is installed.
   */
  const noLiveCheck = (b, manifestKind) => !!b && (isStore(manifestKind || { kind: b.kind }) || readBackOnly(manifestKind, b.params) || b.verification === 'none');
  /** Whether a place of this kind is out of reach of the live check: always, or because it answers on a loopback address, which only the computer itself reaches. */
  const readBackOnly = (kind, params) => !!kind?.read_back_only || !!kind?.address_param && /^\[?(127\.|::1\]?$)/.test(params?.[kind.address_param] || '');
  const storeInstalled = (b) => {
    const d = bindingDelivery(b);
    return !!d && d.state === 'succeeded' && d.mode === 'deploy' && !superseded(d);
  };

  /** The revoked versions a binding was last seen to use, in words. */
  const revokedVersions = (b) => `the revoked version${b.revokedInUse.length > 1 ? 's' : ''} ${b.revokedInUse.map((u) => u.version).join(' and ')}`;

  function bindingLabel(b) {
    const d = bindingDelivery(b);
    if (b.revokedInUse?.length && !isActive(d)) return ['error', noLiveCheck(b) || !b.endpoints?.length ? 'Uses a revoked certificate' : 'Serves a revoked certificate'];
    if (b.notOnNewDevice) return ['warning', 'Not on the new device'];
    if (b.firstDelivery === 'hold') return ['neutral', 'First delivery on hold'];
    if (b.firstDelivery === 'automatic') return b.approvalNeeded && b.waiting?.action !== 'deliver' ? ['warning', 'Needs you: approve the first delivery'] : b.waiting?.state === 'person' ? ['warning', 'First delivery needs you'] : ['info', 'First delivery waits'];
    if (!d && b.deployment) return ['neutral', 'Not in latest delivery'];
    if (isStore({ kind: b.kind }) && storeInstalled(b)) return ['neutral', 'Installed'];
    return deliveryLabel(d, placeOf(d, b.id), b.endpoints || []);
  }

  /**
   * Why a host-agent consumer cannot receive a delivery right now, or null. Inspect only is the
   * host's own setting: the console never switches it implicitly. A host whose mode the server did
   * not report is not called blocked, and not called ready either (mode: 'unknown').
   */
  function deliveryHold(consumer) {
    const host = consumer?.worker;
    if (!host) return null;
    if (host.mode === 'deliver') return null;
    return { host, mode: host.mode === 'inspect' ? 'inspect' : 'unknown' };
  }

  /** A delivery that a later one replaced or a rollback undid. Only its job can still be open. */
  const finishedDelivery = (d) => d?.mode === 'deploy' && ['superseded', 'rolled_back'].includes(d.state);
  /** Whether the open job of a finished delivery can be closed, or what to do first. The server decides; null means nothing is open. */
  const closing = (d) => finishedDelivery(d) && (d.actions?.retire?.allowed || d.actions?.retire?.reason) ? d.actions.retire : null;
  const superseded = (d) => d?.state === 'superseded' || !!d?.supersededBy || !!d?.bindings?.some((p) => p.supersededBy);

  // A deployment is per consumer and certificate. Keep the reviewed set
  // separate from the current inventory, including after a page refresh.
  function versionTargets(c, version, now) {
    const groups = new Map();
    const ids = new Set(c.rows.map(r => r.binding.id));
    const incomplete = ids.size !== c.rows.length || ids.size !== c.totalBindings ||
      (c.bindingIds && (c.bindingIds.length !== ids.size || new Set(c.bindingIds).size !== ids.size || c.bindingIds.some(id => !ids.has(id))));
    for (const { consumer, binding } of c.rows) {
      if (!groups.has(consumer.id)) groups.set(consumer.id, { consumer, bindings: [] });
      groups.get(consumer.id).bindings.push(binding);
    }
    for (const group of groups.values()) {
      const { consumer, bindings } = group;
      const d = group.delivery = bindings[0].deployment;
      group.incomplete = incomplete;
      group.tokens = bindings.map(b => b.reviewToken).sort();
      group.reason = incomplete || bindings.some(b => b.certificateId !== c.id || !b.reviewToken)
        ? 'The list of places is incomplete. Reload the certificate.'
        : consumer.paused ? 'Delivery paused'
        : deliveryHold(consumer) ? 'Check the delivery mode of the computer'
        : bindings.some(b => b.unresolvedImport || b.placeProblem) ? 'Resolve the problem of this place first'
        : isActive(d) ? 'Delivery in progress'
        : isParked(d) ? 'Review the stopped delivery first'
        : !d?.id || d.consumerId !== consumer.id || d.certificateId !== c.id || !d.versionId ||
          d.state !== 'succeeded' || d.mode !== 'deploy' || d.rollbackJobId || superseded(d) ||
          bindings.some(b => bindingDelivery(b)?.id !== d.id) ? 'Review the previous delivery or finish setup first'
        : version.id === d.versionId || version.fingerprint === d.versionFingerprint ? 'Already delivered'
        : version.importRestriction || !(Date.parse(version.notAfter) > now) || Date.parse(version.notBefore) > now ||
          bindings.some(b => !b.versions?.some(v => v.id === version.id && v.number === version.number && v.fingerprint === version.fingerprint))
          ? 'Version unavailable for these places' : '';
    }
    return groups;
  }

  function versionProgress(plan, groups, now) {
    return plan.steps.map(step => {
      const group = groups.get(step.consumerId);
      const d = group?.delivery;
      const result = status => ({ step, group, status });
      if (step.refused) return result('Request refused. Check the delivery and approvals before making a new list.');
      if (step.attempted && !step.receipt) return result('Outcome unknown. Check Jobs before making another change.');
      if (!group || JSON.stringify(group.tokens) !== JSON.stringify(step.tokens)) return result('Places changed. Review the certificate.');
      if (!step.receipt) {
        if (d?.id !== step.previousId) return result('Previous delivery changed. Review the certificate.');
        return group.reason ? result(group.reason) : { ...result('Not started'), ready: true };
      }
      if (!d || d.id !== step.receipt.deploymentId || d.jobId !== step.receipt.jobId ||
          d.consumerId !== step.consumerId || d.certificateId !== plan.certificateId ||
          d.versionId !== plan.version.id || d.versionNumber !== plan.version.number ||
          d.versionFingerprint !== plan.version.fingerprint || d.mode !== 'deploy' || d.retired || superseded(d))
        return result('Delivery not confirmed. Check the original job.');
      if (d.state === 'rolled_back') return result('Rolled back. Review the restored services and live checks.');
      if (isActive(d)) return result(d.state === 'rolling_back' ? 'Rolling back' : 'Delivery in progress');
      if (d.state !== 'succeeded' || d.rollbackJobId || d.failure) return result('Delivery stopped. Review the job.');
      if (group.bindings.length !== d.bindings?.length) return result('Delivery scope differs. Review the job.');
      for (const b of group.bindings) {
        const evidence = dependencyEvidence(b, now);
        if (b.unresolvedImport || b.placeProblem || evidence.d?.id !== d.id || evidence.d.jobId !== d.jobId ||
            evidence.d.versionId !== d.versionId || !placeOf(d, b.id) || evidence.rollback ||
            noLiveCheck(b) || evidence.place?.readBackOnly || !bindingVerified(b))
          return result('Not verified. Review the place and live checks.');
        for (const e of b.endpoints) {
          const { problem, probe } = evidence.liveCheck(e);
          if (problem || (d.boundAt && !(Date.parse(probe.checkedAt) >= Date.parse(d.boundAt))) ||
              probe.servedFingerprint !== plan.version.fingerprint || probe.fingerprintMatch !== true ||
              [e, evidence.place].some(read => read.configuredFingerprint != null && read.configuredFingerprint !== plan.version.fingerprint))
            return result('Live check or read-back does not confirm the version.');
          if (probe.chainResult !== 'trusted' || probe.nameMatch !== true)
            return result('Fingerprint verified. Check trust and the service name.');
          if (!recentCheck(probe.checkedAt, now))
            return result('Live check older than 24 hours. Open the place, choose Check live, then refresh results.');
        }
      }
      return { ...result('Verified live · Trusted chain · Names match'), done: true };
    });
  }

  const recentCheck = (at, now) => Date.parse(at) <= now && now - Date.parse(at) <= 24 * 3600e3;

  // Never look up a rollback by consumer: a successful no-op can leave
  // the previous delivery as that action's target.
  function versionRollback(plan, groups, now) {
    return plan.steps.filter(step => step.attempted).reverse().map(step => {
      const { receipt, rollback } = step;
      const group = groups.get(step.consumerId);
      const d = group?.delivery;
      const changed = [];
      const result = status => ({ step, group, changed, status });
      if (step.refused) return { ...result('Delivery refused. Nothing to restore.'), skipped: true };
      if (!receipt) return result('Delivery outcome unknown. Check Jobs before continuing.');
      if (rollback?.refused) return result('Rollback refused. Review the delivery and approvals.');
      if (rollback && !rollback.jobId) return result('Rollback outcome unknown. Check Jobs and the delivery. Do not submit again.');
      if (!group || group.incomplete || JSON.stringify(group.tokens) !== JSON.stringify(step.tokens))
        return result('Places changed or unavailable. Review the certificate.');
      if (!d || group.bindings.some(b => {
        const x = b.deployment;
        return b.certificateId !== plan.certificateId || !x || x.id !== receipt.deploymentId || x.jobId !== receipt.jobId ||
          x.consumerId !== step.consumerId || x.certificateId !== plan.certificateId || x.mode !== 'deploy' ||
          x.versionId !== plan.version.id || x.versionNumber !== plan.version.number || x.versionFingerprint !== plan.version.fingerprint ||
          x.retired || x.consumerRemoved || superseded(x) || x.state !== d.state || x.rollbackJobId !== d.rollbackJobId ||
          x.updatedAt !== d.updatedAt || x.objectName !== d.objectName;
      })) return result('Delivery changed. Check the original job. No other delivery will be rolled back.');
      if (rollback && d.rollbackJobId !== rollback.jobId)
        return result('Rollback job not confirmed. Refresh results and check the recorded job.');
      if (d.state === 'rolling_back') return result('Rollback in progress. Refresh results after the job finishes.');
      if (isActive(d)) return result('Delivery in progress. Wait for the result.');
      if (d.state !== 'rolled_back' && (d.rollbackJobId || rollback || d.rollbackEndpoints?.length))
        return result('Rollback stopped or incomplete. Review the rollback job.');
      if (!['succeeded', 'failed', 'needs_attention', 'rolled_back'].includes(d.state) ||
          !(Date.parse(d.updatedAt) <= now) || !d.objectName || d.bindings?.length !== group.bindings.length)
        return result('Change not confirmed. Review the delivery plan.');
      const restored = d.state === 'rolled_back';
      for (const b of group.bindings) {
        const p = placeOf(d, b.id);
        const kind = group.consumer.manifest?.binding_kinds?.find(k => k.kind === b.kind);
        if (!p || p.kind !== b.kind || !Array.isArray(p.previous) || b.placeProblem || b.unresolvedImport ||
            JSON.stringify(b.deployment.bindings) !== JSON.stringify(d.bindings))
          return result('Service details changed. Review the delivery.');
        if (p.state === 'planned' || isStore(kind || b) || p.previous.includes(d.objectName)) continue;
        if (restored ? p.state !== 'restored' : !['bound', 'verified'].includes(p.state))
          return result('Selection change uncertain. Check the service and job first.');
        changed.push(b);
      }
      if (rollback && JSON.stringify(changed.map(b => b.id).sort()) !== JSON.stringify(rollback.restoreBindings))
        return result('Restored services differ from the review. Check the job.');
      if (!changed.length) return { ...result('No service selection changed. Nothing to restore.'), skipped: true };
      if (!restored) {
        if (group.consumer.paused || deliveryHold(group.consumer)) return result('Check delivery mode and pauses on the system.');
        if (changed.some(b => b.rollback?.allowed !== true)) return result('Rollback unavailable. Check access and delivery ownership.');
        for (const b of changed) {
          const evidence = dependencyEvidence(b, now);
          const reads = [evidence.place, ...(b.endpoints || [])];
          if (reads.some(r => (r.configuredFingerprint != null || r.configuredReadAt) &&
              (r.configuredFingerprint !== plan.version.fingerprint || !recentCheck(r.configuredReadAt, now))))
            return result('Read-back is stale or differs from the change. Review the delivery.');
          // A stopped delivery can be bound but never verified. A past
          // verification must not hide a newer probe or configuration read.
          if (evidence.place.state === 'verified' && (!b.endpoints?.length || b.endpoints.some(e =>
            evidence.liveCheck(e).problem || !recentCheck(e.checkedAt, now) || e.fingerprintMatch !== true ||
            e.servedFingerprint !== plan.version.fingerprint || (d.boundAt && !(Date.parse(e.checkedAt) >= Date.parse(d.boundAt))))))
            return result('Current selection not confirmed. Check the service live and refresh results.');
        }
        return { ...result('Ready for review'), ready: true };
      }
      if (!d.rollbackJobId || d.rollbackJobId === d.jobId || d.failure?.severity === 'error')
        return result('Restore not confirmed. Review the delivery and rollback job.');
      for (const b of changed) {
        const evidence = dependencyEvidence(b, now);
        const checks = b.deployment.rollbackEndpoints?.filter(e => e.bindingId === b.id);
        if (!evidence.place.verifiable || evidence.place.restoredUnverified || evidence.place.readBackOnly ||
            noLiveCheck(b) || !b.endpoints?.length || checks?.length !== b.endpoints.length ||
            new Set(b.endpoints.map(e => JSON.stringify([e.host, e.port, e.sni || e.host]))).size !== b.endpoints.length)
          return result('Restored without complete live checks. Review the affected services.');
        for (const e of b.endpoints) {
          const { problem, probe } = evidence.liveCheck(e);
          if (problem || !e.host || !e.port || e.bindingId !== b.id ||
              (rollback && Date.parse(probe.checkedAt) < Date.parse(rollback.updatedAt)) ||
              !recentCheck(probe.checkedAt, now) || probe.fingerprintMatch !== true ||
              probe.servedFingerprint !== step.previousFingerprint || probe.servedFingerprint === plan.version.fingerprint ||
              [evidence.place, e, probe].some(r => r.configuredFingerprint != null && r.configuredFingerprint !== probe.servedFingerprint))
            return result('Restore not verified. Check the latest read-back and rollback fingerprint.');
          if (probe.chainResult !== 'trusted' || probe.nameMatch !== true)
            return result('Previous fingerprint observed. Check the chain and service name.');
        }
      }
      return { ...result(rollback ? 'Restored and checked live. Name and chain passed.' : 'Already restored and checked live. Name and chain passed.'), done: true };
    });
  }

  function retryRestriction(d) {
    if (superseded(d) || d.failure?.code === 'service_apply_unknown') return 'review';
    // Retrying always sends the same version. It cannot add the missing DNS name.
    if (d.mode === 'deploy' && d.failure?.code === 'binding_ldaps_certificate_name_missing') return 'replace';
    return V.causes.retryRestriction(d.failure);
  }

  function nameBlockedBinding(d, b) {
    // A job can cover several services, even before a plan has been saved.
    const dc = d?.failure?.evidence?.dcFqdn;
    return isParked(d) && retryRestriction(d) === 'replace' && typeof dc === 'string' && dc !== '' &&
      b.kind === 'ldaps' && typeof b.params?.dc_fqdn === 'string' && b.params.dc_fqdn.toLowerCase() === dc.toLowerCase() && b.certificateId === d.certificateId &&
      bindingDelivery(b)?.id === d.id;
  }

  // The latest AD CS request can predate the current issue job.
  function issueRecovery(job, request) {
    if (job?.kind !== 'issue' || !isParked(job)) return '';
    if (job.cause?.code === 'clock_offset') return 'clock';
    if (request && request.jobId === job.id) {
      // The server closes what it would refuse. A request that an agent refused was never sent and can go again.
      if (['denied', 'failed'].includes(request.state) || job.issueRecovery === 'closed') return request.device ? 'device_closed' : 'adcs_closed';
      if (request.canRecover) return 'adcs_recover';
    }
    return job.issueRecovery || '';
  }
  const issueGuidance = {
    clock: 'Check the server clock and the CA alert. Only the scheduler can retry this order.',
    device_closed: 'This order is closed. The device must send a new request.',
    adcs_closed: 'This request is finished and cannot be retried. The CA refused it, or its CA profile was changed since. Correct the cause, then order the certificate again.',
    adcs_recover: 'Review the existing AD CS request on the certificate page.',
    closed: 'This order is closed and cannot be retried. Review the current certificate and its latest order.',
    collect: 'Resolve the problem first. Retry the original job to check the submitted order. VERNIMP can collect the certificate if issued or resubmit the request if the order is ready.',
  };
  function canRetryJob(job, delivery, request) {
    if (job?.cause?.code === 'clock_offset' || !['', 'collect'].includes(issueRecovery(job, request))) return false;
    // A change of trusted roots starts again at its CA (views-root-trust.js). An ACME client whose name was not
    // confirmed has to order again.
    if (!isParked(job) || ['read_back_delivery', 'trust_root', 'acme_validate'].includes(job.kind) || job.cause?.code === 'service_apply_unknown' ||
        !V.causes.retryable(job.cause) || V.causes.waitsForCredential(job.cause)) return false;
    if (job.kind !== 'deploy' && job.kind !== 'rollback') return true;
    if (job.subjectType !== 'deployment') return job.kind === 'deploy' && job.subjectType === 'consumer';
    return !!delivery && !retryRestriction(delivery);
  }

  /** What the stopped job was, in the words of its kind: a first setup is not called a delivery. */
  const jobWords = (d, consumer) => consumer?.jobs?.find((j) => j.id === d.jobId)?.kind === 'initialize_binding'
    ? `The first setup of version ${d.versionNumber}` : `Delivery of version ${d.versionNumber}`;

  /** What is served after a delivery that did not get through, and when VERNIMP tries again (redelivery of a binding or an alert). */
  function redeliveryText(r) {
    if (!r) return '';
    const { dateTime } = V.ui;
    const what = r.servedVersion ? `Version ${r.servedVersion}` : 'The previous certificate';
    const served = !r.restored ? '' : r.servedDiffers
      ? `The previous certificates are still served.${r.servedUntil ? ` The first expires on ${dateTime(r.servedUntil)}.` : ''}`
      : `${what} is still served${r.servedUntil ? ` and expires on ${dateTime(r.servedUntil)}` : ''}.`;
    const due = Date.parse(r.nextAttemptAt);
    const next = r.state !== 'scheduled' || !due ? r.note
      : `Next automatic attempt: ${due <= V.ui.clock.now() ? 'now due' : dateTime(r.nextAttemptAt)} (${r.attempts + 1} of ${r.limit}).`;
    return [served, next].filter(Boolean).join(' ');
  }

  /** What a requested first delivery waits for, in the words of the server, with the one action it names. */
  function firstDelivery(binding, consumer, newest) {
    const { action, problem, opensAt } = binding.waiting;
    if (opensAt) return { kind: 'wait', note: `Waits for the delivery window, which opens ${V.ui.dateTime(opensAt)}.` };
    if (!problem) return { kind: 'wait', note: newest ? 'The delivery starts by itself in a moment.' : 'The certificate is being ordered. Its delivery follows by itself.' };
    if (action === 'approve' && consumer?.connectionProfileId && !consumer.manifest?.capabilities.in_process)
      return { kind: 'secure', label: 'Approve the first delivery…', primary: true, note: problem.message };
    if (newest && ['approve', 'deliver'].includes(action)) return { kind: 'deliver', label: action === 'approve' ? 'Approve and deliver…' : 'Deliver now', primary: true, version: newest.number, note: problem.message };
    const step = V.causes?.CODES[problem.code]?.step?.({ code: problem.code, evidence: problem.evidence || {} }, {});
    return { kind: 'review', note: [problem.message, step?.text].filter(Boolean).join(' '), ...(step?.href ? { href: step.href, label: step.label } : {}) };
  }

  /** Whether a requested first delivery goes on by itself within moments. */
  const startsSoon = (b) => !!b.waiting && b.waiting.state !== 'person' && !b.waiting.opensAt;

  /**
   * The system as one of its places sees it: with the place's own maintenance window and what holds deliveries there,
   * when it has one. All places of one certificate on a system share it, so any of them answers for the others.
   */
  function ruleOf(consumer, binding) {
    const own = binding?.deliveryWindow;
    if (!consumer || !own) return consumer;
    return { ...consumer, deliveryWindow: own.days === 'off' ? undefined : own, deliveriesHeld: binding.deliveriesHeld };
  }
  /** The rule can never let a delivery start: the hold of the server has no end. It counts before what the window says, also inside it. */
  const stuckWindow = (rule) => !!rule?.deliveriesHeld && !rule.deliveriesHeld.until;
  /** What keeps new deliveries from a system now, and until when: a blackout period or the closed window. Empty when nothing does. */
  function heldText(consumer) {
    const hold = consumer?.deliveriesHeld;
    if (!hold) return '';
    const until = hold.until ? `until ${V.ui.dateTime(hold.until)}` : 'until the maintenance window is corrected';
    if (hold.blackout) return `Blackout period “${hold.blackout.name}”. Nothing new is delivered ${until}.`;
    return stuckWindow(consumer) ? 'The maintenance window has to be corrected first.' : `The maintenance window is closed ${until}.`;
  }
  /** A delivery that waits for its time: "before" it starts, or "within" when one of its places waits once more. */
  const waitsForTime = (d) => !d || !isActive(d) || d.failure?.code !== 'delivery_window_closed' ? '' : d.failure.evidence?.started ? 'within' : 'before';
  /** The next step at a system whose deliveries are held. The one button is then "Deliver now…", and what goes on by itself says when. */
  function heldStep(next, binding, system) {
    const consumer = ruleOf(system, binding);
    const hold = consumer?.deliveriesHeld, d = bindingDelivery(binding);
    if (!hold || next.waits !== undefined || binding.switchPending) return next;
    const time = next.kind === 'wait' && waitsForTime(d), queued = time === 'before';
    if (time === 'within') return { ...next, note: `The delivery of version ${d.versionNumber} waits. ${heldText(consumer)} It then goes on by itself.` };
    const first = next.kind === 'wait' && !!binding.waiting?.opensAt && binding.versions?.length > 0;
    if (!queued && !first && (!['deliver', 'retry'].includes(next.kind) || next.label.startsWith('Review'))) return next;
    const version = queued ? d.versionNumber : first ? binding.versions[0].number : next.version;
    const now = { ...next, label: 'Deliver now…', waits: queued || first || (!!next.scheduled && !consumer.paused) };
    if (!now.waits) return { ...now, note: `${next.note} ${heldText(consumer)}` };
    const used = binding.versions?.find((v) => v.number === (queued ? binding.endpoints?.find((e) => e.fingerprintMatch)?.versionNumber : d?.versionNumber))?.notAfter;
    const early = !!used && (!hold.until || Date.parse(used) < Date.parse(hold.until));
    return { ...now, kind: 'deliver', version, primary: early,
      note: `Version ${version} is ready and waits. ${heldText(consumer)}${early ? ` The one in use ends ${V.ui.dateTime(used)}${hold.until ? ', before that' : ''}.` : ''}` };
  }
  /**
   * The next sensible step for one binding, from its newest delivery and its valid versions.
   * kind: deliver | retry | probe | setup | recover | wait | review | none. `primary` says whether it deserves the page's
   * primary button. With the consumer (its manifest and jobs), two more answers are possible, both from the server's
   * own facts: `setup` where the manifest says the binding has a first setup and the delivery stopped for a reason
   * that first setup answers, and `probe` where the write is done and only the live check could not reach the
   * endpoint, so a read-only Check live comes before a Retry. `retry: true` says the job may also be retried.
   * With causeShown (the binding panel, where the cause block sits right below), a stopped job's note leaves the
   * cause's sentence to that block instead of saying it twice.
   */
  const nextStep = (binding, consumer = null, options = {}) => heldStep(stepOf(binding, consumer, options), binding, consumer);
  function stepOf(binding, consumer, { causeShown = false }) {
    const newest = binding.versions?.[0];
    const d = bindingDelivery(binding);
    const place = placeOf(d, binding.id);
    if (!d && isActive(binding.deployment))
      return { kind: 'wait', note: 'A delivery to other places is in progress. This page updates by itself.' };
    if (isActive(d)) return { kind: 'wait', note: d.state === 'rolling_back' ? 'Rolling back the selection and checking it. This page updates by itself.' : `Delivering version ${d.versionNumber}. This page updates by itself.` };
    const follow = redeliveryText(binding.redelivery);
    // Someone changed the selection after the rollback. The same job would stop again; a new delivery is a decision.
    if (isParked(d) && binding.redelivery?.reason === 'changed_outside' && newest)
      return { kind: 'deliver', label: 'Deliver again', primary: true, version: newest.number, note: follow };
    if (isParked(d)) {
      const restriction = retryRestriction(d);
      if (restriction === 'replace') return { kind: 'review', note: nameBlockedBinding(d, binding)
        ? 'This version lacks the exact DNS name for LDAPS. Removing this place stops future deliveries here and leaves the installed certificate in place.'
        : 'Review the affected LDAPS place. Retrying this version cannot add the missing DNS name.' };
      const setup = consumer && V.firstSetup?.stoppedFor?.(consumer, binding);
      if (setup?.update) return { kind: 'setup', label: 'Update the Windows agent', primary: true, retry: false, waiting: true, note: setup.note };
      if (setup) return { kind: 'setup', label: 'Check LDAPS setup…', primary: true, retry: restriction === '', waiting: setup.waiting, note: setup.note };
      if (restriction === 'review') return { kind: 'review', note: `Open the job for version ${d.versionNumber} to review what stopped and how to continue.` };
      // A person repairs the cause first; the block of the cause names the repair and offers the retry beside it.
      if (restriction === 'recover' && V.causes.repairFirst(d.failure)?.again) return { kind: 'recover', again: true,
        note: causeShown ? '' : `${jobWords(d, consumer)} stopped. ${V.causes.CODES[d.failure.code].short}.` };
      if (restriction === 'recover' && causeShown && V.causes.CODES[d.failure?.code]?.say) return { kind: 'recover', note: '' };
      // The agreement is given with a delivery, never with a retry. The block of the cause has the button where it is shown.
      if (d.failure?.code === 'lossy_rollback_acknowledgement_required' && newest) return causeShown && V.causes.wants(d.failure) === 'link' ? { kind: 'recover', note: '' }
        : { kind: 'deliver', label: 'Review and deliver…', primary: true, version: newest.number, note: 'The certificate used now cannot be brought back. Agree to replace it. The delivery then starts.' };
      if (V.causes.waitsForCredential(d.failure)) return { kind: 'review', note: `${jobWords(d, consumer)} stopped because the system rejected the credential of the connection. It can resume when the credential works again.` };
      // The same version would be refused again. Only a certificate from another authority helps.
      if (V.causes.CODES[d.failure?.code]?.otherCertificate) return { kind: 'switch', label: 'Use another certificate…', note: causeShown ? '' : `${jobWords(d, consumer)} stopped. ${V.causes.sentence(d.failure)}` };
      if (restriction === 'recover') return { kind: 'recover', note: 'Review the delivery before choosing rollback or previewing a new delivery.' };
      // The certificate was written; only the check from this server could not reach the endpoint. Checking live
      // changes nothing and may settle it; retrying resumes the job and repeats its own check.
      const checkFirst = consumer && d.mode === 'deploy' && ['bound', 'verified'].includes(d.stage) && binding.endpoints?.length > 0 &&
        V.causes?.CODES?.[d.failure?.code]?.liveCheckFirst === true;
      if (checkFirst) return {
        kind: 'probe', label: 'Check live', primary: true, retry: true,
        note: `${jobWords(d, consumer)} stopped at the live check${causeShown ? '' : `: ${whyText(d)}`}. Check live first: it only reads. If the endpoint still cannot be reached, fix what ${causeShown ? 'the cause below' : 'the cause'} names, then retry; retrying resumes the same job with the same version.`,
      };
      return {
        kind: 'retry',
        label: 'Retry delivery',
        primary: true,
        note: causeShown && d.failure
          ? `${jobWords(d, consumer)} stopped. ${follow || 'Retry resumes this job with the same version.'}`
          : `${jobWords(d, consumer)} stopped. ${whyText(d) || 'No cause was recorded.'} ${follow || 'Retry resumes this job with the same version.'}`,
      };
    }
    const first = binding.firstDelivery === 'automatic' && binding.waiting && firstDelivery(binding, consumer, newest);
    if (first) return first;
    if (!newest && binding.revokedInUse?.length) return { kind: 'none', note: `${revokedVersions(binding).replace(/^t/, 'T')} ${binding.revokedInUse.length > 1 ? 'are' : 'is'} still in use here. Reissue the certificate to replace ${binding.revokedInUse.length > 1 ? 'them' : 'it'}.` };
    if (!newest) return { kind: 'none', note: 'No version can be delivered. Issue or renew the certificate first.' };
    if (!binding.deployment && !binding.unresolvedImport && consumer && consumer.worker?.supportsBindingInitialization !== false &&
        V.firstSetup?.canCheck?.() && V.firstSetup.supported(consumer, binding))
      return { kind: 'setup', label: 'Check LDAPS setup…', primary: true,
        note: `Check which certificate port 636 serves before delivering version ${newest.number}.` };
    if (binding.notOnNewDevice)
      return { kind: 'deliver', label: 'Deliver', primary: true, version: newest.number,
        note: 'The new device did not have this place. Set it up there, then choose Deliver. Or remove the place.' };
    if (binding.firstDelivery === 'hold')
      return { kind: 'deliver', label: 'Deliver', primary: true, version: newest.number,
        note: 'Saved without delivery. Preview the changes, then choose Deliver when ready.' };
    if (!d && binding.deployment)
      return { kind: 'deliver', label: 'Deliver', primary: true, version: newest.number,
        note: 'The latest delivery did not include this place. Preview all affected places before confirming delivery.' };
    if (!d) return { kind: 'deliver', label: 'Deliver', primary: true, version: newest.number, note: `Version ${newest.number} has not been delivered to this place.` };
    if (d.state === 'rolled_back' && binding.redelivery)
      return { kind: 'deliver', label: 'Deliver again', primary: ['stopped', 'exhausted', 'off'].includes(binding.redelivery.state), version: newest.number,
        note: `Version ${d.versionNumber} was rolled back. ${follow}` };
    if (d.state === 'rolled_back')
      return { kind: 'deliver', label: 'Deliver again', primary: false, version: newest.number, note: d.failure ? 'The last delivery was rolled back.' : `The last delivery was rolled back: ${d.error || d.cause}` };
    if (d.mode === 'import')
      return { kind: 'deliver', label: 'Deliver', primary: true, version: newest.number, note: `Version ${d.versionNumber} was imported. Import alone leaves the service selection unchanged.` };
    if (d.state === 'superseded' || d.supersededBy || place?.supersededBy)
      return { kind: 'review', note: 'Open the delivery to review its replacement.' };
    if (d.versionNumber < newest.number)
      return { kind: 'deliver', label: 'Deliver', primary: true, version: newest.number, scheduled: !binding.approvalNeeded, note: `Version ${newest.number} is available. ${binding.approvalNeeded ? 'Its delivery needs an approval.' : `The latest delivery used version ${d.versionNumber}.`}` };
    if (isUnchecked(binding) && d.state === 'succeeded')
      return { kind: 'none', note: 'The files are on the computer, and the agent loaded them into the service. VERNIMP cannot see which certificate the service uses. Connect a client to check it.' };
    if (place?.readBackOnly && !isStore({ kind: binding.kind }) && d.state === 'succeeded')
      return { kind: 'none', note: 'VERNIMP read the selection back from the target. A TLS check cannot confirm this place.' };
    if (isStore({ kind: binding.kind }) && d.state === 'succeeded') return { kind: 'none', note: `Version ${d.versionNumber} is installed. The agent read the store back; there is no live TLS check for this place.` };
    if (hasNoEndpoint(place)) return { kind: 'none', note: 'The service has no live endpoint to check. Review the selection on the system.' };
    const problem = liveProblem(d, place, binding.endpoints || []);
    if (problem) return { kind: 'review', note: `${binding.label} · ${problem}. Review the endpoint and check live again.` };
    return { kind: 'none', note: 'The newest version is delivered.' };
  }

  /** The latest delivery per consumer and certificate; the list arrives newest first. */
  function latestDeliveries(deployments, certificates = []) {
    // Delivery history outlives a binding. Only discard an attempt when
    // the inventory identifies every current binding for the certificate.
    const current = new Map(certificates.filter(c => Array.isArray(c.bindingIds) && c.bindingIds.length === c.totalBindings)
      .map(c => [c.id, new Set(c.bindingIds)]));
    const seen = new Set();
    const out = [];
    for (const d of deployments) {
      if (d.retired) continue;
      const ids = current.get(d.certificateId);
      if (ids && d.bindings?.length && !d.bindings.some(b => ids.has(b.bindingId))) continue;
      const key = d.consumerId + '|' + d.certificateId;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(d);
    }
    return out;
  }

  /** The one parameter of a place that points to a stored credential. Every other one says which place it is. */
  const CREDENTIAL_PARAM = 'password_secret_id';

  // A menu entry with several lists shows them as tabs. `path` is the address that a list had before it became
  // part of its entry: links in mails, bookmarks and other pages still use it.
  // The lists of consumers, connections and hosts are one list now. A team still has its own list of computers.
  const ENTRIES = {
    systems: { label: 'Systems', lists: [
      { name: 'systems', label: 'Systems', path: 'consumers' },
      { name: 'connections', label: 'Connections', path: 'consumers/connections' },
      { name: 'hosts', label: 'Computers', path: 'hosts' },
      { name: 'agents', label: 'Agents', path: 'agents' },
      { name: 'retention', label: 'Retention', path: 'consumers/retention', tab: false }] },
    activity: { label: 'Activity', lists: [
      { name: 'deployments', label: 'Deliveries', path: 'deployments' },
      { name: 'jobs', label: 'Jobs', path: 'jobs' },
      { name: 'history', label: 'History', path: 'history' },
      { name: 'alerts', label: 'Alerts', path: 'alerts' }] },
    // Mails and the agent's tray link to #requests before anyone is signed in, so both addresses stay.
    approvals: { label: 'Approvals', keep: true, lists: [
      { name: 'approvals', label: 'Approvals', path: 'approvals' },
      { name: 'requests', label: 'Requests', path: 'requests' }] },
  };
  const entryOf = (section) => Object.keys(ENTRIES).find((entry) => ENTRIES[entry].lists.some(({ name, path }) => [name, path].includes(section))) || section;
  const HOST_VIEWS = ['ldaps', 'downloads'];
  const splitHash = (hash) => {
    const at = hash.indexOf('?');
    return [(at < 0 ? hash : hash.slice(0, at)).replace(/^#?\/?|\/+$/g, ''), new URLSearchParams(at < 0 ? '' : hash.slice(at + 1))];
  };
  const joinHash = (path, query) => '#' + path + (query.size ? '?' + query : '');

  /** The address of today for an address of any earlier version. The filter travels with it. */
  function canonicalHash(given) {
    const hash = given.replace(/^#\/?settings\/connections(?=\/|\?|$)/, '#consumers/connections');
    const [path, query] = splitHash(hash);
    for (const [entry, { lists, keep }] of Object.entries(ENTRIES)) {
      const at = keep ? -1 : lists.findIndex((list) => list.path === path);
      if (at < 0) continue;
      const shown = path === 'hosts' && HOST_VIEWS.includes(query.get('show')) ? query.get('show') : at ? lists[at].name : '';
      query.delete('show');
      return joinHash(entry, new URLSearchParams([...(shown ? [['show', shown]] : []), ...query]));
    }
    return hash;
  }
  /** The other way round: which list an address of an entry opens. The router reads this one. */
  function listHash(hash) {
    const [path, query] = splitHash(hash);
    const entry = ENTRIES[path];
    if (!entry || entry.keep) return hash;
    const shown = query.get('show');
    if (path === 'systems' && HOST_VIEWS.includes(shown)) return joinHash('hosts', query);
    query.delete('show');
    return joinHash((entry.lists.find(({ name }) => name === shown) || entry.lists[0]).path, query);
  }

  const addressOf = ({ host, port }) => `${host.includes(':') ? `[${host}]` : host}:${port}`;

  /** The API identifies a consumer's connection by adapter and stored address. The pair is unique. */
  function connectionFor(consumer, manifest, profiles) {
    if (consumer.connectionProfileId) return profiles.find((p) => p.id === consumer.connectionProfileId && p.adapter === consumer.adapterType);
    return profiles.find((p) => p.adapter === consumer.adapterType && (
      manifest?.capabilities?.in_process ? consumer.connection === 'this server' :
        (manifest?.connection ? `${p.id}:0` : addressOf(p)) === consumer.connection
    ));
  }

  // Setup is a read-only summary. A successful job or import alone says
  // nothing about the live listener. Keep the leaf and its trust distinct.
  function setupDelivery(certificate, delivery, binding) {
    const waiting = (note) => ({ ready: false, matched: false, note });
    if (certificate?.renewalSource === 'manual' && (!certificate.currentVersion || ['expired', 'revoked'].includes(certificate.state)))
      return waiting('Open the certificate to review the CSR. Have your CA sign it, then upload the signed certificate and issuer chain.');
    if (!certificate?.currentVersion) return waiting('Open the certificate to review issuance.');
    if (['revoked', 'expired'].includes(certificate.state))
      return waiting('The current certificate is ' + certificate.state + '. Review its replacement before delivery.');
    if (binding?.unresolvedImport) return waiting('Resolve the uncertain import on this system before continuing.');
    if (binding?.firstDelivery === 'hold') return waiting('First delivery is on hold. Preview the changes and choose Deliver on the system when ready.');
    if (binding?.firstDelivery === 'automatic') return waiting(binding.waiting?.problem?.message || 'The first delivery starts by itself.');
    if (!delivery) return waiting('Preview delivery on the system and review the exact service and endpoint.');
    const d = delivery;
    if (d.supersededBy || d.certificateId !== certificate.id || d.versionNumber !== certificate.currentVersion)
      return waiting('Review delivery of the current certificate version.');
    if (isActive(d)) return waiting('Delivery is in progress. Refresh the check when it finishes.');
    if (d.state === 'rolled_back') return waiting('The delivery was rolled back. Check the restored service before another delivery.');
    if (d.state !== 'succeeded') return waiting('Review the stopped delivery. Retry only after resolving the reported problem.');
    if (d.mode !== 'deploy') return waiting('Import alone leaves the service unchanged. Review the place and delivery.');
    if (binding) {
      const current = binding.versions?.[0];
      if (!current || current.id !== d.versionId || current.number !== certificate.currentVersion ||
          current.fingerprint !== d.versionFingerprint || binding.certificateId !== certificate.id)
        return waiting('The current version for this place could not be confirmed. Refresh the delivery status.');
    }
    const places = binding ? [placeOf(d, binding.id)] : d.bindings;
    if (!places?.length || places.some((p) => !p || p.supersededBy))
      return waiting('Open the system to review the latest delivery for this place.');
    if (places.some((p) => p.readBackOnly))
      return { ...waiting('This place supports read-back only. Choose a TLS service for the live test.'), readBackOnly: true };
    if (places.some((p) => !p.verifiable) || binding?.verification === 'none')
      return waiting('This place has no live check. Choose a service with a TLS endpoint for the test.');
    if (d.stage !== 'verified' || !d.verifiedAt || places.some((p) => p.state !== 'verified'))
      return waiting('The server has not verified this delivery. Open the system to check its endpoints.');
    const endpoints = binding ? binding.endpoints : d.endpoints;
    if (!d.versionFingerprint || !endpoints?.length || places.some((p) => !endpoints.some((e) => e.bindingId === p.bindingId)))
      return waiting('No complete set of endpoint observations is available.');
    if (endpoints.some((e) => e.error || !e.host || !e.port || !e.sni || !Number.isFinite(Date.parse(e.checkedAt)) ||
        (e.configuredReadAt && !(Date.parse(e.checkedAt) >= Date.parse(e.configuredReadAt)))))
      return waiting('One or more checks failed or predate the configuration. Check live again.');
    const now = V.ui.clock.now();
    if (endpoints.some((e) => Date.parse(e.checkedAt) > now || now - Date.parse(e.checkedAt) >= V.ui.day))
      return waiting('Setup needs a live check from the last 24 hours. Run another check on the system, then refresh.');
    if (endpoints.some((e) => e.fingerprintMatch !== true || e.servedFingerprint !== d.versionFingerprint))
      return waiting('The service shows another certificate. Review the host name, port and TLS name.');
    if (endpoints.some((e) => e.configuredFingerprint != null && e.configuredFingerprint !== d.versionFingerprint))
      return waiting('The configured selection differs from the intended certificate. Review the place.');
    if (!(certificate.verifiedBindings >= places.length) ||
        d.rollbackEndpoints?.some((e) => places.some((p) => e.bindingId === p.bindingId)))
      return waiting('Current verification is incomplete. Check live again on the system.');
    const trusted = endpoints.every((e) => e.chainResult === 'trusted' && e.nameMatch === true);
    return { ready: trusted, matched: true, note: trusted
      ? 'The service shows this certificate. Its chain and name are correct too.'
      : 'The service shows this certificate. Review chain trust and the TLS name before continuing.' };
  }

  /**
   * Set-up steps, each done or not from what the server holds. `lists` holds the answers of the list
   * endpoints. The first step that is not done is the next one.
   */
  function setupSteps({ caProfiles, dnsProfiles, connectionProfiles, certificates, consumers, deployments },
    latest = latestDeliveries(deployments, certificates)) {
    const bindings = certificates.reduce((n, c) => n + c.totalBindings, 0);
    const issued = certificates.filter((c) => c.currentVersion > 0 && !['expired', 'revoked'].includes(c.state));
    const byId = new Map(certificates.map((c) => [c.id, c]));
    const attempts = latest.filter((d) => byId.get(d.certificateId)?.totalBindings > 0);
    const passed = attempts.find((d) => setupDelivery(byId.get(d.certificateId), d).ready);
    const attempt = passed || attempts[0];
    const firstCert = issued.find((c) => c.totalBindings) || certificates.find((c) => c.totalBindings) || certificates[0];
    const manual = firstCert?.renewalSource === 'manual';
    // Onboarding ends with a first delivery. Later renewals, failures and old
    // probes belong to operational status. This never establishes live proof.
    const established = certificates.some((c) => c.currentVersion && c.totalBindings && c.verifiedBindings > 0) ||
      deployments.some((d) => d.mode === 'deploy' && d.state === 'succeeded' && byId.has(d.certificateId));
    const sources = new Map(caProfiles.filter(p => p.id).map(p => [p.id, p.source || 'acme']));
    const offersACME = caProfiles.some(p => (p.source || 'acme') === 'acme');
    const needsDNS = !certificates.length ? offersACME : certificates.some(c => {
      if (c.source || c.acmePreauthorizedOnly || c.renewalSource === 'manual') return false;
      return sources.has(c.caProfileId) ? sources.get(c.caProfileId) === 'acme' : offersACME;
    });
    const hasSource = caProfiles.some(p => (p.source || 'acme') !== 'acme') || (offersACME && dnsProfiles.length > 0);
    const guided = !bindings && !established && !manual && !firstCert?.source;
    const steps = [
      {
        key: 'ca', label: 'Add a certificate authority', href: '#settings/ca', done: caProfiles.length > 0,
        note: caProfiles.length ? caProfiles.map((c) => c.name).join(', ') : 'Choose the service that signs your certificates.',
      },
      {
        key: 'dns', label: 'Add a DNS provider', href: '#settings/dns/new', done: dnsProfiles.length > 0,
        note: dnsProfiles.length ? dnsProfiles.map((c) => c.name).join(', ') : 'ACME uses a DNS provider to validate names.',
      },
      {
        key: 'secure', label: 'Add a certificate to a system', href: '#secure', done: false, needs: hasSource ? '' : 'Needs a CA first. ACME also needs a DNS provider.',
        note: 'Choose a firewall or server. VERNIMP reads its certificates and renews the ones you choose.',
      },
      {
        key: 'connection', label: 'Connect a target', href: '#consumers/connections/new', done: connectionProfiles.length > 0,
        note: connectionProfiles.length ? connectionProfiles.map((c) => c.name).join(', ') : 'How VERNIMP reaches the firewall, gateway or server that will serve the certificate.',
      },
      {
        key: 'certificate', label: 'Define a certificate', href: '#certificates/new', done: certificates.length > 0,
        needs: hasSource ? '' : 'Needs a CA first. ACME also needs a DNS provider.',
        note: certificates.length ? certificates.map((c) => c.name).join(', ') : 'Choose the names it covers and which CA signs it.',
      },
      {
        key: 'consumer', label: 'Choose the system that gets the certificate', done: consumers.length > 0 && bindings > 0,
        href: '#secure' + (certificates.length === 1 ? '?certificate=' + encodeURIComponent(firstCert.id) : ''),
        note: consumers.length ? `${consumers.length} system${consumers.length === 1 ? '' : 's'}, ${bindings} place${bindings === 1 ? '' : 's'}` : 'VERNIMP shows what it uses today and puts the certificate there.',
      },
      {
        key: 'issue', label: manual ? 'Upload the signed certificate' : 'Issue the certificate', href: firstCert ? `#certificates/${firstCert.id}` : '#certificates', done: bindings ? issued.some((c) => c.totalBindings > 0) : issued.length > 0,
        needs: certificates.length ? '' : 'Needs a certificate first.',
        note: manual ? 'Have your CA sign the CSR and return the certificate and issuer chain.' : 'Open the certificate to review issuance and the selected places.',
      },
      {
        key: 'deliver', label: 'See it delivered and verified', done: !!passed,
        href: attempt ? `#consumers/${encodeURIComponent(attempt.consumerId)}` : firstCert?.totalBindings ? `#certificates/${encodeURIComponent(firstCert.id)}` : '#consumers',
        needs: issued.some((c) => c.totalBindings > 0) ? '' : 'Needs a current certificate with a place first.',
        note: setupDelivery(attempt ? byId.get(attempt.certificateId) : firstCert, attempt).note,
      },
    ].filter((s) => {
      // Until a certificate has a place, one flow does everything after the authority: system, certificate, order, delivery.
      if (s.key === 'secure' ? !guided : guided && !['ca', 'dns'].includes(s.key)) return false;
      if (s.key === 'ca' && (manual || firstCert?.source)) return false;
      if (s.key === 'dns') return (!caProfiles.length && !firstCert) || needsDNS;
      return true;
    });
    const next = steps.findIndex((s) => !s.done);
    steps.forEach((s, i) => (s.state = s.done ? 'done' : i === next ? 'next' : 'todo'));
    return { steps, established, done: next === -1, doneCount: steps.filter((s) => s.done).length, next: next === -1 ? null : steps[next] };
  }

  // The renewal rule of enrollment profiles (internal/scep checkSuccessors).
  const deviceRevocation = (c) => c.scepProfileId && V.ui.html`<p>A device enrolled this certificate and cannot renew with it any more. Certificates that it already renewed from this one stay valid, but cannot renew again unless you choose “Superseded” or Intune confirms the device. After a theft, revoke those too and also revoke open enrollment secrets of the device.</p>`;

  V.model = { ruleOf, stuckWindow, objectWord, readBackOnly, DEVICE_REPLACED, ENTRIES, entryOf, listHash, closing, finishedDelivery, deviceRevocation, versionTargets, versionProgress, noLiveCheck, storeInstalled, deliveryHold, bindingKinds, PLACE_LABELS, CATALOGUE_KINDS, STORE_KIND, isStore, isUnchecked, ownConsumer, ownConsumerName, consumerConflict, consumerConflictText, sharedOwnConsumers, placeLabel, windowsInspection, placePresence, bindingPlaces, whyText, STAGES, ACTIVE, PARKED, placeOf, bindingDelivery, dependencyEvidence, bindingVerified, bindingLabel, revokedVersions, afterReadBack, superseded, retryRestriction, nameBlockedBinding, issueRecovery, issueGuidance, canRetryJob, isActive, isParked, drifted, hasNoEndpoint, restoredUnverified, stages, deliveryLabel, openParts, redeliveryText, startsSoon, nextStep, heldStep, heldText, waitsForTime, latestDeliveries, CREDENTIAL_PARAM, canonicalHash, addressOf, connectionFor, setupDelivery, setupSteps };
  V.model.versionRollback = versionRollback;
  /** A delivery of the first version, or of one that replaced another. Imports select nothing. */
  const versionWords = V.model.versionWords = (d) => d.mode === 'import' ? '' : d.versionNumber > 1 ? 'Renewed version' : 'First version';
  /**
   * The renewals issued in the last days, one for each certificate and version. Every binding that a delivery of the
   * version covered decides, each by its newest delivery: delivered when all received it, verified when a live check
   * saw all of them, failed when one ended without it, replaced when a newer version was delivered where it did not
   * arrive. The newest version of a certificate counts without a delivery too (undelivered).
   */
  V.model.renewals = (deployments, certificates, now, days = 30) => {
    const recent = (at) => Date.parse(at) >= now - days * 864e5;
    const groups = new Map(), newest = new Map();
    for (const c of certificates)
      if (!c.source && c.currentVersion > 1 && recent(c.issuedAt)) groups.set(c.id + '|' + c.currentVersion, { places: new Map(), whole: new Set() });
    for (const d of deployments) {
      if (d.retired || versionWords(d) !== 'Renewed version') continue;
      const ids = d.bindings?.length ? d.bindings.map((b) => b.bindingId) : [''];
      for (const id of new Set([...ids, ''])) {
        const place = [d.certificateId, d.consumerId, id].join('|');
        newest.set(place, Math.max(newest.get(place) || 0, d.versionNumber));
      }
      if (!recent(d.issuedAt)) continue;
      const key = d.certificateId + '|' + d.versionNumber;
      if (!groups.has(key)) groups.set(key, { places: new Map(), whole: new Set() });
      const g = groups.get(key);
      // A delivery that has no plan yet stands for all bindings of its consumer.
      if (g.whole.has(d.consumerId)) continue;
      if (!d.bindings?.length) g.whole.add(d.consumerId);
      for (const id of ids) {
        const place = [d.certificateId, d.consumerId, id].join('|');
        if (!g.places.has(place)) g.places.set(place, d);
      }
    }
    const count = { total: groups.size, delivered: 0, verified: 0, failed: 0, replaced: 0, undelivered: 0 };
    for (const [key, { places }] of groups) {
      const version = Number(key.split('|')[1]);
      const states = [...places].map(([place, d]) => {
        const at = placeOf(d, place.split('|')[2]);
        if (at?.state === 'verified' || d.state === 'succeeded') return at?.state === 'verified' || (!at && d.verifiedAt) ? 'verified' : 'delivered';
        if (d.state === 'superseded' || newest.get(place) > version) return 'replaced';
        return isActive(d) ? 'open' : 'failed';
      });
      const has = (state) => states.includes(state);
      if (!states.length) count.undelivered++;
      else if (has('failed')) count.failed++;
      else if (has('open')) continue;
      else if (has('replaced')) count.replaced++;
      else { count.delivered++; if (!has('delivered')) count.verified++; }
    }
    return count;
  };
  /** Whether the private key can get to the system behind a connection. One that a computer made stays there. */
  V.model.keyReaches = (c, connectionId) => !c.source && (!c.keyDeliveryRestricted || (!!c.keyComputer?.id && c.keyComputer.id === connectionId));
  // The VERNIMP CA that issued a version. It stays the same when the certificate moves to another CA.
  V.model.versionIssuer = (c, v) => (v.caProfileId ? c.priorCAs?.find((p) => p.id === v.caProfileId) : c.issuingCa);
})();
