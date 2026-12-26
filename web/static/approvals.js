// Approvals: the production gate as the console shows it.
//
// An action on a production object (or one that sends a private key somewhere) is refused by the
// server unless an administrator has named it in an approval. This module is where a person takes
// that responsibility, so it works in one way everywhere:
//  - before an action is sent, the console asks the server what the action needs (approvals/preview);
//  - if an approval is needed and none covers it, the confirmation dialog becomes an approval dialog:
//    it names every object with its environment, says what kind of approval this is and for how long,
//    and uses the server's confirmation rules and the session's recent authentication when allowed;
//  - the approval is created, then the action is sent; if the action fails the dialog says whether
//    the approval was used or is still valid.
// Standing approvals (unattended renewal and delivery of one certificate) and the approvals screen
// live here too. The password is only ever a request body field: never stored, never in a URL, and
// cleared after every attempt.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, chip, when, ago, title, empty, panel, environment, date, may, roleReason, button, linkButton, openModal, closeModal, toast, clock, day, $ } = V.ui;
  const { api, model } = V;
  const views = (V.views = V.views || {});

  // ---- words ----------------------------------------------------------------------------------
  /** What each action the gate knows is called in a sentence. The keys are the server's. */
  const ACTION_WORDS = {
    issue: 'Order the certificate from the CA',
    first_delivery: 'Install a certificate on a system for the first time',
    force_renew: 'Force a new order of the certificate',
    adcs_resubmit: 'Resubmit the saved AD CS request',
    reissue_deliver: 'Renew and deliver the new version',
    renew: 'Renew the certificate by itself',
    deliver: 'Deliver a certificate version to a system',
    retry: 'Retry a job that stopped',
    rollback: 'Roll back a delivery',
    confirm_upload_not_applied: 'Confirm the upload was not applied',
    rollback_compensating: 'Roll back by itself when a check fails',
    import_only: 'Import a version without selecting it',
    retire_import: 'Remove a superseded certificate import',
    import_existing: 'Import an existing certificate and its private key',
    pair: 'Pair a certificate with a system',
    pin_change: 'Replace the pinned keys or CA certificate of a connection',
    credential_replace: 'Replace the credential of a connection',
    device_replace: 'Connect this device in place of the recorded one',
    confirm_worker: 'Confirm or reinstate the identity of a computer',
    enable_worker_delivery: 'Allow certificate delivery to a computer',
    initialize_binding: 'Set up one place for the first time',
    agent_update: 'Install the reviewed agent release on a computer',
    dns_test: 'Test a DNS provider',
    ca_activate: 'Activate a VERNIMP CA certificate',
    acme_revoke_version: 'Revoke an ACME certificate version',
    ca_revoke: 'Revoke an issued certificate version',
    ca_retire: 'Retire a VERNIMP CA for good',
    ca_policy_change: 'Change what a VERNIMP CA may issue',
    ca_template_logon: 'Allow Kerberos KDC authentication and smart card logon on a CA',
    certificate_delete: 'Delete the certificate and its private keys permanently',
    expired_key_erase: 'Erase the private keys of expired certificate versions',
    expired_retention: 'Delete expired production certificates on schedule',
    certificate_template_assign: 'Change the template version used by the selected certificates',
    acme_profile_activate: 'Activate an ACME enrollment profile',
    acme_eab_create: 'Create a production EAB credential',
    acme_grant_renew: 'Renew an ACME enrollment grant',
    acme_enroll: 'Enroll and renew through ACME',
    scep_grant_create: 'Approve enrollment through a SCEP or EST profile',
    scep_enroll: 'Enroll and renew through SCEP or EST',
    export_key: 'Download the private key for this certificate version',
    trust_root: 'Trust a root certificate on computers',
    untrust_root: 'Remove a root certificate from the trusted roots of computers',
  };
  /** Why an action needs an approval outside production too. An action without a sentence here gets no reason, never a wrong one. */
  const LEAD = {
    agent_update: (target) => html`This decides which program runs with administrator rights on ${target}, so it needs a named approval in every environment.`,
    device_replace: () => 'From then on the new device can receive the certificates and private keys of the recorded one, so this needs a named approval in every environment.',
    adcs_resubmit: () => 'The CA may already have issued a certificate for this request, and could now issue a second one. So this needs a named approval in every environment.',
    ca_activate: () => 'From then on VERNIMP can issue certificates from this CA, so this needs a named approval in every environment.',
    trust_root: () => 'A computer that trusts a root accepts every certificate of its CA, so this needs a named approval in every environment.',
  };
  /** The unattended actions a standing approval can allow, in the words of the person who gives it. */
  const STANDING_WORDS = {
    renew: ['Renew the certificate when it is due', 'Orders a new certificate from the CA without anyone present.'],
    deliver: ['Deliver each new version', 'Install the certificate on the selected destinations, including the private key where indicated.'],
    retry: ['Retry such a job when it stops', 'Resumes the same work with the same certificate. Never orders a new one.'],
    rollback_compensating: ['Roll back by itself if a delivery cannot be verified', 'Restores the previous selection and checks it again.'],
  };
  /** The Windows agents a standing approval names, when its CA uses others than the one chosen with it. */
  const agentsRow = (agents) => agents?.length > 0 && html`<div><dt>Requests sent by</dt><dd><ul class="plain">${agents.map((a) => html`<li>${a.name}</li>`)}</ul><small>An agent added later needs a new approval.</small></dd></div>`;
  /** An agent that cannot take the request now. The approval names this agent alone, so nothing happens until it can. */
  const agentNote = (agent) => agent?.text && html`<p class="notice">${agent.name} cannot take the request now. ${agent.text} The approved request waits for this agent.</p>`;
  const deliveryNotices = (notes) => notes?.map((note) => html`<p class="notice break">${note}</p>`);
  const approvedNotices = (preview, grant) => grant.actions?.includes('deliver') && deliveryNotices([...new Set((preview.bindings || [])
    .filter((b) => b.deliveryNotice && grant.bindingIds.includes(b.id)).map((b) => b.consumerName + ' — ' + b.deliveryNotice))]);
  const TYPE_WORDS = {
    agent_release: 'Agent release', device: 'Device', device_key: 'Key of the device', device_ca: 'CA certificate the device is trusted by',
    key_computer: 'Private key made on', certificate: 'Certificate', consumer: 'System', binding: 'Place', job: 'Job', connection_profile: 'Target connection',
    dns_profile: 'DNS provider', ca_profile: 'Certificate authority', deployment: 'Delivery', binding_place: 'Place', worker_host: 'Computer', renewal_job: 'Scheduled renewal', job_attempt: 'Job attempt',
    adoption_environment: 'Environment on adoption',
    windows_role: 'New Windows service role',
    binding_initialization: 'First setup',
    revocation_reason: 'Revocation reason',
    version: 'Certificate version',
    certificate_template_version: 'Template version',
    ca_certificate: 'CA certificate',
    ca_policy: 'New limits',
    acme_profile: 'ACME profile',
    scep_profile: 'SCEP or EST profile',
    adcs_template: 'AD CS template',
    scep_settings: 'Profile settings',
    enrollment_days: 'Duration',
    acme_account: 'ACME account',
    certificate_request: 'Certificate request',
    trust_root: 'Root certificate',
  };
  /** The server writes the place a pairing creates as the kind, a space and its parameters as JSON. */
  const placeName = (id, name) => {
    const at = String(id).indexOf(' ');
    const kind = at < 0 ? String(id) : id.slice(0, at);
    const params = at < 0 ? '{}' : id.slice(at + 1);
    const label = V.model?.PLACE_LABELS?.[kind] || name;
    if (label) {
      let values = [];
      try { values = Object.entries(JSON.parse(params) || {}).filter(([k, v]) => v !== '' && v != null && k !== V.model.CREDENTIAL_PARAM).map(([k, v]) => `${k.replace(/_/g, ' ')} ${v}`); } catch { /* shown as written below */ }
      return values.length ? `${label} · ${values.join(', ')}` : label;
    }
    return params === '{}' ? kind : `${kind} ${params}`;
  };
  /** How the server writes the production objects of a need ("certificate crt_x") mapped to a type. */
  const PRODUCTION_LABELS = [['CA profile', 'ca_profile'], ['ACME profile', 'acme_profile'], ['SCEP or EST profile', 'scep_profile'], ['connection profile', 'connection_profile'], ['DNS profile', 'dns_profile'], ['certificate', 'certificate'], ['consumer', 'consumer']];
  const parseProduction = (text) => {
    for (const [label, type] of PRODUCTION_LABELS) if (String(text).startsWith(label + ' ')) return { type, id: String(text).slice(label.length + 1) };
    return null;
  };
  const lcFirst = (text) => text.charAt(0).toLowerCase() + text.slice(1);
  const minutesInWords = (minutes) => {
    const unit = minutes % 1440 === 0 ? 'day' : minutes % 60 === 0 ? 'hour' : 'minute';
    const value = minutes / ({ day: 1440, hour: 60, minute: 1 }[unit]);
    return `${value === 1 ? 'one' : value} ${unit}${value === 1 ? '' : 's'}`;
  };

  /**
   * How long an approval lives. The API does not report these (see the console's API gaps), so they
   * are the server's own limits as written in internal/approval; the console always sends the length
   * it shows, and the server refuses one that is too long in its own words.
   */
  const LIMITS = { singleUseMinutes: 60, singleUseMaxMinutes: 24 * 60, standingDays: 30, standingMaxDays: 90 };

  // ---- names of objects -----------------------------------------------------------------------
  /** Who is who: the approval records a user id. Only an administrator may read the user list, so this is best effort and falls back to the id. */
  const people = new Map();
  async function loadPeople() {
    try {
      const { users } = await api.call('users');
      people.clear();
      for (const u of users) people.set(u.id, u.name);
    } catch (e) { /* not an administrator, or the list is unavailable: ids are shown as they are */ }
  }
  const person = (id) => people.get(id) || id;

  /** id -> name and environment, for the objects an approval can name. */
  async function lookup() {
    const map = new Map();
    const add = (type, list) => list.forEach((x) => map.set(type + ':' + x.id, { name: x.name, environment: x.environment }));
    const scoped = V.app.session?.user?.role === 'scoped';
    const routes = scoped ? ['certificates', 'consumers'] : ['certificates', 'consumers', 'caProfiles', 'dnsProfiles', 'connectionProfiles'];
    const [c, k, ca, dns, con] = await Promise.all(routes.map((n) => api.call(n)));
    add('certificate', c.certificates);
    add('consumer', k.consumers);
    if (!scoped) {
      // A host is named by its host name, never by its identifier. Best effort: without the list the name falls back.
      const hosts = await (api.isSample() ? Promise.resolve({ hosts: [] }) : api.call('hosts')).catch(() => ({ hosts: [] }));
      for (const h of hosts.hosts || []) map.set('worker_host:' + h.id, { name: h.hostname, environment: h.environment });
      add('ca_profile', [...ca.caProfiles, ...(ca.retired || [])]);
      add('dns_profile', dns.dnsProfiles);
      add('connection_profile', con.connectionProfiles);
      add('key_computer', con.connectionProfiles);
      // Best effort as well: a list that cannot be read must not take the names already found with it.
      const enrollment = (name) => (api.isSample() ? Promise.resolve({ profiles: [] }) : api.call(name)).catch(() => ({ profiles: [] }));
      const [acme, scep] = await Promise.all([enrollment('acmeProfiles'), enrollment('scepProfiles'), loadPeople().catch(() => {})]);
      add('acme_profile', acme.profiles || []);
      add('scep_profile', scep?.profiles || []);
    }
    return map;
  }

  /** The objects of a need as the dialog lists them: what the approval names, then what else is production. */
  function objectsOf(need, subjects, map) {
    const production = new Set((need.productionObjects || []).map(parseProduction).filter(Boolean).map((o) => o.type + ':' + o.id));
    const out = [];
    const seen = new Set();
    const push = (type, id, named) => {
      const key = type + ':' + id;
      if (seen.has(key)) return;
      seen.add(key);
      // A subject without an id stands for the one object of its type the server names (a delivery, a place).
      const given = (subjects || []).find((s) => s.type === type && (s.id === id || s.id === undefined));
      const known = map?.get(key);
      const env = production.has(key) ? 'production' : given?.environment || known?.environment || '';
      const name = given?.name || nameOf(map, type, id, need.templateVersionLabels);
      out.push({ type, id, name, unnamed: type === 'worker_host' && !given?.name && !known?.name, environment: env, production: production.has(key) || env === 'production', named });
    };
    for (const n of need.named || []) if (n.type !== 'reissue_scope') push(n.type, n.id, true);
    for (const key of production) push(key.slice(0, key.indexOf(':')), key.slice(key.indexOf(':') + 1), false);
    return out;
  }

  function caCertificate(id) {
    try {
      const target = JSON.parse(id);
      return html`<strong>Generation ${target.generation}</strong>
        <small>SHA-256 fingerprint ${V.ui.fingerprint(target.fingerprint)}</small>
        ${target.chainHash && html`<small>Parent chain SHA-256 ${V.ui.fingerprint(target.chainHash)}</small>`}
        ${target.keyChoice && html`<small>${target.keyChoice === 'reuse' ? 'Reuse the current key' : 'Use a new key'}</small>
          <small>CA certificate URL <code class="break">${target.issuerUrl}</code></small>
          <small>CRL URL <code class="break">${target.crlUrl}</code></small>`}`;
    } catch {
      return html`<code class="break">${id}</code>`;
    }
  }

  const agentRelease = (id) => {
    const [version, digest] = id.split(' sha256:');
    return html`<strong>Version ${version}</strong><small>SHA-256 <code class="break">${digest}</code></small>`;
  };

  const objectList = (objects) =>
    html`<ul class="approval-objects">
      ${objects.map(
        (o) => html`<li>
          <span class="approval-type">${TYPE_WORDS[o.type] || o.type}</span>
          ${o.type === 'agent_release' ? agentRelease(o.id) : o.type === 'ca_certificate' ? caCertificate(o.id) : html`<strong>${o.name}</strong>`}
          ${o.type === 'trust_root' && html`<small>SHA-256 ${V.ui.fingerprint(o.id)}</small>`}
          ${o.type === 'adoption_environment' ? '' : o.environment ? environment(o.environment) : ''}
          ${!o.named && html`<small>also involved, so this is a production action</small>`}
        </li>`,
      )}
    </ul>`;

  /** For a rollback: every place the delivery changed and what each is put back to, as the server says it. */
  const placesList = (places) =>
    places?.length
      ? html`<h4>What is put back</h4>
          <ul class="approval-objects" id="approval-places">
            ${places.map(
              (p) => html`<li>
                <span class="approval-type"><code>${placeName(p.kind + ' ' + JSON.stringify(p.params || {}))}</code></span>
                <span>${p.restores ? html`<code>${p.restores}</code> is selected again` : 'Nothing of VERNIMP’s was selected there before'}${p.current && html`, in place of <code>${p.current}</code>`}.</span>
                ${p.leakedKey && html`<small><strong>The private key of this certificate leaked.</strong> The alert stays open until it is revoked or expired.</small>`}
                ${p.controlChannel && html`<small><strong>This is the certificate of the connection VERNIMP uses to manage the system.</strong> It is checked live afterwards like every other place.</small>`}
              </li>`,
            )}
          </ul>`
      : '';

  // ---- the dialog -----------------------------------------------------------------------------
  const isAdmin = () => V.ui.role() === 'admin';

  /** The words for a refused or failed attempt to give an approval. */
  function approvalFailure(error) {
    if (error.unreachable) return 'No answer from the server. The outcome is unknown: the approval may have been given. Open the Approvals screen and look before trying again.';
    if (error.status === 429)
      return `Too many attempts from this computer.${error.retryAfter ? ` Wait ${error.retryAfter} seconds,` : ' Wait a little,'} then try again. Nothing was approved and nothing was done.`;
    if (error.status === 403) return `The approval was refused. ${V.forms.plain(error.message)} Nothing was approved and nothing was done.`;
    return `${V.forms.plain(error.message) || 'The approval was not given.'} Nothing was approved and nothing was done.`;
  }

  /**
   * One action behind one dialog. Resolves with the action's result once it was sent and accepted, or
   * with V.forms.CANCELLED when the person backed out. `question` is the /approvals/preview question;
   * without it the dialog is a plain confirmation.
   *
   * @param {object} spec heading, body, confirm, tone, acknowledge, question, subjects, confirmObject,
   *   details (async (map) => markup), revalidate (optional read before approval and dispatch in the dialog),
   *   request (root) => [endpoint, options], done, after, hasKey, showResult, unknown (the result when no answer came),
   *   silentWhenFree (sends without this dialog when no approval is needed; errors go to the caller), fromDialog (the caller's
   *   own dialog was the confirmation: it is closed and `done` shown),
   *   discard (clears a credential: the dialog then never sends twice), again ({ label, run } after a refusal of such a one)
   */
  const silentKey = api.keyed();
  /**
   * The server's own preview of the action. Only where it says the action is not one its preview knows
   * does the spec's own statement of the need (fallbackNeed) stand in; any other refusal is the answer.
   */
  async function askServer(spec) {
    try {
      return await api.call('approvalPreview', { body: spec.selectedQuestion?.() || spec.question });
    } catch (error) {
      if (spec.fallbackNeed && error.status === 400 && /not one the gate knows/i.test(error.message)) return spec.fallbackNeed();
      throw error;
    }
  }
  function perform(spec) {
    if (!spec.silentWhenFree || !spec.question || api.isSample()) return dialog(spec);
    // Asked first: when the server says nothing is needed, the person's own form is the confirmation
    // and no dialog is shown. Any doubt (the question failed) opens the dialog, which says so.
    return (async () => {
      // While the server answers, the caller's dialog can be closed or give way to another one. That one stays.
      const content = spec.fromDialog && $('#modal-body').firstElementChild;
      const gone = () => !!content && !($('#modal').open && content.isConnected);
      let need;
      try {
        need = await api.call('approvalPreview', { body: spec.question });
      } catch {
        return gone() ? V.forms.CANCELLED : dialog(spec);
      }
      if (gone()) return V.forms.CANCELLED;
      if (need.required !== 'none' || spec.followUp || need.deliveryNotices?.length) return dialog(spec);
      if (spec.prepareOnly) return need;
      const [name, options] = spec.request(document.body);
      const result = await api.call(name, { ...options, idempotencyKey: spec.hasKey === false ? undefined : silentKey([options.params, options.body], name) });
      silentKey.forget([options.params, options.body], name);
      if (gone()) { toast(spec.done); V.app.reload(); return result; }
      if (spec.fromDialog) { closeModal(); toast(spec.done); }
      if (spec.after) await spec.after(result);
      return result;
    })();
  }

  function dialog(spec) {
    const CANCELLED = V.forms.CANCELLED;
    const primary = spec;
    return new Promise((resolve) => {
      const keyFor = api.keyed();
      const state = { phase: 'checking', need: null, map: null, objects: [], details: null, typed: '', acknowledged: false, error: '', cause: null, aftermath: '', approved: null, busy: false, sequence: 0 };
      let settled = false, own = null;
      const modal = $('#modal');
      // Every dialog of the page is the same element. This one is there only while its own form is.
      const here = () => modal.open && (!own || own.isConnected);

      const settle = (value) => {
        if (settled) return;
        settled = true;
        spec.discard?.();
        modal.removeEventListener('close', onClose);
        resolve(value);
      };
      function onClose() {
        // A dialog that was closed just before this one opened reports it only now.
        if (settled || here()) return;
        if (V.app.expired) return settle(CANCELLED); // reopen to review with the next session
        if (!modal.open) put($('#modal-body'), ''); // else another dialog has it now
        settle(CANCELLED);
      }
      function stopSensitiveAttempt(message, approvalId) {
        spec.discard();
        if (settled) return;
        if (V.app.expired || !here()) {
          if (V.app.expired || !modal.open) closeModal();
          settle(CANCELLED);
          return;
        }
        put($('#modal-body'), html`<h2 id="modal-title">${spec.heading}</h2>
          <p class="error-text" role="alert">${message}</p>
          <p>The new credential was cleared from this dialog. Check ${spec.subjects?.[0]?.name || 'the connection'} before starting again.${approvalId && html` <a href="#approvals">View approvals</a>`}</p>
          <div class="dialog-footer"><button type="button" id="action-cancel">Close</button>${spec.again && html`<button type="button" class="primary" id="action-again">${spec.again.label}</button>`}</div>`);
        $('#action-cancel').onclick = closeModal;
        if (spec.again) $('#action-again').onclick = () => { closeModal(); spec.again.run(); };
        $('#action-cancel').focus();
        settle(CANCELLED);
      }

      const needs = () => state.phase === 'needs' || state.phase === 'nonadmin';
      const confirmLabel = () => spec.approvalOnly
        ? (state.phase === 'needs' ? 'Grant approval' : 'Close')
        : (state.phase === 'needs' ? `Approve${/ and /.test(spec.confirm) ? ',' : ' and'} ${lcFirst(spec.confirm)}` : spec.confirm);

      function confirmTarget() {
        const wanted = spec.confirmObject && state.objects.find((o) => o.type === spec.confirmObject.type && o.id === spec.confirmObject.id);
        return wanted || state.objects.find((o) => o.production && o.named) || state.objects.find((o) => o.production) || state.objects[0];
      }

      const actionRule = () => spec.confirmationAction || state.need?.action || spec.question?.action;
      const typedName = () => !spec.prepareOnly && V.confirm.rule(state.session, actionRule()).typedName;
      const expectedName = () => spec.typedTarget || confirmTarget()?.name;
      const proof = () => V.confirm.recent(state.session, actionRule());
      const typedField = () => html`<div class="field approval-confirm">
        <label for="approval-confirm">Type <strong class="approval-expected">${expectedName()}</strong> to confirm</label>
        <input id="approval-confirm" autocomplete="off" value="${state.typed}" aria-describedby="approval-confirm-error" aria-required="true" />
        <p class="field-error" id="approval-confirm-error" role="alert"></p></div>`;

      function kindText() {
        const standing = state.need.required === 'standing_or_single_use';
        const lifetime = minutesInWords(state.need.limits?.singleUse?.defaultMinutes || LIMITS.singleUseMinutes);
        if (state.need.reissue) return html`<p>This approval covers one reissue and expires after ${lifetime} if the reissue has not started.</p>`;
        return html`<p class="approval-kind"><strong>Single-use approval</strong> · Valid for ${lifetime} · Covers only the objects listed above.</p>
          <details class="destination" data-detail="approval-kind"><summary>Approval details</summary>
            <p>It is for this one action on exactly the objects above and nothing else. It can be used once, and it ends ${lifetime} after you give it, used or not.
            ${standing && html`It is spent when VERNIMP starts the action; if that action is then retried or rolled back by itself, the retry runs under the same approval.`}</p>
          </details>
          ${standing && spec.question?.certificateId && html`<p class="muted">For renewals and deliveries that happen when nobody is present, give a <a href="#certificates/${spec.question.certificateId}">standing approval on the certificate</a> instead.</p>`}`;
      }

      function section() {
        const { phase, need } = state;
        if (phase === 'checking') return html`<p class="muted" id="approval-status" role="status">Checking whether this needs an approval…</p>`;
        if (phase === 'unknown')
          return html`<section class="approval approval-problem" aria-labelledby="approval-heading">
            <h3 id="approval-heading">The console could not find out whether this needs an approval</h3>
            <p class="error-text" role="alert">${state.error}</p>
            <button type="button" id="approval-recheck">Check again</button>
          </section>`;
        if (phase === 'free') {
          if (spec.detailsRequired && state.details) return html`<div class="approval-details">${state.details}</div>`;
          return spec.approvalOnly ? html`<p>This action no longer requires approval.</p>` : placesList(need?.places);
        }
        const details = state.details;
        const head = html`<h3 id="approval-heading">${phase === 'covered' ? 'Approved' : 'Approval needed'} ${need.production && V.ui.label('Production', 'warning')}</h3>`;
        if (phase === 'covered')
          return html`<section class="approval approval-covered" aria-labelledby="approval-heading">
            ${head}
            <p>${need.coveredByKind === 'standing'
                ? html`A <strong>standing approval</strong> (<a href="#approvals">${need.coveredBy}</a>) covers this action.`
                : ['retire_import', 'retry'].includes(need.action) && spec.question?.action === 'retry' && need.message
                  ? html`${need.message} <a href="#approvals">View approvals</a>`
                  : html`A <strong>single-use approval</strong> (<a href="#approvals">${need.coveredBy}</a>) covers this. Starting the action uses it up.`}</p>
            ${objectList(state.objects)}
            ${agentNote(need.enrollmentAgent)}
            ${placesList(need.places)}
            ${state.aftermath && html`<p class="approval-aftermath" role="status">${state.aftermath}</p>`}
            ${details && html`<div class="approval-details">${details}</div>`}
          </section>`;
        // A host without a known name is not put into the sentence; the consumer it serves names the system instead.
        const hostName = state.objects.find((o) => o.type === 'worker_host' && !o.unnamed)?.name;
        const target = hostName || state.objects.find((o) => o.type === 'consumer')?.name || 'this system';
        const unassigned = state.objects.some((o) => o.type === 'adoption_environment') || spec.question?.adoptionEnvironment;
        const lead = need.production
          ? html`<p class="approval-lead"><strong>This changes something in production.</strong> VERNIMP does nothing until an administrator has named exactly this in an approval.</p>`
          : need.action === 'pair' && state.objects.some((o) => o.type === 'key_computer')
            ? html`<p class="approval-lead"><strong>Named approval required.</strong> ${target} makes the private key of this certificate and never sends it. Where a certificate goes needs a single-use approval in every environment.</p>`
          : need.action === 'pair'
            ? html`<p class="approval-lead"><strong>Private-key approval required.</strong> Pairing allows ${target} to receive this certificate’s private key, so VERNIMP requires a single-use approval in every environment.</p>`
            : need.action === 'enable_worker_delivery'
              ? html`<p class="approval-lead"><strong>Private-key approval required.</strong> Allowing delivery lets ${target} receive certificates and their private keys, so VERNIMP requires a named approval.</p>`
              : need.action === 'confirm_worker' && unassigned
                ? html`<p class="approval-lead"><strong>Named approval required.</strong> This computer comes from a network that belongs to no environment, so adopting it always needs a named approval.</p>`
                : html`<p class="approval-lead"><strong>Named approval required.</strong> ${LEAD[need.action]?.(target) || 'VERNIMP does nothing until an administrator has named exactly this in an approval.'}</p>`;
        const technical = html`<details class="destination approval-technical" data-detail="approval-technical"><summary>Technical details</summary>
          ${need.message && html`<p class="muted">The server’s reason: ${need.message}</p>`}
          <ul class="plain">${(need.named || []).map((n) => html`<li><code class="break">${n.type}: ${n.id ?? ''}</code></li>`)}</ul>
          ${state.need.declared && html`<p class="muted">The server’s preview does not know this action yet. The console states the approval the server enforces when the action is sent; it never assumes less.</p>`}</details>`;
        const tail =
          phase === 'nonadmin'
            ? html`<p class="notice approval-nonadmin">An administrator has to give this approval. You are signed in as ${V.ui.role() === 'operator' ? 'an operator' : 'a viewer'}, so you cannot. Ask an administrator to open this page and do the same; the Approvals screen then shows what was given.</p>`
            : html`<div class="field">
                  <label for="approval-reason">Reason <span class="field-flag">optional</span></label>
                  <input id="approval-reason" autocomplete="off" maxlength="500" aria-describedby="approval-reason-hint" />
                  <p class="hint" id="approval-reason-hint">Recorded in Approvals and History.</p>
                </div>
                ${proof() ? V.confirm.recentNote(proof()) : V.confirm.microsoft()
                  ? V.confirm.note()
                  : html`<div class="field">
                      <label for="approval-password">${V.confirm.passwordName()}, to approve it <span class="field-flag">required</span></label>
                      <input id="approval-password" type="password" autocomplete="new-password" spellcheck="false" autocapitalize="off" aria-describedby="approval-password-hint approval-password-error" aria-required="true" />
                      <p class="hint" id="approval-password-hint">It is sent once, never stored, and never shown.</p>
                      <p class="field-error" id="approval-password-error" role="alert"></p>
                    </div>`}`;
        return html`<section class="approval approval-needed" aria-labelledby="approval-heading">
          ${head}
          ${!need.reissue && html`${lead}
            <h4>What you are approving</h4>
            <p class="approval-action"><strong>${ACTION_WORDS[need.action] || need.action}.</strong></p>`}
          ${objectList(state.objects)}
          ${agentNote(need.enrollmentAgent)}
          ${placesList(need.places)}
          ${details && html`<div class="approval-details">${details}</div>`}
          ${state.aftermath && html`<p class="approval-aftermath" role="status">${state.aftermath}</p>`}
          ${kindText()}
          ${technical}
          ${tail}
        </section>`;
      }

      function markup() {
        const heading = needs() ? `Approve: ${spec.heading}` : spec.heading;
        return html`<form id="action-form" class="approval-dialog" novalidate>
          <h2 id="modal-title">${heading}</h2>
          ${spec.body}
          ${!['checking', 'unknown'].includes(state.phase) && deliveryNotices(state.need?.deliveryNotices)}
          ${section()}
          ${typedName() && ['needs', 'covered', 'free'].includes(state.phase) && typedField()}
          ${spec.acknowledge && html`<label class="check"><input type="checkbox" id="acknowledge" ${state.acknowledged && html`checked`} /><span>${spec.acknowledge}</span></label>`}
          ${api.isSample() && html`<p class="notice">Sample data: confirming sends nothing.</p>`}
          ${state.recovery
            ? html`<div class="notice" role="alert" id="action-error" tabindex="-1"><p><strong>${state.recovery.message}</strong></p>${state.recovery.detail && html`<p>${state.recovery.detail}</p>`}</div>`
            : html`<p class="error-text" id="action-error" role="alert" tabindex="-1">${state.error && state.phase !== 'unknown' && !state.cause ? state.error : ''}</p>
              ${state.cause && state.phase !== 'unknown' && html`<div role="alert">${V.causes.block(state.cause, { step: false })}</div>`}`}
          <div class="dialog-footer">
            <button type="button" id="action-cancel">${state.phase === 'nonadmin' || state.recovery ? 'Close' : 'Cancel'}</button>
            ${state.recovery ? (state.recovery.action?.href
                ? html`<a class="button primary" id="action-recover" href="${state.recovery.action.href}">${state.recovery.action.label}</a>`
                : state.recovery.action && html`<button type="button" class="primary" id="action-recover">${state.recovery.action.label}</button>`)
              : html`${primary.alternative && state.phase !== 'nonadmin' && html`<button type="button" id="action-alternative" ${state.busy && html`disabled`}>${spec === primary ? primary.alternative.label : primary.confirm}</button>`}
            ${state.phase !== 'nonadmin' && html`<button type="submit" class="${spec.tone || 'primary'}" id="action-submit" ${submitDisabled() && html`disabled`}>${confirmLabel()}</button>`}`}
          </div>
        </form>`;
      }
      const submitDisabled = () => state.busy || !!state.recovery || ['checking', 'unknown'].includes(state.phase) ||
        (spec.detailsRequired && !state.detailsLoaded) || (!!spec.acknowledge && !state.acknowledged);

      /** Draws the dialog again, keeping what was typed or chosen in the page's own controls. */
      function draw({ focus = '' } = {}) {
        if (!here()) return settle(CANCELLED); // a late answer never draws over the dialog that came after
        const body = $('#modal-body');
        const kept = {};
        body.querySelectorAll('select[id], input[id]:not([type=password]), textarea[id]').forEach((el) => {
          if (el.id !== 'approval-confirm') kept[el.id] = el.type === 'checkbox' ? el.checked : el.value;
        });
        const typed = $('#approval-confirm', body);
        if (typed) state.typed = typed.value;
        const acknowledge = $('#acknowledge', body);
        if (acknowledge) state.acknowledged = acknowledge.checked;
        const had = document.activeElement?.id;
        // A wait for a sign-in at Microsoft outlives the redraw.
        const waiting = $('.sign-in-wait', body);
        put(body, markup());
        own = $('#action-form', body);
        if (waiting) $('.dialog-footer', body)?.before(waiting);
        for (const [id, value] of Object.entries(kept)) {
          const el = document.getElementById(id);
          if (!el || id === 'acknowledge') continue;
          if (el.type === 'checkbox') el.checked = value;
          else el.value = value;
        }
        bind();
        const target = focus || (had && document.getElementById(had) ? had : '');
        // An action that sends private keys has no default button: Enter right after opening confirms nothing.
        // Focus starts on the heading; Tab reaches Cancel before the confirm button.
        // A redraw (details read, a recheck) keeps that: the heading it had is focused again, never the confirm button.
        const title = (spec.noDefault || spec.readFirst || state.need?.deliveryNotices?.length) && ['action-submit', 'modal-title'].includes(target) && document.getElementById('modal-title');
        if (title) { title.tabIndex = -1; title.focus(); }
        else if (target) document.getElementById(target)?.focus();
      }

      function bind() {
        const root = $('#modal-body');
        $('#action-cancel', root).onclick = () => {
          closeModal();
          settle(CANCELLED);
        };
        $('#acknowledge', root)?.addEventListener('change', (event) => {
          state.acknowledged = event.target.checked;
          $('#action-submit', root).disabled = submitDisabled();
        });
        $('#approval-recheck', root)?.addEventListener('click', () => check());
        // A deterministic refusal offers its way out. One dialog at a time: this one closes first.
        $('#action-recover', root)?.addEventListener('click', (event) => {
          const run = state.recovery?.action?.run;
          closeModal();
          settle(CANCELLED);
          if (run) {
            event.preventDefault();
            run();
          }
        });
        $('#action-alternative', root)?.addEventListener('click', () => {
          spec = spec === primary ? { ...primary, ...primary.alternative } : primary;
          state.approved = null;
          check();
        });
        if (spec.detailsOn)
          $(spec.detailsOn, root)?.addEventListener('change', () => {
            state.details = null;
            if (spec.selectedQuestion) return check(spec.detailsOn.slice(1));
            loadDetails();
          });
        $('#action-form', root).onsubmit = (event) => {
          event.preventDefault();
          if (submitDisabled()) return;
          if (root.querySelector('[data-lossy-rollback]:not(:checked)')?.reportValidity() === false) return;
          submit();
        };
        $('#approval-confirm', root)?.addEventListener('input', () => ($('#approval-confirm-error', root).textContent = ''));
      }

      /** `keep` is the control that a person is still using. It has the focus again afterwards. */
      async function check(keep) {
        const token = ++state.sequence;
        state.recovery = null;
        state.phase = 'checking';
        state.error = '';
        state.detailsLoaded = false;
        draw();
        if ((!spec.question && !spec.declaredNeed) || api.isSample()) {
          if (spec.confirmationAction && !api.isSample()) {
            try { state.session = await api.call('session'); }
            catch (error) {
              state.phase = 'unknown';
              state.error = V.forms.explain(error, { write: false });
              return draw({ focus: 'approval-recheck' });
            }
          }
          state.phase = 'free';
          draw({ focus: 'action-submit' });
          if (spec.detailsRequired) await loadDetails();
          return;
        }
        try {
          const [need, map, session] = await Promise.all([spec.declaredNeed || askServer(spec), lookup().catch(() => new Map()), api.call('session')]);
          if (token !== state.sequence || settled) return;
          if (spec.approvalOnly?.renewalJob) {
            await checkRenewal(spec.question, need, spec.approvalOnly.renewalJob);
            if (token !== state.sequence || settled) return;
          } else if (spec.approvalOnly) {
            const named = (need.named || []).map((ref) => `${ref.type}:${ref.id}`).sort();
            if (need.action !== spec.question.action || JSON.stringify(named) !== JSON.stringify(spec.approvalOnly.objects)) {
              throw new api.ApiError('The approval scope changed. Retry the tool to get a new approval link.');
            }
          }
          state.need = need;
          state.session = session;
          state.map = map;
          state.objects = objectsOf(need, spec.subjects, map);
          if (state.approved && spec.question?.action === 'reissue_deliver') {
            state.need = { ...need, coveredBy: state.approved.id, coveredByKind: 'single_use' };
            state.phase = 'covered';
          } else if (need.required === 'none') state.phase = 'free';
          else if (need.covered) state.phase = 'covered';
          else state.phase = isAdmin() ? 'needs' : 'nonadmin';
        } catch (error) {
          if (token !== state.sequence || settled) return;
          if (spec.discard) return stopSensitiveAttempt(V.forms.explain(error, { write: false }));
          if (error.status === 401) return;
          state.phase = 'unknown';
          state.error = V.forms.explain(error, { write: false });
          return draw({ focus: 'approval-recheck' });
        }
        draw({ focus: keep && document.getElementById(keep) ? keep : spec.readFirst || state.need?.deliveryNotices?.length ? 'modal-title' : typedName() ? 'approval-confirm' : state.phase === 'needs' && !proof() && !V.confirm.microsoft() ? 'approval-password' : 'action-submit' });
        if (state.phase !== 'free' || spec.detailsRequired) await loadDetails();
      }

      /** Reads what the action would change; again whenever the control named by detailsOn changes. */
      async function loadDetails() {
        if (!spec.details) return;
        const detailToken = state.detailSequence = (state.detailSequence || 0) + 1;
        const approvalToken = state.sequence;
        state.detailsLoaded = false;
        if (spec.detailsRequired) $('#action-submit', $('#modal-body'))?.setAttribute('disabled', '');
        let details, loaded = false;
        try {
          details = await spec.details(state.map, state.need);
          loaded = true;
        } catch (error) {
          details = html`<p class="error-text">The current state of the system could not be read: ${V.forms.explain(error, { write: false })}</p>`;
        }
        if (detailToken !== state.detailSequence || approvalToken !== state.sequence || settled) return;
        state.details = details;
        state.detailsLoaded = loaded;
        draw();
      }

      /** Says whether the approval that was given is still usable after the action failed. */
      async function aftermathOf(id) {
        try {
          const { approvals } = await api.call('approvals');
          const a = approvals.find((x) => x.id === id);
          if (!a) return `The approval ${id} was given but the server no longer lists it.`;
          if (a.state === 'used') return state.need?.action === 'agent_update'
            ? `The approval ${id} was used. Check the page of the computer for the agent update.`
            : `The approval ${id} was used up by this request. If the action did start, it is on the Jobs screen; if not, a new approval is needed.`;
          if (a.state === 'active') return a.action === 'agent_update'
            ? `The approval ${id} is valid only for the version and SHA-256 it names, until ${V.ui.dateTime(a.expiresAt)}.`
            : `The approval ${id} was given and is still valid until ${V.ui.dateTime(a.expiresAt)}. Pressing the button again uses it; you will not be asked to approve it again.`;
          return `The approval ${id} is now ${a.state}.`;
        } catch {
          return `The approval ${id} was given, but the console could not read back whether it was used. Look at the Approvals screen before approving again.`;
        }
      }

      async function send() {
        if (spec.prepareOnly) {
          closeModal();
          settle(state.need || {});
          return;
        }
        if (spec.revalidate) {
          await spec.revalidate();
          if (settled || !here()) return;
        }
        const root = $('#modal-body');
        const [name, options] = spec.request(root, state.approved);
        if (typedName()) options.body = { ...options.body, typedName: state.typed };
        const hasKey = spec.hasKey !== false;
        let result;
        try {
          result = await api.call(name, { ...options, idempotencyKey: hasKey ? keyFor([options.params, options.body], name) : undefined });
        } finally {
          if (spec.discard) options.body = undefined;
        }
        if (settled || !here()) return;
        if (spec.followUp) {
          modal.removeEventListener('close', onClose);
          const closed = new Promise((done) => modal.addEventListener('close', done, { once: true }));
          try {
            await spec.followUp(result);
            if (modal.open) await closed;
          } finally {
            settle(result);
          }
          return;
        }
        if (spec.showResult) {
          put($('#modal-body'), html`<div class="approval-result"><h2 id="modal-title">${spec.heading}</h2>${spec.showResult(result)}
            <div class="dialog-footer"><button type="button" id="action-cancel" class="primary">Close</button></div></div>`);
          $('#action-cancel').onclick = closeModal;
          $('#action-cancel').focus();
          settle(result);
          if (spec.after) await spec.after(result);
          return;
        }
        closeModal();
        if (spec.done) toast(spec.done);
        settle(result);
        if (spec.after) await spec.after(result);
      }

      async function submit() {
        const root = $('#modal-body');
        state.error = '';
        state.cause = null;
        const message = (text) => {
          $('#action-error', root).textContent = text;
        };
        state.typed = $('#approval-confirm', root)?.value.trim() || '';
        if (typedName() && state.typed.toLowerCase() !== String(expectedName() || '').toLowerCase()) {
          $('#approval-confirm-error', root).textContent = `Type the name exactly as shown: ${expectedName()}.`;
          $('#approval-confirm', root).focus();
          return;
        }
        if (state.phase === 'needs') {
          const microsoft = V.confirm.microsoft();
          const recent = $('[data-confirmed]', root);
          const password = $('#approval-password', root)?.value || '';
          const reason = ($('#approval-reason', root)?.value || '').trim();
          if (!recent && !microsoft && !$('#approval-password', root)) {
            draw({ focus: 'approval-password' });
            return;
          }
          if (!recent && !microsoft && !password) {
            $('#approval-password-error', root).textContent = 'Type your password to approve this.';
            $('#approval-password', root).focus();
            return;
          }
          state.busy = true;
          $('#action-submit', root).disabled = true;
          let approval;
          try {
            const request = { kind: 'single_use', action: state.need.action, objects: state.need.named, expiresInMinutes: state.need.limits?.singleUse?.defaultMinutes || LIMITS.singleUseMinutes };
            if (state.need.policyVersion) request.policyVersion = state.need.policyVersion;
            // A reason is kept only when a person typed one: the heading of the dialog says nothing the approval does not.
            if (reason) request.reason = reason.slice(0, 500);
            if (spec.approvalOnly?.renewalJob) request.renewalJobId = spec.approvalOnly.renewalJob;
            const guard = event => event.preventDefault();
            const cancel = $('#action-cancel', root);
            approval = await V.confirm.guarded({ covered: !!recent, values: { ownPassword: password }, passwordAs: 'password', route: 'reauthApproval',
              body: request, host: $('#action-form', root), unchanged: '' }, async (proof) => {
              if (settled || !here()) return CANCELLED;
              const body = { ...request, ...proof };
              await spec.revalidate?.();
              if (settled || !here()) return CANCELLED;
              if (spec.approvalOnly?.renewalJob) {
                cancel.disabled = true;
                modal.addEventListener('cancel', guard);
              }
              try {
                return await api.call('createApproval', { body, idempotencyKey: keyFor(body, 'approval') });
              } finally {
                modal.removeEventListener('cancel', guard);
                if (cancel) cancel.disabled = false;
              }
            });
          } catch (error) {
            state.busy = false;
            const passwordInput = $('#approval-password', root);
            if (passwordInput) passwordInput.value = '';
            if (spec.discard) return stopSensitiveAttempt(approvalFailure(error));
            if (settled || error.status === 401) return; // the shell asks for the sign-in
            $('#action-submit', root).disabled = submitDisabled();
            // A refused password is said once, at the cleared password field, and the focus goes back into it.
            if (passwordInput && error.status === 403 && /\bpassword is wrong\b/i.test(error.message || '')) {
              message('');
              $('#approval-password-error', root).textContent = `${approvalFailure(error)} Type it again.`;
              passwordInput.setAttribute('aria-invalid', 'true');
              passwordInput.addEventListener('input', () => {
                passwordInput.removeAttribute('aria-invalid');
                $('#approval-password-error', root).textContent = '';
              }, { once: true });
              passwordInput.focus();
              return;
            }
            message(approvalFailure(error));
            ($('#approval-password', root) || $('#action-submit', root))?.focus();
            return;
          }
          if (settled || !here()) return; // cancel while the password check was in flight
          if (approval === CANCELLED) {
            state.busy = false;
            const again = $('#action-submit', root);
            if (again) again.disabled = submitDisabled();
            return;
          }
          const passwordInput = $('#approval-password', root);
          if (passwordInput) passwordInput.value = '';
          state.approved = approval;
        } else {
          state.busy = true;
          $('#action-submit', root).disabled = true;
        }
        try {
          if (spec.approvalOnly) {
            closeModal();
            if (state.approved) toast(spec.approvalOnly.renewalJob ? 'Renewal approved once. The scheduler checks for approval automatically.' : 'Approval granted. Retry the original MCP tool call.');
            settle(state.approved || CANCELLED);
            return;
          }
          await send();
        } catch (error) {
          state.busy = false;
          if (error.unreachable && spec.unknown) { // the caller reads what happened before anything is offered again
            closeModal();
            settle(spec.unknown);
            return;
          }
          if (spec.discard) return stopSensitiveAttempt(error.unreachable
            ? 'No answer from the server. The credential may have changed.' : V.forms.explain(error), state.approved?.id || state.need?.coveredBy);
          if (error.status === 401) {
            $('#action-submit', $('#modal-body'))?.removeAttribute('disabled');
            return;
          }
          const failure = V.forms.explain(error);
          const approvedId = state.approved?.id;
          const recovery = !error.unreachable && spec.recover?.(error) || null;
          state.error = failure;
          state.cause = error.cause || null; // a failed sign-in at the target says why, in the same words as everywhere else
          state.aftermath = '';
          if (approvedId) state.aftermath = await aftermathOf(approvedId);
          if (settled) return;
          await check();
          state.error = failure;
          state.cause = error.cause || null;
          state.recovery = recovery;
          draw({ focus: recovery?.action ? 'action-recover' : recovery ? 'action-cancel' : 'action-submit' });
        }
      }

      modal.addEventListener('close', onClose);
      own = $('#action-form', openModal(markup(), { wide: !!spec.wide }));
      bind();
      check();
    });
  }

  // ---- standing approvals: what they are, and giving one ---------------------------------------
  const standingOf = (approvals, certificateId) =>
    approvals.filter((a) => a.kind === 'standing' && a.certificateId === certificateId && a.state === 'active' && !a.supersededBy);
  const SOON_DAYS = 14;
  const soon = (approval) => !!approval.expiresAt && Date.parse(approval.expiresAt) - clock.now() <= SOON_DAYS * day;

  function endsBeforeRenewal(end, c) {
    const renewal = c.renewalStartsAt || c.approvalNeededBy;
    if (c.paused || !end || !renewal || Date.parse(end) > Date.parse(renewal)) return '';
    const format = date(end) === date(renewal) ? V.ui.dateTime : date;
    const whenItEnds = Date.parse(end) === Date.parse(renewal) ? 'when the renewal starts' : 'before the renewal';
    return `This approval ends on ${format(end)}, ${whenItEnds} on ${format(renewal)}. This approval will not cover work at that time.`;
  }

  const standingChanges = (a) => html`
    ${a.expiresAt && button('Remove end date…', { action: 'confirm-standing-approval', data: { id: a.id, 'remove-end-date': 'true' }, allowed: isAdmin(), reason: roleReason('manage') })}
    ${a.approverDisabled && button('Re-confirm…', { action: 'confirm-standing-approval', data: { id: a.id }, allowed: isAdmin(), reason: roleReason('manage') })}`;

  const actionList = (actions) => html`<ul class="plain">${actions.map((a) => html`<li>${(STANDING_WORDS[a] && STANDING_WORDS[a][0]) || ACTION_WORDS[a] || a}</li>`)}</ul>`;

  // A parked scheduled order can use one renewal grant. It cannot authorize
  // a retry, a force renewal, an installation or future unattended deliveries.
  function pendingRenewal(c, j) {
    return !!(isAdmin() && c && !c.source && !c.paused && c.renewalSource !== 'manual' &&
      j?.id && j.kind === 'issue' && j.subjectType === 'certificate' && j.subjectId === c.id &&
      !j.approvalId && j.state === 'needs_attention' && j.approvalQuestion?.action === 'standing' &&
      j.approvalQuestion.certificateId === c.id && model.canRetryJob(j, null, c.adcsRequest));
  }

  function awaitingRenewal(c, j, approvals = []) {
    return !!(j?.state === 'needs_attention' && j.subjectId === c.id && approvals.some(a =>
      a.kind === 'single_use' && a.action === 'renew' && a.state === 'active' && !a.approverDisabled &&
      a.objects?.some(ref => ref.type === 'renewal_job' && ref.id === j.id) &&
      a.objects.some(ref => ref.type === 'certificate' && ref.id === c.id)));
  }

  function admittedRenewal(c, j, approvals) {
    return !!(j?.approvalId && j.kind === 'issue' && j.subjectType === 'certificate' && j.subjectId === c.id &&
      ['queued', 'running'].includes(j.state) && approvals.some(a =>
        a.kind === 'single_use' && a.action === 'renew' && a.id === j.approvalId && a.state === 'used' && a.usedBy === j.id));
  }

  function renewalButton(c, j) {
    if (!pendingRenewal(c, j)) return '';
    return button('Approve this renewal once…', { action: 'renew-once', data: { id: c.id, job: j.id }, tone: 'primary' });
  }

  V.actions.register('renew-once', async el => {
    const { id, job } = el.dataset;
    if (!isAdmin() || !id || !job) return;
    const result = await perform({
      heading: 'Approve one scheduled renewal',
      body: html`<p>On its next pass, the scheduler can use this approval for one renewal of the certificate below.
        This does not start a second order, approve delivery or change unattended renewal.</p>`,
      question: { action: 'renew', certificateId: id, jobId: job },
      approvalOnly: { renewalJob: job },
    });
    if (result !== V.forms.CANCELLED) await V.app.reload();
  });

  async function checkRenewal(question, need, jobId) {
    const { certificateId: id } = question;
    const c = await api.call('certificateWithDestinations', { params: { id } });
    if (c.id !== id || c.latestIssueJob?.id !== jobId || !pendingRenewal(c, c.latestIssueJob) ||
        need.action !== 'renew' || !need.named?.some(ref => ref.type === 'certificate' && ref.id === id))
      throw new api.ApiError('This renewal changed. Close the dialog and refresh the certificate before approving.');
  }

  /** The state of unattended renewal on one certificate page, in one panel. */
  function certificatePanel(c, approvals, rows, { bare = false } = {}) {
    const active = standingOf(approvals, c.id);
    if (c.environment !== 'production' && !c.approvalNeededBy && !active.length) return '';
    const current = active[0];
    const expiryWarning = c.approvalGap !== 'deliver' && endsBeforeRenewal(current?.expiresAt, c);
    const gap = !c.paused && c.renewalStartsAt && c.approvalNeededBy;
    const awaiting = awaitingRenewal(c, c.issueJob, approvals);
    const admitted = awaiting || admittedRenewal(c, c.issueJob, approvals);
    const overdue = gap && Date.parse(gap) <= clock.now();
    const noSchedule = c.paused || c.renewalSource === 'held' || !c.renewalStartsAt;
    const coverage = admitted ? 'Approved once' : overdue ? 'Approval overdue'
      : expiryWarning ? 'Ends too early' : gap ? (c.approvalGap === 'deliver' ? 'Delivery approval needed' : 'Approval needed')
      : current && noSchedule ? 'Approval active' : '';
    const admin = isAdmin();
    const bindingName = (id) => {
      const r = rows.find((x) => x.binding.id === id);
      return r ? `${r.consumer.name}: ${r.binding.label}` : id;
    };
    const body = current
      ? html`<p class="approval-state" id="standing-state"><strong>${gap || expiryWarning || noSchedule
          ? current.expiresAt ? `A standing approval is active until ${V.ui.dateTime(current.expiresAt)}.` : 'A standing approval is active. No end date.'
          : current.expiresAt ? `Unattended renewal is approved until ${V.ui.dateTime(current.expiresAt)}.` : 'Unattended renewal is approved. No end date.'}</strong>
            ${soon(current) && chip('warning', `Ends in ${V.ui.span(Date.parse(current.expiresAt) - clock.now())}`)}</p>
          <details class="destination"><summary>Scope and approval history</summary>
          <dl class="definition">
            <div><dt>Approval</dt><dd><a href="#approvals">${current.id}</a><small>Given by ${person(current.createdBy)} on ${V.ui.dateTime(current.createdAt)}</small>
              ${current.confirmedBy && html`<small>Re-confirmed by ${person(current.confirmedBy)}</small>`}</dd></div>
            <div><dt>Certificate authority</dt><dd>${c.caProfile}</dd></div>
            <div><dt>May be delivered to</dt><dd>${current.bindingIds.length ? html`<ul class="plain">${current.bindingIds.map((id) => html`<li>${bindingName(id)}</li>`)}</ul>` : 'Nowhere: renewals are not delivered by themselves.'}</dd></div>
            <div><dt>Allowed without anyone present</dt><dd>${actionList(current.actions)}</dd></div>
            ${current.reason && html`<div><dt>Reason</dt><dd>${current.reason}</dd></div>`}
          </dl></details>
          ${expiryWarning && html`<p class="notice" id="standing-renewal-warning">${expiryWarning} Edit the approval to extend or remove its end date.</p>`}
          ${current.approverDisabled && html`<p class="notice">The approver no longer has global administrator access. Another global administrator can re-confirm this approval without changing its scope or end date.</p>`}
          ${!expiryWarning && html`<p class="muted">Anything outside this scope still needs a single-use approval.</p>`}`
      : html`<p class="approval-state" id="standing-state"><strong>${awaiting ? 'Approved once. Waiting for the scheduler to resume this renewal.' : admitted ? 'This order used a one-time approval. Future renewals still need approval.' : 'No standing approval. Unattended renewals and deliveries may wait for approval.'}</strong></p>
          <p class="muted">A standing approval lets VERNIMP renew this certificate and deliver it to the places you choose without an administrator present.</p>`;
    const compact = current && !gap && !expiryWarning && !soon(current) && !current.approverDisabled && !admitted;
    const controls = panel(
      'Unattended renewal',
      html`${body}
        ${admitted && c.totalBindings > 0 && html`<p class="notice">The one-time grant covers this renewal only. Check delivery approvals for the configured places.</p>`}
        ${!admitted && !expiryWarning && c.renewalStartsAt && !c.paused && (gap || current) && html`<p id="next-renewal-coverage">${gap
          ? html`${c.approvalGap === 'deliver' ? 'Renewal is covered. Automatic delivery still needs approval.' : 'The next renewal is not covered.'} ${overdue ? 'The approval deadline was' : 'Review standing approval before'} ${when(gap)}.`
          : 'The next renewal is covered.'}</p>`}
        <div class="admin-zone-row">
          ${button(gap && c.approvalGap === 'deliver' ? 'Approve delivery…' : current ? 'Edit unattended renewal…' : 'Approve unattended renewal…', { action: 'standing-approval', data: { id: c.id }, tone: current || bare || c.rows?.some((r) => r.next.kind === 'secure') ? '' : 'primary', allowed: admin, reason: roleReason('manage') })}
          ${current && standingChanges(current)}
          ${current && button('Revoke…', { action: 'revoke-approval', data: { id: current.id, name: current.revokeName, label: `the standing approval of ${c.name}` }, tone: 'danger', allowed: admin, reason: roleReason('manage') })}
        </div>`,
      { id: 'standing-heading', tone: current && !gap && !expiryWarning ? '' : 'warning', actions: coverage ? chip(admitted ? 'neutral' : overdue ? 'error' : 'warning', coverage)
        : current ? chip(soon(current) ? 'warning' : 'success', soon(current) ? 'Ends soon' : 'Approved') : chip('warning', 'Not approved') },
    );
    return compact && !bare ? html`<details class="destination" data-detail="renewal-approval"><summary>Unattended renewal
        ${chip('success', coverage || 'Approved')} · ${current.expiresAt ? `Until ${V.ui.dateTime(current.expiresAt)}` : 'No end date'}</summary>
        ${controls}</details>` : controls;
  }

  // An approval always names binding IDs. URLs help identify the destinations
  // but can change independently and never replace the IDs in the request.
  function standingDestinations(rows, kindWords, keyComputer) {
    const groups = new Map(), current = new Map(), attempted = new Set();
    rows.forEach((row, i) => {
      if (!groups.has(row.consumerId)) groups.set(row.consumerId, { name: row.consumerName, indices: [] });
      groups.get(row.consumerId).indices.push(i);
    });
    const systems = [...groups.values()];
    const name = (r) => systems.some((g) => g.name === r.consumerName && g !== groups.get(r.consumerId))
      ? `${r.consumerName} (${r.consumerId})` : r.consumerName;
    const address = (r) => {
      const app = r.publishedApplication;
      if (app) return current.get(r.id) || app.origin || `No URL recorded · App object ID ${app.objectId}`;
      return (r.endpoints || []).map((e) => {
        const h = e.sni || e.host;
        return `${h.includes(':') ? `[${h}]` : h}:${e.port}`;
      }).join(', ') || kindWords.get(r.kind) || r.kind;
    };
    const keyNote = (r) => keyComputer ? 'Its private key is made there and never sent.' : r.receivesPrivateKey ? 'Receives the private key.' : 'Does not receive the private key.';
    function groupChoices(choices) {
      return systems.map(({ indices }, i) => {
        const first = rows[indices[0]];
        const notices = new Map(indices.filter((j) => rows[j].deliveryNotice).map((j) => [rows[j].deliveryNotice, j]));
        const mixed = indices.some((j) => rows[j].receivesPrivateKey !== first.receivesPrivateKey);
        const published = indices.some((j) => rows[j].publishedApplication);
        return html`<section class="standing-system" data-system="${i}" aria-labelledby="standing-system-${i}">
          <div class="standing-system-head">
            <div><strong id="standing-system-${i}">${name(first)}</strong> <span class="muted" data-selected></span>
            ${!mixed && html`<small>${keyNote(first)}</small>`}</div>
            ${published && html`<button type="button" data-read-urls>Read published URLs</button>`}
          </div>
          ${published && html`<p class="hint" role="status" data-url-status>${indices.some((j) => rows[j].publishedApplication?.origin)
            ? 'Computers from the last delivery plan. Read the connection inventory for current URLs.'
            : 'Read the connection inventory to see current URLs.'} Approval covers the selected apps even if their URLs change.</p>`}
          ${indices.map((j) => choices[j])}
          ${[...notices].map(([note, j]) => html`<p class="notice break" data-delivery-notice="${j}">${note}</p>`)}
        </section>`;
      });
    }
    const options = rows.map((r, i) => {
      const { indices } = groups.get(r.consumerId);
      const mixed = indices.some((j) => rows[j].receivesPrivateKey !== r.receivesPrivateKey);
      return { value: r.id, label: html`<span class="visually-hidden">${name(r)} · </span><span data-address="${i}">${address(r)}</span>
        <small data-binding-id hidden>${r.publishedApplication && `App object ID ${r.publishedApplication.objectId} · `}${r.id}</small>`,
        hint: mixed ? keyNote(r) : '' };
    });
    let pending = 0;
    function bind(host, estimate) {
      const list = $('[data-choices=bindingIds]', host);
      if (!rows.length) return;
      const toggle = document.createElement('button');
      toggle.type = 'button';
      toggle.className = 'standing-ids';
      toggle.textContent = 'Show IDs';
      toggle.setAttribute('aria-expanded', 'false');
      list.before(toggle);
      let show = false;
      const update = () => {
        for (const { indices } of systems) {
          const seen = new Set(), duplicates = new Set();
          for (const j of indices) {
            const text = address(rows[j]);
            if (seen.has(text)) duplicates.add(text);
            seen.add(text);
          }
          for (const j of indices) {
            const label = $(`[data-address="${j}"]`, list);
            const r = rows[j];
            const stale = attempted.has(r.id) && !current.has(r.id) && r.publishedApplication?.origin;
            label.textContent = address(r) + (stale ? ' · Last plan only' : '');
            label.nextElementSibling.hidden = !show && !duplicates.has(address(r));
          }
        }
      };
      toggle.onclick = () => {
        show = !show;
        toggle.textContent = show ? 'Hide IDs' : 'Show IDs';
        toggle.setAttribute('aria-expanded', String(show));
        update();
      };
      update();
      // One explicit inventory read per consumer, never a request per app.
      for (const button of list.querySelectorAll('[data-read-urls]')) {
        const group = button.closest('[data-system]');
        const apps = systems[group.dataset.system].indices.map((j) => rows[j]).filter((r) => r.publishedApplication);
        const id = apps[0].publishedApplication.connectionProfileId;
        const status = $('[data-url-status]', group);
        button.onclick = async () => {
          if (button.disabled) return;
          button.disabled = true;
          pending++;
          for (const r of apps) attempted.add(r.id);
          status.textContent = 'Reading published URLs…';
          try {
            const result = await api.call('connectionInventory', { params: { id } });
            if (!host.isConnected || !host.closest('dialog')?.open) return;
            const places = new Map();
            for (const place of result.inventory?.places || []) {
              // Never pick one of two conflicting entries for the same selector.
              places.set(place.binding, places.has(place.binding) ? null : place);
            }
            let found = 0;
            for (const r of apps) {
              const app = r.publishedApplication;
              const place = places.get(app.inventoryKey);
              current.delete(r.id);
              if (!place?.external_url || place.cause || app.connectionProfileId !== id) continue;
              try {
                const u = new URL(place.external_url);
                if (u.protocol !== 'https:' || u.username || u.password || u.port || u.search || u.hash) continue;
                current.set(r.id, u.href);
                found++;
              } catch { /* Leave this row explicitly unmatched. */ }
            }
            status.textContent = `${found} of ${apps.length} URLs read from the connection. Approval follows the selected apps if their URLs change.`;
          } catch {
            if (!host.isConnected || !host.closest('dialog')?.open) return;
            for (const r of apps) current.delete(r.id);
            status.textContent = 'Could not read published URLs. Check the connection and try again.';
          } finally {
            pending--;
            button.disabled = false;
          }
          update();
          estimate();
        };
      }
    }
    function counts(host, checked, delivers) {
      const selected = new Set(checked);
      systems.forEach(({ indices }, i) => {
        const group = $(`[data-system="${i}"]`, host);
        $('[data-selected]', group).textContent =
          `${indices.filter((j) => selected.has(rows[j].id)).length} of ${indices.length} selected`;
        for (const note of group.querySelectorAll('[data-delivery-notice]')) {
          const text = rows[note.dataset.deliveryNotice].deliveryNotice;
          note.hidden = !delivers || !indices.some((j) => selected.has(rows[j].id) && rows[j].deliveryNotice === text);
        }
      });
    }
    return { options, groupChoices, name, address, bind, counts, reading: () => pending > 0 };
  }

  function standingDialog(certificateId, replacement, review) {
    return (async () => {
      const heading = replacement ? 'Confirm renewal approval' : 'Approve unattended renewal';
      const root = openModal(html`<h2 id="modal-title">${heading}</h2><p class="muted" role="status">Reading what the approval would cover…</p>`);
      const opening = root.firstElementChild;
      const isOpen = () => root.closest('dialog').open && root.firstElementChild === opening;
      let c, preview, session, kindWords = new Map();
      try {
        [c, preview, session] = await Promise.all([api.call('certificate', { params: { id: certificateId } }), V.approvals.need({ action: 'standing', certificateId }), api.call('session')]);
        // The kind of binding in the words the adapter gives it; the raw place name stands in when they cannot be read.
        try { for (const a of (await api.call('adapters')).adapters) for (const k of a.binding_kinds || []) kindWords.set(k.kind, k.description); } catch { /* the place name is shown as it is */ }
      } catch (error) {
        if (!isOpen()) return;
        put(root, html`<h2 id="modal-title">${heading}</h2><p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p>
          <p>Nothing was approved or changed. Close this dialog and try again.</p>
          <div class="dialog-footer"><button type="button" id="action-cancel">Close</button></div>`);
        $('#action-cancel', root).onclick = closeModal;
        $('#action-cancel', root).focus();
        return;
      }
      if (!isOpen()) return;
      const rows = preview.bindings;
      const previous = preview.previous;
      const confirmed = V.confirm.recent(session, 'standing');
      const destinations = standingDestinations(rows, kindWords, c.keyComputer);
      const gap = c.approvalGap === 'deliver' && !replacement;
      // Delivery without a place would approve nothing, so it is offered only with one. Every place is chosen for a first
      // approval and when a delivery is what this is about. Any other edit starts with what was approved.
      const offered = rows.length ? preview.actions : preview.actions.filter((a) => a !== 'deliver');
      const delivers = !previous || !!replacement || ['deliver', 'both'].includes(c.approvalGap);
      const actions = !previous ? offered : [...previous.actions.filter((a) => offered.includes(a)), ...(delivers && rows.length && !previous.actions.includes('deliver') ? ['deliver'] : [])];
      const end = previous?.expiresAt ? new Date(previous.expiresAt) : null;
      const endDate = end ? new Date(end.getTime() - end.getTimezoneOffset() * 60000).toISOString().slice(0, 16) : '';
      const selected = rows.filter((row) => review ? review.bindingIds.includes(row.id) : delivers || previous.bindingIds.includes(row.id)).map((row) => row.id);
      put(root, html`<h2 id="modal-title" tabindex="-1">${replacement ? heading : `Approve ${gap ? 'delivery' : 'renewal'} of ${preview.certificateName}`}</h2>
        ${review && html`<p class="notice" role="status">The approval scope changed. Review the current certificate and places before confirming again.</p>`}
        ${replacement ? html`<p>Place created. Review the places and actions this approval will cover.</p>`
          : html`<p class="approval-lead">Choose which actions can run automatically. Other actions still need a single-use approval.</p>`}
        <dl class="definition">
          <div><dt>Certificate</dt><dd><strong>${preview.certificateName}</strong> ${environment(preview.environment)}<small>${preview.certificateNames.join(', ')}</small></dd></div>
          <div><dt>Certificate authority</dt><dd>${preview.caProfileName}<small>The approval is for orders at this CA only.</small></dd></div>
          ${agentsRow(preview.enrollmentAgents)}
          ${c.keyComputer && html`<div><dt>Private key</dt><dd>${c.keyComputer.name ? `Each new one is made on ${c.keyComputer.name}` : 'Each new one is made on the computer that uses it'}</dd></div>`}
          ${preview.templateVersion && html`<div><dt>Template</dt><dd>${preview.templateName}, version ${preview.templateVersion}</dd></div>`}
        </dl>
        ${previous && html`<section class="notice">
          <strong>This replaces the previous approval.</strong>
          ${previous.scopeChanged && html`<p>The certificate or its destinations changed. Check each selection before restoring coverage.</p>`}
          <div id="standing-difference" role="status"></div>
        </section>`}
        <div id="standing-host"></div>`);
      const host = $('#standing-host', root);
      const form = V.forms.mount(host, {
        id: 'standing-form',
        outro: confirmed ? V.confirm.recentNote(confirmed) : V.confirm.note(),
        submit: replacement ? 'Confirm renewal approval' : gap ? 'Approve delivery' : 'Approve unattended renewal',
        clearAfterAttempt: ['ownPassword'],
        redrawOn: [],
        fields: [
          { name: 'bindingIds', label: 'Delivery destinations', type: 'choices', required: false, emptyText: 'This certificate has no destinations yet. You can approve renewal only.',
            value: selected,
            options: destinations.options, groupChoices: destinations.groupChoices },
          { name: 'actions', label: 'Automatic actions', type: 'choices', required: true, value: review?.actions ?? actions,
            options: offered.map((value) => ({ value, label: STANDING_WORDS[value]?.[0] || ACTION_WORDS[value] || value, hint: STANDING_WORDS[value]?.[1] })), requiredText: 'Choose at least one action.' },
          { name: 'endDate', label: 'End date and time', inputType: 'datetime-local', value: review?.endDate ?? endDate,
            hint: 'Leave blank for no end date. An end date uses your local time.',
            validate: (v) => Date.parse(v) > clock.now() && new Date(v).getFullYear() <= 9999 ? '' : 'Choose a future end date and time.' },
          { name: 'reason', label: 'Reason', type: 'text', value: review?.reason, hint: 'Optional. Shown on the Approvals screen and kept in the history.' },
          ...(confirmed ? [] : V.confirm.passwordFields(`${V.confirm.passwordName()}, to approve it`)),
        ],
        async onSubmit(v, { keyFor }) {
          if (v.actions.includes('deliver') && !v.bindingIds.length) throw new api.ApiError(`Choose at least one destination, or clear “${STANDING_WORDS.deliver[0]}”.`, { field: 'bindingIds' });
          if (destinations.reading()) throw new api.ApiError('Wait for the published URLs and review them before approving.');
          estimate();
          if (!acknowledgement.hidden && !confirmReduction.checked) {
            reductionError.textContent = 'Review the changes above and check the box to confirm them.';
            confirmReduction.setAttribute('aria-invalid', 'true');
            confirmReduction.focus();
            return V.forms.CANCELLED;
          }
          try {
            const request = { kind: 'standing', certificateId, scopeHash: preview.scopeHash, bindingIds: v.bindingIds, actions: v.actions, reason: v.reason };
            if (preview.policyVersion) request.policyVersion = preview.policyVersion;
            if (v.endDate) request.expiresAt = v.endDate === endDate && end ? end.toISOString() : new Date(v.endDate).toISOString();
            return await V.confirm.guarded({ covered: !!confirmed, values: v, passwordAs: 'password', route: 'reauthApproval', body: request, host, unchanged: '' }, (proof) => {
              const body = { ...request, ...proof };
              return api.call('createApproval', { body, idempotencyKey: keyFor(body) });
            });
          } catch (error) {
            if (error.status === 409 && host.isConnected && root.closest('dialog').open) {
              const password = $('#standing-form-ownPassword', host);
              if (password) password.value = '';
              await standingDialog(certificateId, replacement, { bindingIds: v.bindingIds, actions: v.actions, endDate: v.endDate, reason: v.reason });
              return V.forms.CANCELLED;
            }
            if (error instanceof api.ApiError && !error.unreachable && error.status !== 401) throw new api.ApiError(approvalFailure(error), { status: error.status, retryAfter: 0 });
            throw error;
          }
        },
        onSuccess(approval) {
          closeModal();
          const end = endsBeforeRenewal(approval.expiresAt, c)
            ? 'This approval ends too early to cover the next renewal.'
            : approval.expiresAt ? `Ends on ${date(approval.expiresAt)}.` : 'No end date.';
          toast(`Approval saved for ${c.name}. ${end}`);
          if (!replacement) V.app.reload();
        },
      });
      const endField = $('[data-field=endDate]', root);
      const acknowledgement = document.createElement('div');
      acknowledgement.hidden = true;
      put(acknowledgement, html`<div id="standing-losses"></div>
        <label class="check"><input type="checkbox" id="standing-reduction" aria-describedby="standing-losses standing-loss-error">
          <span>I confirm these changes to automatic renewal and delivery.</span></label>
        <p id="standing-loss-error" class="error-text" role="alert"></p>`);
      endField.after(acknowledgement);
      const confirmReduction = $('#standing-reduction', acknowledgement);
      const reductionError = $('#standing-loss-error', acknowledgement);
      const currentIds = new Set(rows.map((row) => row.id));
      const unavailable = previous?.bindingIds.filter((id) => !currentIds.has(id)) || [];
      let lastRemoval = '';
      const scopeNote = document.createElement('p');
      scopeNote.className = 'hint';
      scopeNote.setAttribute('role', 'status');
      $('[data-field=actions]', root).append(scopeNote);
      const warning = document.createElement('p');
      warning.id = 'standing-uncovered';
      warning.className = 'notice';
      warning.setAttribute('role', 'status');
      endField.append(warning);
      const dateInput = $('#standing-form-endDate', root);
      const priorEnd = endDate;
      dateInput.setAttribute('aria-describedby', `${dateInput.getAttribute('aria-describedby')} ${warning.id}`);
      const estimate = (refreshAddresses = false) => {
        const { endDate, bindingIds = [], actions = [] } = form.values();
        destinations.counts(host, bindingIds, actions.includes('deliver'));
        if (previous) {
          // A deleted binding cannot be selected or receive a delivery. Keep its
          // history visible, but never transfer approval by host or place name.
          const removed = previous.bindingIds.filter((id) => currentIds.has(id) && !bindingIds.includes(id));
          const added = bindingIds.filter((id) => !previous.bindingIds.includes(id));
          const lost = previous.actions.filter((a) => offered.includes(a) && !actions.includes(a));
          const shortens = endDate && (!end || Date.parse(endDate) < Date.parse(priorEnd));
          const describe = (id) => {
            const row = rows.find((r) => r.id === id);
            return `${destinations.name(row)} · ${destinations.address(row)}`;
          };
          const removal = JSON.stringify([removed, lost, shortens && endDate, bindingIds, actions]);
          const selectionChanged = lastRemoval !== removal;
          if (selectionChanged) confirmReduction.checked = false;
          if (selectionChanged || refreshAddresses === true) {
            put($('#standing-losses', acknowledgement), html`
              ${removed.map((id) => html`<p>Stop automatic delivery to ${describe(id)}.</p>`)}
              ${lost.map((a) => html`<p>Stop · ${STANDING_WORDS[a]?.[0] || a}</p>`)}
              ${shortens && html`<p>The new approval ends sooner.</p>`}`);
          }
          if (selectionChanged || confirmReduction.checked) {
            confirmReduction.removeAttribute('aria-invalid');
            reductionError.textContent = '';
          }
          lastRemoval = removal;
          acknowledgement.hidden = !(removed.length || lost.length || shortens);
          if (selectionChanged || refreshAddresses === true) put($('#standing-difference', root), html`<p>${previous.bindingIds.length - unavailable.length - removed.length} kept · ${added.length} added · ${removed.length} removed</p>
            ${added.map((id) => html`<div>Add · ${describe(id)}</div>`)}
            ${removed.map((id) => html`<div>Remove · ${describe(id)}</div>`)}
            ${unavailable.length > 0 && html`<p>${unavailable.length === 1 ? 'One previous destination is' : unavailable.length + ' previous destinations are'} no longer available. Approval does not carry over to new destinations.</p>
              <details><summary>Show the IDs of previous places</summary>${unavailable.map((id) => html`<div><code class="break">${id}</code></div>`)}</details>`}
            ${lost.map((a) => html`<p>Stop · ${STANDING_WORDS[a]?.[0] || a}</p>`)}
            ${shortens && html`<p>The new approval ends sooner.</p>`}`);
        }
        // What the current choice leaves out, so a person is not surprised that the request on the overview stays.
        const blocked = new Map(rows.filter((r) => !actions.includes('deliver') || !bindingIds.includes(r.id))
          .map((r) => [r.consumerId, destinations.name(r)]));
        const left = [
          ...blocked.values(),
          ...offered.filter((a) => !actions.includes(a)).map((a) => STANDING_WORDS[a]?.[0] || ACTION_WORDS[a] || a),
        ];
        const short = Date.parse(endDate) > clock.now() && endsBeforeRenewal(endDate, c);
        const scope = [left.length ? `Still needs approval: ${left.join(', ')}.` : '',
          blocked.size ? 'Automatic delivery requires permission to deliver and all destinations on that system selected.' : ''].filter(Boolean).join(' ');
        scopeNote.className = blocked.size ? 'notice' : 'hint';
        if (scopeNote.textContent !== scope) scopeNote.textContent = scope;
        scopeNote.hidden = !scope;
        if (warning.textContent !== (short || '')) warning.textContent = short || '';
        warning.hidden = !short;
      };
      $('#standing-host', root).addEventListener('input', estimate);
      destinations.bind(host, () => estimate(true));
      estimate();
      const cancel = document.createElement('button');
      cancel.type = 'button';
      cancel.textContent = replacement ? 'Finish without confirming' : 'Cancel';
      cancel.onclick = closeModal;
      $('#standing-form .form-actions', root).append(cancel);
      $('#modal-title', root).focus({ preventScroll: true });
    })();
  }

  V.actions.register('standing-approval', (el) => standingDialog(el.dataset.id));

  /**
   * What renaming certificate c means for its standing approval, which names it. Null when no approval
   * is concerned, { refused } when this person may not give one, and otherwise what is given again:
   * summary (markup), fields and note (how it is confirmed) and send(names, values, host).
   */
  async function standingRename(c) {
    const { approvals, objectLabels } = await api.call('approvals');
    if (!standingOf(approvals, c.id).length) return null;
    if (!isAdmin()) return { refused: true };
    const [preview, session] = await Promise.all([V.approvals.need({ action: 'standing', certificateId: c.id }), api.call('session')]);
    const previous = preview.previous;
    // An approval from before scope snapshots does not name the certificate and stays as it is.
    if (!previous || previous.scopeChanged) return null;
    const map = approvalMap(objectLabels);
    const params = { id: c.id };
    const confirmed = V.confirm.recent(session, 'standing');
    return {
      summary: html`<section class="notice">
        <strong>The standing approval is given again under the new name.</strong>
        <p>The approval names this certificate. The current one ends and an identical one replaces it in the same step, so what it covers does not change. You become the administrator responsible for it.</p>
        <dl class="definition">
          <div><dt>Allowed actions</dt><dd>${actionList(previous.actions)}</dd></div>
          <div><dt>May be delivered to</dt><dd>${previous.bindingIds.length ? html`<ul class="plain">${previous.bindingIds.map((id) => html`<li>${nameOf(map, 'binding', id)}</li>`)}</ul>` : 'No places'}</dd></div>
          <div><dt>End date</dt><dd>${previous.expiresAt ? `${V.ui.dateTime(previous.expiresAt)}, unchanged` : 'No end date'}</dd></div>
        </dl>
      </section>${approvedNotices(preview, previous)}`,
      note: confirmed ? V.confirm.recentNote(confirmed) : V.confirm.note(),
      fields: confirmed ? [] : V.confirm.passwordFields(`${V.confirm.passwordName()}, to approve it`),
      send(names, values, host) {
        const body = { ...names, approvalScopeHash: preview.scopeHash };
        return V.confirm.guarded({ covered: !!confirmed, values, passwordAs: 'password', route: 'reauthCertificateRename', params, body, host },
          (proof) => api.call('renameCertificate', { params, body: { ...body, ...proof } }));
      },
    };
  }

  V.actions.register('confirm-standing-approval', (el) => {
    const params = { id: el.dataset.id };
    const removeEndDate = el.dataset.removeEndDate === 'true';
    const heading = removeEndDate ? 'Remove end date' : 'Re-confirm standing approval';
    return V.confirm.dialog({
      heading,
      confirm: removeEndDate ? 'Remove end date' : 'Re-confirm approval',
      route: 'reauthStandingApproval',
      params,
      action: removeEndDate ? 'remove_end_date' : 'reconfirm_standing',
      passwordAs: 'password',
      change: { removeEndDate },
      body: (async () => {
        const { approvals, objectLabels } = await api.call('approvals');
        const map = approvalMap(objectLabels);
        const a = approvals.find((item) => item.id === params.id && item.state === 'active');
        if (!a) throw new Error('This approval is no longer active.');
        const preview = await V.approvals.need({ action: 'standing', certificateId: a.certificateId });
        return html`<p>${removeEndDate ? `This approval currently ends on ${V.ui.dateTime(a.expiresAt)}. Removing the date keeps it in force while its scope matches, until revoked or replaced.` : 'Re-confirm this approval as the administrator responsible for it.'}</p>
          <dl class="definition">
            <div><dt>Certificate</dt><dd><strong>${preview.certificateName}</strong> ${environment(preview.environment)}<small>${preview.certificateNames.join(', ')}</small></dd></div>
            <div><dt>Certificate authority</dt><dd>${nameOf(map, 'ca_profile', a.caProfileId)}</dd></div>
            ${agentsRow(a.enrollmentAgentIds?.map((id) => ({ name: nameOf(map, 'worker_host', id) })))}
            <div><dt>May be delivered to</dt><dd>${a.bindingIds.length ? html`<ul class="plain">${a.bindingIds.map((id) => html`<li>${nameOf(map, 'binding', id)}</li>`)}</ul>` : 'No places'}</dd></div>
            <div><dt>Allowed actions</dt><dd>${actionList(a.actions)}</dd></div>
          </dl>${approvedNotices(preview, a)}`;
      })(),
      send: (proof) => api.call('confirmStandingApproval', { params, body: { removeEndDate, ...proof } }),
      done: () => { toast(removeEndDate ? 'End date removed.' : 'Standing approval re-confirmed.'); V.app.reload(); },
    });
  });

  V.actions.register('revoke-approval', (el) =>
    perform({
      heading: `Revoke ${el.dataset.label || 'this approval'}`,
      body: html`<p>The approval ends now. A call that already started may finish. Later steps may wait for a new approval. Automatic rollback remains available if a delivery fails. An approval that was already used cannot be revoked.</p>
        ${el.dataset.warn && html`<p class="notice">${el.dataset.warn}</p>`}`,
      confirm: 'Revoke',
      confirmationAction: 'revoke',
      typedTarget: el.dataset.name,
      tone: 'danger',
      done: 'Approval revoked.',
      request: () => ['revokeApproval', { params: { id: el.dataset.id } }],
      after: () => V.app.reload(),
      hasKey: false,
    }),
  );

  // ---- the approvals screen -------------------------------------------------------------------
  const STATES = { active: ['success', 'Valid'], scope_changed: ['warning', 'Needs a new approval'], used: ['neutral', 'Used'], expired: ['neutral', 'Ended'], revoked: ['neutral', 'Revoked'], superseded: ['neutral', 'Replaced'] };
  // The first delivery is recorded as a checksum of what was reviewed. It has no name and the action says it.
  const named = (a) => a.objects.filter((o) => o.type !== 'first_delivery');
  const approvalMap = (labels = {}) => new Map(Object.entries(labels).map(([key, name]) => [key, { name }]));

  // The list uses only this response's names, never names cached by a previous session.
  function displayName(map, type, id, templates) {
    if (type === 'job_attempt') return 'Attempt ' + id.split(':').at(-1);
    if (type === 'certificate_request') return 'Request portal';
    if (type === 'ca_certificate') {
      try { return 'Generation ' + JSON.parse(id).generation; } catch { return 'Generation unavailable'; }
    }
    if (['certificate_template_version', 'adoption_environment', 'windows_role', 'binding_initialization', 'binding_place', 'adcs_template', 'scep_settings', 'ca_policy', 'enrollment_days', 'device', 'device_key', 'device_ca'].includes(type))
      return nameOf(map, type, id, templates);
    return map.get(type + ':' + id)?.name || 'Name not available';
  }

  function jobLink(id, jobs) {
    const job = jobs[id];
    return html`<a href="#jobs/${encodeURIComponent(id)}">${job && views.job?.title(job) || 'Open the job'}${job?.createdAt && html`, ${V.parts.moment(job.createdAt)}`}</a>`;
  }

  function usedBy(a, map, jobs) {
    if (!a.usedBy) return '';
    if (a.usedBy.startsWith('job_')) return jobLink(a.usedBy, jobs);
    const target = map.get(a.usedBy)?.name;
    return target || ACTION_WORDS[a.action] || 'Approval used';
  }

  /** Everything else that is recorded: why, by whom, what it covers in full, what it was used for, and the IDs for support. Composite
      references can contain serialized settings, so only simple IDs are listed. */
  function details(a, map, jobs) {
    const refs = new Map();
    const add = (type, id) => {
      if (id && /^[\w.-]+$/.test(id)) refs.set(type + ':' + id, [type, id]);
    };
    add('certificate', a.certificateId);
    add('ca_profile', a.caProfileId);
    for (const id of a.bindingIds || []) add('binding', id);
    for (const o of a.objects) if (!['certificate_template_version', 'adoption_environment', 'windows_role'].includes(o.type)) add(o.type, o.id);
    const row = (label, value) => value && html`<div><dt>${label}</dt><dd>${value}</dd></div>`, renewal = a.kind === 'standing' && !a.action;
    return html`<details class="history-detail" data-detail="approval-${a.id}">
      <summary>Details</summary>
      <dl>
        ${row(typedReason(a) ? 'Reason' : 'Recorded reason', portalApproval(a) ? 'Approved through the request portal' : a.reason)}
        ${row('Confirmed again by', a.confirmedBy && (a.confirmedByName || 'Name not available'))}
        ${row('Given through', a.auto && a.via === 'mcp' && 'An automatic MCP approval')}
        ${row('Certificate authority', renewal && a.caProfileId && displayName(map, 'ca_profile', a.caProfileId))}
        ${row('Requests sent by', a.enrollmentAgentIds?.map((id) => displayName(map, 'worker_host', id)).join('; '))}
        ${row('Installs it at', renewal && a.bindingIds.map((id) => displayName(map, 'binding', id)).join('; '))}
        ${row('VERNIMP may', renewal && a.actions.map((x) => lcFirst((STANDING_WORDS[x] && STANDING_WORDS[x][0]) || ACTION_WORDS[x] || x)).join('; '))}
        ${row('Used for', usage(a, map, jobs))}
        ${row('Approval ID', html`<code class="break">${a.id}</code>`)}
        ${row('Replaced by', a.supersededBy && html`<code class="break">${a.supersededBy}</code>`)}
        ${Array.from(refs.values(), ([type, id]) => row((TYPE_WORDS[type] || type) + ' ID', html`<code class="break">${id}</code>`))}
        ${row('Used by ID', a.usedBy && html`<code class="break">${a.usedBy}</code>`)}
      </dl>
    </details>`;
  }

  /**
   * The reason of an approval, when a person wrote one. Single-use approvals given before the dialog had a
   * reason field of its own carry the dialog's heading, which the row already says in full.
   */
  const HEADING_REASON = /^(Pair .+ with .+|Deliver version \d+ to .+|Redeploy an existing version to .+|Import only to .+|Roll back .+|Retry this job|Retry the delivery to .+|Issue this certificate|Force renewal of .+|Test .+|Replace the pinned keys of .+)$/;
  const typedReason = (a) => !!a.reason && !(a.kind !== 'standing' && HEADING_REASON.test(a.reason));

  /** A first setup is named by its intent, never by the canonical text the server keeps for it. */
  function initializationName(id) {
    let mode = '';
    try { mode = JSON.parse(id)?.mode || ''; } catch { /* not readable: say what it is */ }
    if (mode === 'pin_current') return 'Select the current certificate before a separate delivery';
    return mode === 'adopt_served' ? 'Adopt the certificate that is served' : mode === 'first_activation' ? 'First activation of a version' : 'First setup of a place';
  }
  /** The server names a template after the configuration of its CA: host\CA\template. */
  function adcsTemplateName(id) {
    const at = String(id).lastIndexOf('\\');
    return `${id.slice(at + 1)} at ${id.slice(0, at)}`;
  }
  /** The review that the person saw lists them. Any other change needs an approval of its own. */
  const reviewedPolicy = (id) => {
    try { return `as reviewed (${JSON.parse(id).sha256.slice(0, 8)})`; } catch { return 'as reviewed'; }
  };

  function nameOf(map, type, id, templateVersionLabels) {
    if (type === 'certificate_template_version') return templateVersionLabels?.[id] || 'Unavailable template version';
    if (type === 'adoption_environment') return V.ui.ENVIRONMENTS[id] || (id ? String(id) : 'Unassigned');
    if (type === 'windows_role') return V.windowsRoleName?.(id) || id;
    if (type === 'binding_initialization') return initializationName(id);
    if (type === 'adcs_template') return adcsTemplateName(id);
    // The profile page shows the settings. A later change makes this approval useless.
    if (type === 'ca_policy') return reviewedPolicy(id);
    if (type === 'scep_settings') return `as of the approval (${String(id).slice(0, 8)})`;
    if (type === 'enrollment_days') return `${id} days`;
    if (type === 'binding_place') return placeName(id, map?.get(type + ':' + id)?.name);
    return map?.get(type + ':' + id)?.name || (type === 'worker_host' ? 'Computer (name not available)' : id);
  }

  /** The first few names of a list. The rest is under "Details". */
  const few = (names) => names.length > 3 ? `${names.slice(0, 2).join(', ')} and ${names.length - 2} more` : names.join(', ');
  /** What an approval allows, for what: one sentence, and below it where. */
  function whatItNames(a, map) {
    const places = few((a.bindingIds || []).map((id) => displayName(map, 'binding', id)));
    if (a.action === 'reissue_deliver') return html`<strong>Renew ${displayName(map, 'certificate', a.certificateId)} and install it once</strong>${places && html`<small>On ${places}</small>`}`;
    if (a.action === 'acme_enroll') {
      const profile = a.objects.find((o) => o.type === 'acme_profile');
      return html`<strong>Clients may fetch and renew certificates by ACME</strong>
        ${profile && html`<small><a href="#settings/acme/${encodeURIComponent(profile.id)}">${displayName(map, profile.type, profile.id)}</a></small>`}`;
    }
    if (a.action === 'expired_retention')
      return html`<strong>${ACTION_WORDS[a.action]}</strong>
        ${a.objects.map((o) => html`<small>After expiry: ${o.id}</small>`)}<small><a href="#settings/cleanup">Certificate retention</a></small>`;
    if (a.action === 'scep_enroll') {
      const profile = a.objects.find((o) => o.type === 'scep_profile');
      return html`<strong>Devices may fetch and renew certificates</strong>
        ${profile && html`<small><a href="#settings/scep/${encodeURIComponent(profile.id)}">${displayName(map, profile.type, profile.id)}</a></small>`}
        ${a.objects.filter((o) => o !== profile).map((o) => html`<small class="break">${TYPE_WORDS[o.type] || o.type}: ${displayName(map, o.type, o.id)}</small>`)}`;
    }
    if (a.kind === 'standing' && a.action === 'agent_update')
      return html`<strong>VERNIMP may update agents by itself</strong><small>On ${few(a.objects.map((o) => displayName(map, o.type, o.id)))}</small>`;
    if (a.kind === 'standing')
      return html`<strong>VERNIMP may ${a.actions.includes('renew') ? 'renew' : 'install new versions of'} ${displayName(map, 'certificate', a.certificateId)} by itself</strong>
        ${places && html`<small>${a.actions.includes('renew') ? 'And install it on' : 'On'} ${places}</small>`}`;
    const release = a.objects.find((o) => o.type === 'agent_release');
    const host = a.objects.find((o) => o.type === 'worker_host');
    if (release && host) {
      return html`<strong>${ACTION_WORDS[a.action]}</strong><small>Computer ${displayName(map, host.type, host.id)}</small>${agentRelease(release.id)}`;
    }
    return html`<strong>${ACTION_WORDS[a.action] || a.action}</strong>
      <small>${named(a).map((o) => `${TYPE_WORDS[o.type] || o.type}: ${displayName(map, o.type, o.id, a.templateVersionLabels)}`).join('; ')}</small>`;
  }

  function usage(a, map, jobs) {
    if (a.kind !== 'standing') {
      if (a.usedAt) return html`${usedBy(a, map, jobs.byId)}<small>${when(a.usedAt)}</small>`;
      return a.state === 'active' && 'Not used yet';
    }
    if (a.action === 'agent_update') return html`<a href="#agents">Open the agents</a>`;
    if (['acme_enroll', 'scep_enroll'].includes(a.action)) return '';
    if (a.action === 'expired_retention') return html`<a href="#history">Open the history</a>`;
    const under = jobs.byApproval[a.id] || [];
    return under.length > 0 && html`${under.slice(0, 4).map((id, k) => html`${k > 0 && html`<br />`}${jobLink(id, jobs.byId)}`)}${under.length > 4 && html`<br />and ${under.length - 4} more`}`;
  }

  function approvalActions(a, map) {
    if (!isAdmin() || a.usedAt || !['active', 'scope_changed'].includes(a.state)) return '';
    const renewal = a.kind === 'standing' && !a.action;
    const label = a.action === 'acme_enroll' ? 'the ACME enrollment grant' : a.action === 'scep_enroll' ? 'the device enrollment grant'
      : renewal ? `the standing approval of ${displayName(map, 'certificate', a.certificateId)}`
      : lcFirst(ACTION_WORDS[a.action] || a.action);
    return html`<div class="row-actions">${V.parts.rowMore(`approval-more-${a.id}`, label, html`${renewal && a.state === 'active' && standingChanges(a)}
      ${button('Revoke…', { action: 'revoke-approval', data: { id: a.id, name: a.revokeName, label }, tone: 'danger' })}`)}</div>`;
  }

  const KIND_WORDS = { single_use: 'For one time', standing: 'Until it ends' };
  const stateOf = (a) => a.supersededBy ? 'superseded' : a.state;
  const stateWords = (a) => STATES[stateOf(a)] || ['neutral', a.state];
  const actionOf = (a) => a.action || (a.actions?.includes('renew') ? 'standing_renewal' : 'standing_delivery');
  const actionWords = (action) => ({ standing_renewal: 'Renew by itself', standing_delivery: 'Install by itself' })[action] || ACTION_WORDS[action] || action;
  const giverOf = (a) => a.createdByName || (V.ui.role() === 'scoped' ? 'Hidden for team access' : 'Name not available');
  const portalApproval = (a) => a.objects.some((o) => o.type === 'certificate_request' && a.reason === 'Certificate request ' + o.id);
  const refsOf = (a) => [a.certificateId && ['certificate', a.certificateId], a.caProfileId && ['ca_profile', a.caProfileId],
    ...(a.bindingIds || []).map((id) => ['binding', id]), ...named(a).map((o) => [o.type, o.id])].filter(Boolean);

  function approvalSpec({ objectLabels, map = approvalMap(objectLabels), jobIndex = indexJobs([]) }) {
    const names = (a) => refsOf(a).map(([type, id]) => displayName(map, type, id, a.templateVersionLabels));
    return {
      caption: 'Approvals', noun: 'approvals', placeholder: 'Name, action, person or reason', sort: '-given',
      search: (a) => [names(a), actionWords(actionOf(a)), ACTION_WORDS[a.action], (a.actions || []).map((x) => STANDING_WORDS[x]?.[0] || ACTION_WORDS[x] || x),
        KIND_WORDS[a.kind], stateWords(a)[1], giverOf(a), a.confirmedByName, a.revokedByName, typedReason(a) && !portalApproval(a) ? a.reason : ''],
      ids: (a) => [a.id, a.supersededBy, a.usedBy, refsOf(a).map(([, id]) => id)],
      filters: [
        { id: 'state', label: 'Show', all: 'All', value: stateOf, options: Object.entries(STATES).map(([v, [, label]]) => [v, label]), scope: true },
        { id: 'kind', label: 'Filter by kind', all: 'All kinds', value: (a) => a.kind, options: Object.entries(KIND_WORDS) },
        { id: 'action', label: 'Filter by action', all: 'All actions', value: actionOf, words: actionWords },
      ],
      period: { label: 'Filter by date given', value: (a) => a.createdAt },
      columns: [
        { id: 'what', label: 'What is allowed', locked: true, value: (a) => names(a)[0], cell: (a) => html`${whatItNames(a, map)}${details(a, map, jobIndex)}` },
        { id: 'ends', label: 'Ends', fit: true, type: 'date', first: 'asc', value: (a) => (a.state === 'revoked' ? a.revokedAt : a.usedAt || a.expiresAt),
          cell: (a) => a.usedAt || a.state === 'superseded' ? V.parts.none : a.state === 'revoked' ? a.revokedAt ? V.parts.moment(a.revokedAt) : V.parts.none : a.expiresAt ? V.parts.moment(a.expiresAt) : 'No end date' },
        { id: 'state', label: 'State', type: 'severity', value: (a) => V.tables.urgency(stateWords(a)[0]),
          cell: (a) => html`<div class="two-lines">${V.parts.toned(stateWords(a))}${a.usedAt ? html`<div class="muted">${V.parts.moment(a.usedAt)}</div>` : a.revokedByName && html`<div class="muted">by ${a.revokedByName}</div>`}</div>` },
        { id: 'given', label: 'Given', fit: true, type: 'date', value: (a) => a.createdAt, cell: (a) => html`<div class="two-lines"><div>${V.parts.moment(a.createdAt)}</div><div class="muted">by ${giverOf(a)}</div></div>` },
        { id: 'by', label: 'Given by', optional: true, value: giverOf, cell: giverOf },
        { id: 'used', label: 'Used for', type: 'date', optional: true, value: (a) => a.usedAt, cell: (a) => usage(a, map, jobIndex) || V.parts.none },
        { id: 'actions', label: '', locked: true, fit: true, cell: (a) => approvalActions(a, map) },
      ],
    };
  }

  function indexJobs(jobs) {
    // The shell compares JSON on refresh. Maps would hide a new job or a rename.
    const byId = Object.create(null);
    const byApproval = Object.create(null);
    for (const job of jobs) {
      if (!job.approvalId) continue;
      byId[job.id] = job;
      (byApproval[job.approvalId] ||= []).push(job.id);
    }
    return { byId, byApproval };
  }

  views.approvals = {
    section: 'approvals',
    title: 'Approvals',
    async load() {
      const [{ approvals, objectLabels }, { jobs }, { systemSetups }, { incidents }] = await Promise.all([api.call('approvals'), api.call('jobs'), api.isSample() ? { systemSetups: [] } : api.call('systemSetups'), isAdmin() ? api.call('incidents') : { incidents: [] }]);
      return { approvals, jobIndex: indexJobs(jobs), objectLabels, waiting: systemSetups.filter((s) => s.needs === 'approval'), incidents: incidents.filter((i) => i.id.endsWith(':approval')) };
    },
    render(data) {
      const { approvals, waiting, incidents = [] } = data, map = approvalMap(data.objectLabels);
      // An approval whose giver cannot sign in any more stays valid until somebody else stands behind it.
      const orphans = isAdmin() ? approvals.filter((a) => a.approverDisabled && a.state === 'active' && !a.supersededBy && a.kind === 'standing' && !a.action) : [];
      const decide = waiting.some((s) => s.mayApprove) || incidents.length > 0 || orphans.length > 0;
      let main = decide;
      const tone = () => { const first = main; main = false; return first ? 'primary' : ''; };
      const rows = [
        ...waiting.map((s) => ({ level: s.mayApprove ? 'amber' : 'waiting', title: s.connectionName, text: html`${s.author || 'Somebody'} waits for an approval to install ${s.certificateName || s.plan.names?.[0]}, ${V.parts.moment(s.updatedAt)}`,
          action: linkButton(s.mayApprove ? 'Review and approve…' : 'Open', `#secure/${encodeURIComponent(s.id)}`, s.mayApprove ? tone() : '') })),
        ...incidents.map((i) => ({ level: i.level, title: V.parts.matter(i).title, text: V.causes.sentence(i.cause, i.summary), action: V.incidentAction?.(i, tone()) })),
        ...orphans.map((a) => ({ level: 'amber', title: `VERNIMP may renew ${displayName(map, 'certificate', a.certificateId)} by itself`, text: `${giverOf(a)} gave this approval and cannot sign in any more. Confirm it under your name, or revoke it.`,
          action: button('Re-confirm…', { action: 'confirm-standing-approval', data: { id: a.id }, tone: tone() }) })),
      ];
      return html`${title('Approvals')}
        ${rows.length > 0 && panel(decide ? V.parts.NEEDS_YOU : 'Waits for an administrator', html`<ul class="work-rows">${rows.map(V.parts.workRow)}</ul>`, { flush: true, count: rows.length })}
        <section class="panel compact-list" aria-label="All approvals">${approvals.length ? V.tables.list('approval', approvals, approvalSpec(data))
          : empty('No approval has been given', 'VERNIMP asks for one before it changes something in production. It is then listed here.')}</section>`;
    },
  };

  V.approvals = {
    deliveryNotices,
    agentsRow, pendingRenewal, admittedRenewal, awaitingRenewal, renewalButton, loadPeople, perform, lookup, whatItNames, need: (question) => api.call('approvalPreview', { body: question }), certificatePanel, standingDialog, standingRename, standingOf, soon, ACTION_WORDS, LIMITS, objectsOf, objectList, approvalFailure };
  void ago; void may; void model;
})();
