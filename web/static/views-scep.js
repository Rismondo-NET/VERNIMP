// SCEP and EST profiles: policy, challenges, the production grant and the enrollment history.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, views } = V;
  const { $, html, put, title, panel, table, fit, empty, chip, environment, date, dateTime, linkButton, button, openModal, closeModal, toast, may } = V.ui;
  const home = '#settings/scep';
  const profileHref = (id) => home + '/' + encodeURIComponent(id);
  const load = (name, id) => api.call(name, id ? { params: { id } } : {});
  const choices = (values) => values.map(([value, label, hint]) => ({ value, label, hint }));
  const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;

  const AUTHORIZATION = {
    one_time: ['One-time challenge', 'Create a password for each device in the console. It works once and only for the names you enter.'],
    static: ['Shared challenge', 'Every device uses the same password. Anyone who knows it can enroll the allowed names.'],
    manual: ['Manual approval', 'Each new request waits until an administrator approves it.'],
    intune: ['Microsoft Intune', 'Intune gives each managed device its own challenge. VERNIMP asks Intune to validate every request.'],
  };
  const isEST = (p) => p.protocol === 'est';
  const protocolName = (p) => isEST(p) ? 'EST' : 'SCEP';
  const authorizationName = (p) => isEST(p) ? 'Enrollment secret' : AUTHORIZATION[p.authorization]?.[0] || p.authorization;
  const rsaChoices = choices([['rsa-2048', 'RSA 2048'], ['rsa-3072', 'RSA 3072'], ['rsa-4096', 'RSA 4096']]);
  const keyChoices = [...rsaChoices, ...choices([['ecdsa-p256', 'ECDSA P-256'], ['ecdsa-p384', 'ECDSA P-384']])];
  const usageChoices = choices([['client_auth', 'Client authentication'], ['server_auth', 'Server authentication']]);
  const labels = (options, values = []) => options.filter((o) => values.includes(o.value)).map((o) => o.label).join(', ');
  const isPublic = (ca) => ca?.source === 'acme';
  const isADCS = (ca) => ca?.source === 'adcs-agent';
  // Another CA issues. It gets the request of the device, and the certificate follows later.
  const isOrdered = (ca) => isPublic(ca) || isADCS(ca);
  const KINDS = ['vernimp', 'adcs-agent', 'acme'];
  const issuingChoices = (profiles, dnsProfiles = []) => profiles.filter((p) => KINDS.includes(p.source) && (!isPublic(p) || dnsProfiles.length))
    .sort((a, b) => KINDS.indexOf(a.source) - KINDS.indexOf(b.source))
    .map((p) => ({ value: p.id, label: `${p.name} (${isPublic(p) ? 'ACME, ' : isADCS(p) ? 'AD CS, ' : ''}${p.environment})` }));
  const caHref = (ca, id) => isPublic(ca) ? '#settings/ca' : isADCS(ca) ? '#settings/ca/adcs/' + id : '#settings/ca/vernimp/' + id;

  const STATUS = {
    active: ['success', 'Active'], disabled: ['neutral', 'Off'], grant_needed: ['warning', 'Needs approval'],
    challenge_needed: ['warning', 'Needs a challenge'], connect_needed: ['warning', 'Connect to Intune'], proof_needed: ['warning', 'Check Intune'], credential_needed: ['warning', 'Needs a certificate'], listener_needed: ['warning', 'Needs the EST listener'], agent_update_needed: ['warning', 'Needs an agent update'], registration_needed: ['warning', 'Needs a registration certificate'], stopped: ['error', 'Stopped'], unavailable: ['error', 'Unavailable'],
  };
  const statusChip = (value) => chip(...(STATUS[value] || ['neutral', value]));
  // A device receives a certificate that Intune authorized only after Intune has its report.
  const REPORT = { pending: ['info', 'Reporting to Intune'], failed: ['warning', 'Issued, not delivered'] };
  const requestStatus = (r, ca) => chip(...(r.revoked ? ['warning', 'Revoked'] : (r.state === 'issued' && REPORT[r.report]) || ({
    issued: ['success', 'Issued'], pending: ['info', 'Waiting for approval'], issuing: ['info', isADCS(ca) ? 'Waiting for AD CS' : 'Waiting for the public CA'], refused: ['error', 'Refused'], denied: ['error', 'Denied'], deleted: ['neutral', 'Expired and deleted'],
  })[r.state] || ['neutral', r.state]));

  // Name kinds in the order of the form. The key is the field of the API.
  const NAMES = [
    ['dns', 'DNS names', 'One name per line, for example printer01.example.test. *.example.test allows every name one level below.'],
    ['commonNames', 'Common names', 'For a common name that is not also an alternative name. An asterisk stands for any text, for example Printer-*.'],
    ['ipRanges', 'IP addresses', 'One address or CIDR range per line.'],
    ['emailDomains', 'Email domains', 'The part after the at sign, one domain per line.'],
    ['upnSuffixes', 'User principal name domains', 'The part after the at sign, one domain per line.'],
    ['uriPrefixes', 'URI prefixes', 'The start of allowed URIs, up to a whole host name or path segment. For example IntuneDeviceId:// or https://example.test/printers.'],
  ];
  const SUBJECT = ['O', 'OU', 'C', 'ST', 'L', 'SERIALNUMBER', 'EMAILADDRESS', 'UID', 'DC', 'UNSTRUCTUREDNAME', 'UNSTRUCTUREDADDRESS'];
  const subjectLines = (subject = {}) => Object.entries(subject).flatMap(([field, values]) => values.map((v) => field + '=' + v));
  function subjectProblem(lines) {
    const bad = lines.findIndex((line) => !SUBJECT.includes(line.split('=')[0].trim().toUpperCase()) || !line.split('=').slice(1).join('=').trim());
    return bad < 0 ? '' : `Line ${bad + 1} needs one of ${SUBJECT.join(', ')}, an equals sign and a value.`;
  }

  // The kinds of names a profile can leave to Intune, in the words of its own SCEP certificate profile.
  const INTUNE_KINDS = [['common_name', 'Common names'], ['subject', 'Other subject fields']];
  // The ID in the subject binds a request to its profile. The server refuses any other request.
  const intuneMark = (p) => 'OU=' + (p ? p.id : '<ID of this profile>');
  const intuneSubject = (p) => 'CN={{AAD_Device_ID}},' + intuneMark(p);
  const managedKinds = (p) => (p.authorization === 'intune' && p.names?.intune) || [];
  // A device identity profile issues one certificate use only: the Entra device ID, for client sign-in.
  const DEVICE_KIND = 'device_identity';
  const isDevice = (p) => p?.kind === DEVICE_KIND;
  const DEVICE_SUBJECT = 'CN=<Entra device ID>';
  const vernimpChoices = (profiles) => issuingChoices(profiles.filter((c) => c.source === 'vernimp'));
  // The list that belongs to a kind, and what it does next to Intune.
  const LIST_OF = {
    commonNames: ['common_name', 'Intune manages these names. With entries here, every common name also has to match one of them, even if it repeats an alternative name. An asterisk stands for any text, for example Printer-*.'],
    subject: ['subject', 'Intune manages these fields. With entries for a field, its values also have to match one of them. The OU with the profile ID needs no entry.'],
  };
  const lower = (label) => (/^[A-Z]{2,}/.test(label) ? label : label[0].toLowerCase() + label.slice(1));
  const managedText = (p) => new Intl.ListFormat('en-GB').format(INTUNE_KINDS.filter(([kind]) => managedKinds(p).includes(kind)).map(([, label]) => lower(label)));
  // The asterisk alone is the entry of the API for any common name. The form offers it in words, but only with Intune,
  // where each request has a challenge of its own.
  const anyCommonName = (names) => names?.commonNames?.length === 1 && names.commonNames[0] === '*';
  const filled = (lines) => (lines || []).some((line) => line.trim());

  const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
  const authOf = (p, v) => (p && managedKinds(p).length ? 'intune' : v.authorization ?? p?.authorization);
  // The script on the profile page can make the app registration, so its IDs are asked for only if there is one already.
  const existingApp = (p, v) => authOf(p, v) === 'intune' && (!!p?.intune || v.appRegistration === 'existing');
  const intuneField = (p, name, label, hint) => ({ name, label, hint, required: true, requiredText: `Enter the ${label}.`, mono: true, value: p?.intune?.[name], showWhen: (v) => existingApp(p, v),
    validate: (value) => UUID.test(value.trim()) ? '' : 'Enter the ID as shown in Entra ID, for example 00000000-0000-4000-8000-000000000001.' });

  // Without the server address no profile can be created, and without its listener no EST profile. The form says which one
  // is missing before somebody fills it in, and leads there. An open listener does not mean that devices reach it.
  const missing = (says, key, group, path) => html`${says} ${V.ui.settingOpen('server') ? html`Set it under <a href="#settings/server/${group}?setting=${key}">${path}</a>.`
    : `Ask a platform administrator to set it under ${path}.`} `;
  // Without a server address the API cannot tell us whether the listener is configured.
  const checkListener = () => V.ui.settingOpen('server')
    ? html`Also check the EST listener address under <a href="#settings/server/listeners?setting=est_listen">Settings → Server settings → Listeners → EST</a>.`
    : 'Ask a platform administrator to check the EST listener address too.';
  const protocolField = ({ estAvailable, serverAddressSet }) => ({ name: 'protocol', label: 'Protocol', type: 'radio', required: true, value: 'scep',
    options: [['scep', 'SCEP', 'For printers, Microsoft Intune and older network devices.'], ['est', 'EST', 'For network and IoT devices that support it. Runs over HTTPS and also allows ECDSA keys.']]
      .map(([value, label, hint]) => ({ value, disabled: value === 'est' && !estAvailable, label: html`${label}<small>${hint}</small>` })),
    hint: html`${serverAddressSet === false && missing('The server address is not set. SCEP and EST profiles both need it.', 'public_url', 'console', 'Settings → Server settings → Console access → Server address')}
      ${!estAvailable && (serverAddressSet === false ? checkListener() : missing('EST is not available because its listener has no address.', 'est_listen', 'listeners', 'Settings → Server settings → Listeners → EST'))}
      The device must support the protocol. The choice cannot be changed later.` });

  // The template decides what a certificate contains, so choosing one fills in what the profile has to allow.
  const fillFromTemplate = (form) => (_authority, template) => {
    if (!template) return [];
    const uses = [...form.querySelectorAll('input[name="extendedKeyUsages"]')];
    const usage = $('[name="keyUsage"]', form);
    const renewal = $('[name="renewalDays"]', form);
    uses.forEach((input) => { input.checked = template.extendedKeyUsages.includes(input.value); });
    usage.value = template.keyUsages.join(',');
    if (template.renewalDays) renewal.value = template.renewalDays;
    // The form then clears the errors of these fields and shows the notes that depend on them.
    for (const input of [uses[0], usage, renewal]) for (const type of ['input', 'change']) input.dispatchEvent(new Event(type, { bubbles: true }));
    return ['certificate use', 'key usage', ...(template.renewalDays ? ['renewal window'] : [])];
  };
  const templateField = (p, ca, chosen) => ({ name: 'template', label: 'AD CS template', type: 'custom', required: true,
    validate: ({ template }) => /^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(template) ? '' : 'Enter the template name, not the display name. It has no spaces.',
    enhance: (wrap, form, show) => V.adcs.chooser({ agents: () => ca.adcs?.agents || [], ca: ca.adcs?.caConfig, devices: true, onChoose: fillFromTemplate(form),
      value: { template: chosen?.caConfig === ca.adcs?.caConfig ? chosen?.template : p?.template || '' } })(wrap, form, show) });

  // Windows takes a certificate only from the CA that also signed the registration certificate. An AD CS CA signs one
  // like any other certificate, so the profile names a certificate that VERNIMP renews.
  const REGISTRATION_NEEDS = 'The template of the CA has to allow digital signature and key encipherment with an RSA key.';
  const registrationsOf = (caProfiles) => Promise.all(caProfiles.filter(isADCS).map((ca) => load('registrationCertificates', ca.id).then(({ certificates = [] }) => [ca.id, certificates]))).then(Object.fromEntries);

  /** Why the certificate that was just added is not chosen. Empty if it is exactly right. */
  function notChosen(certificate, name, listed) {
    if (!certificate) return `${name} does not exist any more. Choose another certificate or add a new one.`;
    if (certificate.archived) return `${name} is archived. Choose another certificate or add a new one.`;
    if (!certificate.currentVersion) {
      const job = certificate.latestIssueJob, request = certificate.adcsRequest;
      if (request?.state === 'pending') return `${name} is waiting for approval at the CA${request.requestId ? ' (request ' + request.requestId + ')' : ''}. Check again after approval.`;
      if (job && !['queued', 'running'].includes(job.state)) return `${name} has not been issued. Open the order to see what happened.`;
      if (job) return `The order for ${name} has started. Check again to select it once issued.`;
      return `${name} has not been issued yet. You can issue it without saving this profile.`;
    }
    if (!listed || listed.problem) return `${name} cannot be used${listed ? `, because ${listed.message}` : ' for this profile'}. Choose another certificate or add a new one.`;
    return listed.delivered ? `${name} is or was set up for another system, so its key may be there too. Choose it only if you accept that.` : '';
  }
  /**
   * The certificate form takes the place of the profile form, which waits in this dialog with everything typed into it.
   * `back` runs when the form is there again, with the new certificate if there is one. Nothing is stored.
   */
  async function addRegistration(ca, back) {
    const here = location.hash, there = '#certificates/new', view = views['certificate-new'], show = V.ui.setEditorAside();
    window.history.pushState(null, '', there); // The Back button of the browser leads to the profile form.
    const comeBack = (destination, created) => {
      window.history.replaceState(null, '', here);
      show();
      return destination && destination !== here ? V.ui.requestModalClose(destination) : back(created);
    };
    const root = V.ui.openEditor(view.title, { wide: true, hash: there, owner: null, invoker: null, onClose: comeBack,
      description: 'The devices of this SCEP profile will enroll with it. You can issue it when you return to the profile.' });
    const host = $('#form-host', root), onCancel = () => V.ui.requestModalClose();
    V.ui.put(host, html`<p class="muted" role="status">Loading…</p>`);
    try {
      const data = await view.load({}, { consoleNames: V.ui.inTenant() ? [] : await V.consoleTLS.suggestions() });
      if (!root.isConnected) return;
      view.bind(root, data, {}, { host, labelledBy: 'modal-title', registration: ca, onCancel, onSaved: ({ id }, _, { name }) => { closeModal(); return comeBack('', { id, name }); } });
    } catch (error) {
      if (!root.isConnected) return;
      V.ui.put(host, html`<p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p><div class="actions">${button('Close', { action: 'cancel-editor' })}</div>`);
    }
    V.ui.focusEditor(root);
  }
  /** Leads from the form of a new profile to the certificate form and back. */
  const bindRegistration = (root, form, data) => root.addEventListener('click', async (event) => {
    const add = event.target.closest('[data-registration-add]');
    if (!add && !event.target.closest('[data-registration-check]')) return;
    const ca = data.caProfiles.find((c) => c.id === form.values().caId), host = $('#form-host', root);
    const focus = () => $('[name="registrationCertificateId"]', root)?.focus();
    const refresh = async (created) => {
      if (!created) return focus();
      host.inert = true;
      $('#modal-title', root).focus();
      try {
        const [listed, certificate] = await Promise.all([load('registrationCertificates', ca.id),
          load('certificateWithDestinations', created.id).catch((error) => { if (error.status === 404) return null; throw error; })]);
        if (!root.isConnected) return;
        const note = notChosen(certificate, created.name, listed.certificates.find((c) => c.id === created.id));
        const pending = certificate && !certificate.archived && !certificate.currentVersion ? certificate : null;
        Object.assign(data, { registrations: { ...data.registrations, [ca.id]: listed.certificates }, returned: { ca: ca.id, note, pending } });
        form.redraw(note ? {} : { registrationCertificateId: created.id });
      } catch (error) {
        if (root.isConnected) {
          data.returned = { ca: ca.id, pending: { id: created.id, name: created.name }, note: `Couldn’t check ${created.name}. Check again before ordering.` };
          form.redraw({});
          form.setError(V.forms.explain(error, { write: false }));
        }
      }
      host.inert = false;
      focus();
    };
    if (add) return addRegistration(ca, refresh);
    const { pending } = data.returned;
    if (canOrder(pending)) {
      const show = V.ui.setEditorAside(), here = location.hash, session = V.app.session;
      await views.certificate.order({ ...pending, issuerSource: 'adcs-agent' }, { confirm: true });
      if (V.app.expired || V.app.tenantClosed || session !== V.app.session || location.hash !== here) return;
      show();
    }
    return refresh(pending);
  });

  const canOrder = (c) => c?.registrationOnly && !c.latestIssueJob && !c.adcsRequest && c.actions?.issue?.allowed;

  function registrationFields(p, certificates, chosen, returned, required = false) {
    const pending = returned?.pending;
    const fitting = certificates.filter((c) => !c.problem);
    const current = p?.registrationCertificateId;
    const options = [...fitting];
    // A certificate that no longer works stays visible, so that saving something else does not drop it.
    if (current && !fitting.some((c) => c.id === current)) options.unshift({ id: current, ...p.registrationCertificate, problem: 'unusable' });
    const known = chosen === '' || options.some((c) => c.id === chosen);
    const unfit = certificates.filter((c) => c.problem && c.id !== current);
    const hint = [returned?.note, required ? !returned?.note && 'Windows needs a certificate from this CA. VERNIMP keeps the key and renews the certificate.' : 'Windows and Microsoft Intune need a certificate from the same CA here. VERNIMP renews it like any other certificate.',
      !required && !returned?.note && !fitting.length && `This CA has issued none that fits. ${p ? 'Create one on the Certificates page, issue it, and choose it here then.' : 'Add one, issue it, and choose it here then.'}`,
      !returned?.note && !fitting.length && unfit.length > 0 && `Not usable: ${unfit.slice(0, 3).map((c) => `${c.name}, because ${c.message}`).join('; ')}${unfit.length > 3 ? ` and ${unfit.length - 3} more` : ''}.`].filter(Boolean).join(' ');
    return [{ name: 'registrationCertificateId', label: 'Registration certificate', type: 'select', noPlaceholder: true, derivedValue: true,
      value: known ? chosen : current || (!p && !returned && fitting.length === 1 && !fitting[0].delivered ? fitting[0].id : ''),
      required, requiredText: 'Choose a certificate issued by this CA or add one and issue it here.',
      options: [{ value: '', label: required ? 'Choose a registration certificate…' : 'Made by VERNIMP, not for Windows' }, ...options.map((c) => ({ value: c.id, label: required ? c.name || c.id : `${c.name || c.id} (${c.problem ? 'cannot be used' : `valid until ${date(c.expiresAt)}`})` }))],
      hint, hintFor: required && ((id) => {
        const selected = fitting.find((c) => c.id === id);
        return selected && !returned?.note ? `${selected.name || id} is valid until ${date(selected.expiresAt)}. VERNIMP renews it.` : hint;
      }),
      // Only in a new profile: while the form of an existing one waited, somebody else could change the profile.
      help: !p && html`<p class="actions">${pending
        ? html`${button(canOrder(pending) ? 'Issue certificate…' : 'Check again', { data: { 'registration-check': '' } })}
          ${pending.latestIssueJob && html`<a href="#certificates/${encodeURIComponent(pending.id)}">Open the order</a>`}`
        : button('Add a registration certificate…', { data: { 'registration-add': '' } })}</p>` },
    { name: 'registrationDelivered', label: 'Its key may be on another system', type: 'display', flag: false, showWhen: (v) => options.some((c) => c.id === v.registrationCertificateId && c.delivered),
      value: 'Whoever has the key can read what devices send, including their challenges. A certificate of its own for this profile is safer.' },
    { name: 'registrationWarning', label: 'Windows devices cannot enroll', type: 'display', flag: false, showWhen: (v) => !required && authOf(p, v) === 'intune' && !v.registrationCertificateId,
      value: 'Windows devices that Intune manages refuse the certificate of this profile without a registration certificate from the same CA.' }];
  }

  const KEY_USAGES = [['digital_signature', 'Digital signature'], ['digital_signature,key_encipherment', 'Digital signature and key encipherment']];

  // What a person has to know before a template serves devices.
  const ACCOUNT_URI = /^tag:microsoft\.com,2022-09-14:sid:/i;
  const accountNote = (p) => (
    { name: 'agentLimits', label: 'Accounts need a local permission', type: 'display', flag: false, advanced: true,
      showWhen: (v) => {
        if (authOf(p, v) === 'intune' && (p ? managedKinds(p) : v.nameSource === 'intune' ? v.intuneKinds : [])?.includes('subject')) return true;
        const entries = (kind) => (v[kind] || p?.names[kind] || []).filter((entry) => entry.trim());
        if ((v.subject || subjectLines(p?.names.subject)).some((line) => /^\s*EMAILADDRESS\s*=/i.test(line))) return true;
        return entries('emailDomains').length > 0 || entries('upnSuffixes').length > 0 || entries('uriPrefixes').some((prefix) => ACCOUNT_URI.test(prefix.trim()));
      },
      value: 'A certificate with an email address, a user name or an account identifier can sign in as that account. The Windows agent only sends such requests if an administrator of its computer lists them in adcs-operations.json. The agent guide has an example under “Limits for devices”.' });
  const clientAuthNote = (p) => (
    { name: 'clientAuthNote', label: 'Client authentication', type: 'display', flag: false, column: 'right',
      showWhen: (v) => (v.extendedKeyUsages || p?.extendedKeyUsages || []).includes('client_auth'),
      value: 'The device chooses the name in the request, and Windows may accept the certificate as the sign-in of the account with that name. Keep the allowed names narrow. VERNIMP refuses requests with the SID extension. To sign in to Active Directory, the account therefore needs a certificate mapping of its own (KB5014754).' });
  // An EST device certificate is usually what the device presents to a network.
  // Warn only when a use is chosen that leaves client authentication out, not
  // when the field is empty, which keeps whatever the CA issues.
  const estClientAuthWarning = (p) => (
    { name: 'estClientAuthWarning', label: 'Devices cannot sign in to a network', type: 'display', flag: false, column: 'right',
      showWhen: (v) => { const uses = v.extendedKeyUsages || p?.extendedKeyUsages || []; return uses.length > 0 && !uses.includes('client_auth'); },
      value: 'These certificates cannot sign a device in to Wi-Fi, VPN or a network, because this profile leaves out client authentication. Add it under Certificate use if a device needs that. The issuing CA has to allow it.' });

  /** What the form says when Intune manages names: who checks what, what to enter there, and the kinds one step further. */
  const managedFields = (p, adcs) => {
    const chosen = p && managedKinds(p).length ? managedKinds(p) : ['common_name'];
    const byDevice = (v) => (v.intuneKinds || chosen).includes('common_name') && !filled(v.commonNames);
    const where = p ? 'The script on the profile page enters it when it creates the Windows profile in Intune.' : 'After you create the profile, its page shows the exact text to copy.';
    return [
      { name: 'intuneChecks', label: 'What is checked', type: 'display', flag: false,
        value: 'Intune confirms every request, renewals included: the names have to be the ones its profile gives this device. The subject also has to contain the ID of this profile. VERNIMP still checks the key, the certificate use and the limits of the CA, and refuses an added account identifier (SID).' },
      { name: 'intuneSubject', label: 'Subject name format in Intune', type: 'display', mono: true, flag: false, value: intuneSubject(p), hint: `For device certificates. ${where}`, showWhen: byDevice },
      { name: 'intuneMark', label: 'Required in the subject name format in Intune', type: 'display', mono: true, flag: false, value: intuneMark(p), showWhen: (v) => !byDevice(v),
        hint: `Add it once to the subject name format that you use. VERNIMP refuses requests without it.${p ? '' : ' After you create the profile, its page shows the exact text to copy.'}` },
      adcs && { name: 'intuneSignIn', label: 'Windows sign-in', type: 'display', flag: false,
        value: 'Windows may accept such a certificate as the sign-in of the account with that name, and whoever holds a device can forge names like {{DeviceName}}.' },
      !p && { name: 'intuneKinds', label: 'Names that Intune manages', type: 'choices', advanced: true, options: choices(INTUNE_KINDS), value: chosen,
        required: true, requiredText: 'Select at least one, or choose “Only names on this list”.',
        validate: (kinds, all) => kinds.includes('common_name') || NAMES.some(([key]) => all[key]?.length) ? '' : 'Select common names too, or enter allowed names below. Other subject fields alone are not a name.',
        hint: 'Every other kind, such as DNS names and user principal names, needs entries below. Without them it is refused.' },
    ];
  };

  // Not next to names managed by Intune, which are a choice of their own, and not for a public CA, which issues DNS names only.
  const mayAllowAny = (p, v, { ca, intuneNames }) => authOf(p, v) === 'intune' && !isEST(p || v) && !isPublic(ca) && !managedKinds(p || {}).length && !intuneNames;

  function profileFields(p, { caProfiles, dnsProfiles = [], estAvailable, serverAddressSet, intuneNames, registrations = {}, returned, purpose }, values = {}) {
    const printer = purpose === 'printer', windows = purpose === 'intune';
    const ca = caProfiles.find((c) => c.id === (p ? p.caId : values.caId));
    const publicCA = isPublic(ca);
    const adcs = isADCS(ca);
    const est = isEST(p || values);
    const deviceKeys = est ? keyChoices : rsaChoices;
    // Intune can only stand in for a list where it checks each request and the CA takes the answer.
    // The server says whether a new profile may do that at all.
    const fixedManaged = !!p && managedKinds(p).length > 0;
    const canManage = (fixedManaged || !!intuneNames) && !est && !publicCA;
    const nameSource = p ? (fixedManaged ? 'intune' : 'list') : (values.nameSource ?? 'intune');
    const managed = canManage && authOf(p, values) === 'intune' && nameSource === 'intune';
    const listed = (key) => (key === 'subject' ? values.subject ?? subjectLines(p?.names.subject) : values[key] ?? p?.names[key]);
    // Next to the kinds that Intune manages, a list says that it is one, and what it does.
    const intuneFields = managed ? managedFields(p, adcs).filter(Boolean) : [];
    const kinds = p ? managedKinds(p) : (values.intuneKinds || intuneFields.find((f) => f.name === 'intuneKinds')?.value || []);
    const beside = (key, label, hint) => (!managed ? { label, hint } : { label: `Allowed ${lower(label)}`, hint: kinds.includes(LIST_OF[key]?.[0]) ? LIST_OF[key][1] : hint });
    const number = (name, label, extra) => ({ name, label, type: 'number', min: 1, value: p?.[name], column: 'right', half: true, ...extra });
    const offersAny = mayAllowAny(p, values, { ca, intuneNames });
    // The box starts selected only for a saved profile that could have it, and never over a list that somebody has
    // entered since. The form keeps values across a redraw, so a tick from before a change of the method is dropped. A box that
    // somebody cleared stays cleared.
    if (!offersAny && values.anyCommonName) delete values.anyCommonName;
    const savedAny = !!p && mayAllowAny(p, p, { ca, intuneNames }) && (!!p.anyName || anyCommonName(p.names));
    const startsAny = savedAny && !filled(values.commonNames);
    const anyName = (_, all) => (offersAny && all.anyCommonName) || NAMES.some(([key]) => all[key]?.length) ? ''
      : offersAny ? 'Allow at least one kind of name, or select “Allow any common name”.' : 'Allow at least one kind of name.';
    const namesSection = purpose ? 'Allowed names (at least one required)' : 'Allowed names';
    return [
      { name: 'name', label: 'Profile name', section: 'Profile', required: true, maxLength: 120, value: p?.name },
      !p && !purpose && protocolField({ estAvailable, serverAddressSet }),
      p ? { name: 'caId', label: 'Issuing CA', type: 'display', value: caProfiles.find((ca) => ca.id === p.caId)?.name || p.caId }
        : { name: 'caId', label: 'Issuing CA', type: 'select', required: true, options: issuingChoices(caProfiles, dnsProfiles),
          hint: publicCA ? 'VERNIMP orders the certificate from this CA with the key of the device. The CA cannot be changed later.'
            : adcs ? 'A Windows agent sends the request of the device to this CA. The CA cannot be changed later.'
              : 'The CA sets the environment and the outer limits. It cannot be changed later.' },
      !p && ca?.environment === 'production' && { name: 'productionNote', label: 'This profile needs an approval', type: 'display', flag: false,
        value: 'After you create it, an administrator approves it and chooses for how long, 90 days by default. Devices can enroll from then on.' },
      ...(adcs ? [templateField(p, ca, values.template)] : []),
      ...(publicCA ? [{ name: 'publicLimits', label: 'What a public CA does not issue', type: 'display', flag: false,
        value: 'User names, email addresses, IP addresses, internal names such as printer.local, and certificates only for client authentication. Choose a VERNIMP CA or Microsoft AD CS for these.' }] : []),
      est ? { name: 'authorizationInfo', label: 'Authorization of new devices', type: 'display', value: 'Enrollment secret', flag: false,
        hint: 'Create a secret on the profile page. Enter any user name on the device and use the secret as the password. The device renews with its certificate.' }
      : printer ? { name: 'authorizationInfo', label: 'New devices', type: 'display', value: 'One-time password',
        hint: html`${AUTHORIZATION.one_time[1]}${adcs && html` For Windows computers with AD CS, choose <a href="${home}/new">All options</a> and select a registration certificate from this CA.`}` }
      : windows ? { name: 'authorizationInfo', label: 'New devices', type: 'display', value: AUTHORIZATION.intune[0], hint: AUTHORIZATION.intune[1] }
      : fixedManaged ? { name: 'authorizationInfo', label: 'Authorization of new devices', type: 'display', value: 'Microsoft Intune', flag: false,
        hint: 'A profile with names managed by Intune stays with Microsoft Intune. Create a new profile to use another method.' }
      : { name: 'authorization', label: 'Authorization of new devices', type: 'radio', required: true, value: p?.authorization || 'one_time',
        ...(isOrdered(ca) && { hint: `A shared challenge is not offered. The device sends it inside the request, and the ${adcs ? 'AD CS' : 'public'} CA would receive it.` }),
        options: Object.entries(AUTHORIZATION).filter(([value]) => !isOrdered(ca) || value !== 'static').map(([value, [label, hint]]) => ({ value, label: html`${label}<small>${hint}</small>` })) },
      p?.intune && !fixedManaged && { name: 'leavesIntune', label: 'Saving disconnects this profile from Intune', type: 'display', flag: false, showWhen: (v) => v.authorization !== 'intune',
        value: 'VERNIMP drops all reports that Intune has not received yet. Devices with an open request get their certificate without a report, even if you connect the profile again.' },
      !printer && !est && !p?.intune && { name: 'appRegistration', label: 'App registration in Entra ID', type: 'radio', required: true, value: 'script', showWhen: (v) => authOf(p, v) === 'intune',
        options: [{ value: 'script', label: html`Create with a script<small>${p ? 'The' : 'After you create the profile, its'} page gives you a script that connects it to Intune.</small>` },
          { value: 'existing', label: html`Use an existing one<small>You need its two IDs.</small>` }] },
      !printer && !est && (fixedManaged && p.intune
        ? { name: 'tenantIdInfo', label: 'Directory (tenant) ID', type: 'display', mono: true, flag: false, value: p.intune.tenantId,
          hint: 'A profile with names managed by Intune stays with its Entra tenant. Create a new profile for another tenant.' }
        : intuneField(p, 'tenantId', 'Directory (tenant) ID', p?.intune ? 'A profile that has issued certificates or has open requests stays with its tenant.' : 'Both IDs are on the Overview page of the app registration.')),
      !printer && !est && intuneField(p, 'clientId', 'Application (client) ID', p?.intune ? 'After a change, run the script on the profile page. It sets up the app registration with this ID.' : undefined),
      ...(!printer && adcs && !est ? registrationFields(p, registrations[ca.id] || [], values.registrationCertificateId, returned?.ca === ca.id ? returned : null, windows) : []),
      ...(publicCA ? [{ name: 'dnsProfileIds', label: 'DNS providers', section: 'Allowed names', type: 'choices', required: true, requiredText: 'Choose at least one DNS provider.',
        options: dnsProfiles.map((d) => ({ value: d.id, label: d.name, hint: `${V.ui.ENVIRONMENTS[d.environment] || d.environment}; ${d.challenge ? d.challenge.toUpperCase() + ', names' : 'zones'}: ${d.zones.join(', ')}` })),
        value: p?.dnsProfileIds || (dnsProfiles.length === 1 ? [dnsProfiles[0].id] : []), hint: 'VERNIMP proves each name to the CA. Every allowed name must be in one of these zones, and a wildcard needs a provider that writes DNS records.' }] : []),
      canManage && authOf(p, values) === 'intune' && (p ? { name: 'nameSourceInfo', label: 'Who decides about names', section: 'Allowed names', type: 'display', flag: false,
        value: fixedManaged ? `Names managed by Intune (${managedText(p)})` : 'Only names on this list',
        hint: 'To change this, create a new profile here and in Intune.' }
        : { name: 'nameSource', label: 'Who decides about names', section: windows ? 'Name policy' : 'Allowed names', type: 'radio', required: true, value: nameSource,
          hint: 'You cannot change this after you create the profile.',
          options: [{ value: 'intune', label: html`Names managed by Intune<small>Intune compares every request with the names in its own certificate profile.</small>` },
            { value: 'list', label: html`Only names on this list<small>A name also has to match what you enter below.</small>` }] }),
      ...intuneFields,
      offersAny && { name: 'anyCommonName', label: 'Allow any common name', section: namesSection, type: 'checkbox', value: startsAny,
        hint: 'VERNIMP asks Intune about each request, then accepts the common name in it. Alternative names and other subject fields still need an entry below.' },
      ...(publicCA ? NAMES.slice(0, 1) : NAMES).map(([key, label, hint], i) => ({ name: key, ...beside(key, label, (printer || est) && key === 'uriPrefixes' ? 'The start of allowed URIs, for example https://example.test/printers.' : hint), type: 'list', rows: 2,
        value: key === 'commonNames' && savedAny ? p.names.commonNames.filter((name) => name !== '*') : p?.names[key] || [],
        ...(offersAny && key === 'commonNames' && { showWhen: (v) => !(v.anyCommonName ?? startsAny) }),
        ...(i === 0 ? { ...(!publicCA && !offersAny && !(canManage && authOf(p, values) === 'intune') && { section: 'Allowed names' }), ...(!managed && { validate: anyName, validateEmpty: true, validateWith: [...(offersAny ? ['anyCommonName'] : []), ...NAMES.slice(1).map(([other]) => other)] }),
          ...(purpose && !managed && { ...(!offersAny && { section: namesSection }), required: publicCA }) } : {}),
        // A list with entries still counts when Intune manages names, so it stays in sight.
        ...((managed ? !filled(listed(key)) : i > 1) && { advanced: true }) })),
      adcs && accountNote(p),
      { name: 'subject', type: 'list', rows: 2, advanced: !managed || !filled(listed('subject')), value: subjectLines(p?.names.subject), validate: subjectProblem,
        ...beside('subject', 'Other subject fields', publicCA ? 'One allowed value per line, for example O=Example. For devices that always send such fields. A public CA usually leaves them out of the certificate.'
          : `One allowed value per line, for example O=Example or DC=example. An asterisk stands for any text. Possible fields: ${SUBJECT.join(', ')}. ${adcs ? 'The template can leave them out of the certificate.' : 'The certificate contains them as the device sends them.'} A request with any other value is refused.`) },
      ...(publicCA ? [] : [{ name: 'extendedKeyUsages', label: 'Certificate use', section: 'Certificate', type: 'choices', column: 'right', options: usageChoices, value: p?.extendedKeyUsages || [],
        hint: adcs ? 'Select all uses that the template gives. A certificate with any other use is not handed out.' : p ? undefined : 'Select nothing to use what the CA issues.', required: !!p || adcs },
      { name: 'keyUsage', label: 'Key usage', type: 'select', column: 'right', required: true, noPlaceholder: true,
        ...(adcs && { hint: 'The most that a request may ask for and the template may give.' }),
        options: choices(adcs ? [KEY_USAGES[1], KEY_USAGES[0]] : [...(p ? [] : [['ca', 'What the CA issues']]), ...KEY_USAGES]),
        value: p ? (p.keyUsages.includes('key_encipherment') ? 'digital_signature,key_encipherment' : 'digital_signature') : adcs ? 'digital_signature,key_encipherment' : 'ca' }]),
      adcs && !managed && clientAuthNote(p),
      est && estClientAuthWarning(p),
      { name: est ? 'estKeyTypes' : 'keyTypes', label: 'Device keys', ...(publicCA && { section: 'Certificate' }), type: 'choices', column: 'right', options: deviceKeys, value: p?.keyTypes || deviceKeys.map((k) => k.value), required: true,
        hint: est ? undefined : 'SCEP replies are encrypted to the device key, so only RSA keys work.' },
      !isOrdered(ca) && number('validityDays', 'Validity (days)', { max: 1825, required: !!p, hint: p ? undefined : 'Empty uses the validity of the CA.' }),
      number('maxPerHour', 'Certificates per hour', { max: 10000, value: p?.maxPerHour || 60, required: true }),
      { name: 'allowRenewal', label: 'Allow renewal with the existing certificate', section: 'Renewal', type: 'checkbox', column: 'right', value: p ? p.allowRenewal : true,
        hint: est ? 'The device signs in with its current certificate and needs no new secret.' : printer ? 'The device signs the request with its current certificate and needs no new password.' : windows ? 'Intune provides a new challenge for each renewal.' : 'The device signs the request with its current certificate and needs no new challenge. With Intune, each renewal brings one.' },
      number('renewalDays', 'Renewal window (days before expiry)', { max: publicCA ? 90 : 1825, half: false, required: !!p, showWhen: (v) => v.allowRenewal !== false,
        hint: p ? undefined : isOrdered(ca) ? 'Empty uses 30 days.' : 'Empty uses the last fifth of the validity.' }),
      !windows && !est && { name: 'allowHttp', label: 'Accept plain HTTP', section: 'Connection', type: 'checkbox', column: 'right', value: !!p?.allowHttp,
        hint: 'For devices that cannot use HTTPS. Names become readable on the network, and the device must compare the CA fingerprint.' },
      !windows && !est && { name: 'allow3des', label: 'Accept 3DES from old devices', type: 'checkbox', column: 'right', value: !!p?.allow3des,
        hint: 'For printers and other devices that cannot encrypt with AES. 3DES is outdated, so give these devices a profile of their own with only their names.' },
    ].filter(Boolean);
  }

  function profileBody(v, p, { caProfiles, intuneNames }) {
    const ca = caProfiles.find((c) => c.id === (p ? p.caId : v.caId));
    const publicCA = isPublic(ca);
    const est = isEST(p || v);
    const fixedManaged = !!p && managedKinds(p).length > 0;
    const authorization = est ? 'one_time' : fixedManaged ? 'intune' : v.authorization;
    const any = mayAllowAny(p, { ...v, authorization }, { ca, intuneNames }) && v.anyCommonName;
    const subject = {};
    for (const line of v.subject || []) {
      const [field, ...value] = line.split('=');
      (subject[field.trim().toUpperCase()] ||= []).push(value.join('=').trim());
    }
    return {
      name: v.name, protocol: est ? 'est' : 'scep', caId: p ? p.caId : v.caId, authorization,
      names: { ...Object.fromEntries(NAMES.map(([key]) => [key, !publicCA || key === 'dns' ? v[key] || [] : []])), ...(any && { commonNames: ['*'] }), subject,
        ...(fixedManaged ? { intune: managedKinds(p) }
          : !p && intuneNames && authorization === 'intune' && !publicCA && v.nameSource === 'intune' && { intune: v.intuneKinds?.length ? v.intuneKinds : ['common_name'] }) },
      ...(publicCA ? { dnsProfileIds: v.dnsProfileIds, keyUsages: [], extendedKeyUsages: ['server_auth'], validityDays: 0 }
        : { keyUsages: v.keyUsage === 'ca' ? [] : v.keyUsage.split(','), extendedKeyUsages: v.extendedKeyUsages, validityDays: isADCS(ca) ? 0 : v.validityDays || 0 }),
      ...(isADCS(ca) && { template: v.template.template }),
      ...(isADCS(ca) && !est && { registrationCertificateId: v.registrationCertificateId || '' }),
      ...(existingApp(p, { ...v, authorization }) && { intune: { tenantId: (fixedManaged && p.intune ? p.intune.tenantId : v.tenantId).trim(), clientId: v.clientId.trim() } }),
      keyTypes: est ? v.estKeyTypes : v.keyTypes,
      allowRenewal: !!v.allowRenewal, renewalDays: v.renewalDays || (p ? p.renewalDays : 0), maxPerHour: v.maxPerHour || 0, allowHttp: !est && !!v.allowHttp, ...(!est && { allow3des: !!v.allow3des }),
    };
  }

  // The form of a device identity profile: only what an administrator decides. The rest is fixed and shown once.
  const deviceIDs = (lines = []) => lines.map((line) => line.trim()).filter(Boolean);
  const UNLISTED = 'VERNIMP makes a new mark and refuses the old one. It accepts requests again once the Intune profile has the new mark, and the profile page names each step. Sync one device first and check its certificate. In production, approve the profile again too. Issued certificates stay as they are.';
  // The limit of the mark. It belongs where somebody decides to go without a list, not only in the details.
  const UNSEEN = 'VERNIMP does not see every kind of Intune profile, for example none in the settings catalog. If one of those lets a device or its user influence the common name, as CN={{DeviceName}} does, a device could get a certificate with the ID of another one. The mark that VERNIMP puts into the requests does not protect against that. Changes between two readings are not noticed either.';
  const UNSEEN_STEP = 'Look for such profiles in Intune first. A list limits certificates to the IDs on it.';
  function deviceFields(p, { caProfiles }, values = {}) {
    const ca = caProfiles.find((c) => c.id === (p ? p.caId : values.caId));
    const number = (name, label, extra) => ({ name, label, type: 'number', min: 1, value: p?.[name], column: 'right', half: true, ...extra });
    return [
      { name: 'name', label: 'Profile name', section: 'Profile', required: true, maxLength: 120, value: p?.name },
      p ? { name: 'caId', label: 'Issuing CA', type: 'display', value: ca?.name || p.caId }
        : { name: 'caId', label: 'Issuing CA', type: 'select', required: true, options: vernimpChoices(caProfiles),
          hint: 'Only VERNIMP CAs. The CA must allow client certificates and must not limit names. The CA cannot be changed later.' },
      { name: 'authorizationInfo', label: 'New devices', type: 'display', value: 'SCEP, checked by Microsoft Intune', flag: false,
        hint: 'Intune confirms every request, renewals included. Connect the profile to your Entra tenant before devices enroll.' },
      !p && ca?.environment === 'production' && { name: 'productionNote', label: 'This profile needs an approval', type: 'display', flag: false,
        value: 'After you create it, an administrator approves it and chooses for how long, 90 days by default. Devices can enroll from then on.' },
      !p?.intune && { name: 'appRegistration', label: 'App registration in Entra ID', type: 'radio', required: true, value: 'script',
        options: [{ value: 'script', label: html`Create with a script<small>${p ? 'The profile page has' : 'After you create the profile, its page gives you'} a script that connects it to Intune.</small>` },
          { value: 'existing', label: html`Use an existing one<small>You need its two IDs.</small>` }] },
      p?.intune ? { name: 'tenantIdInfo', label: 'Directory (tenant) ID', type: 'display', mono: true, flag: false, value: p.intune.tenantId,
        hint: 'A device identity profile stays with its Entra tenant. Create a new profile for another tenant.' }
        : intuneField(p, 'tenantId', 'Directory (tenant) ID', 'Both IDs are on the Overview page of the app registration. The tenant cannot be changed later.'),
      intuneField(p, 'clientId', 'Application (client) ID', p?.intune ? 'After a change, run the script on the profile page. It sets up the app registration with this ID.' : undefined),
      { name: 'devices', label: 'Which devices', section: 'Devices', type: 'radio', required: true, value: p && !p.withoutList ? 'list' : 'all',
        options: [{ value: 'all', label: html`Every device that Intune assigns the profile to<small>Anyone who can edit or assign SCEP profiles in this Intune tenant can then cause certificates.</small>` },
          { value: 'list', label: html`Only the devices on a list<small>You enter the Entra device ID of each device.</small>` }] },
      p && !p.withoutList && { name: 'unlistedInfo', label: 'What changes', type: 'display', flag: false, showWhen: (v) => v.devices === 'all', value: UNLISTED },
      { name: 'unseenInfo', label: 'Limit of this check', type: 'display', flag: false, showWhen: (v) => v.devices === 'all', value: UNSEEN, hint: UNSEEN_STEP },
      { name: 'commonNames', label: 'Allowed device IDs', type: 'list', rows: 4, required: true, value: p?.names.commonNames || [], showWhen: (v) => v.devices === 'list',
        requiredText: 'Enter at least one Entra device ID.',
        hint: 'One Entra device ID per line, as Entra ID shows it under Devices, for example 0dc7b83d-1f2e-4a5b-9c8d-7e6f5a4b3c2d. Only these devices get a certificate, renewals included.',
        validate: (lines) => {
          const bad = deviceIDs(lines).find((id) => !UUID.test(id) || /^[0-]+$/.test(id));
          return bad ? `“${bad}” is not an Entra device ID. Copy the Device ID from the device in Entra ID, one per line.` : deviceIDs(lines).length ? '' : 'Enter at least one Entra device ID.';
        } },
      { name: 'deviceCertificate', label: 'Every certificate', section: 'Certificate', type: 'display', flag: false, column: 'right',
        value: html`Subject <code>${DEVICE_SUBJECT}</code> and nothing else. Client authentication, digital signature, no alternative names.`,
        hint: 'For Wi-Fi, VPN and network sign-in that check the device ID. A service that trusts the CA can accept the certificates of all its profiles, so use a separate CA where services must stay apart. VERNIMP does not check whether a device is disabled in Entra ID.' },
      { name: 'deviceNoSID', label: 'No Active Directory sign-in', type: 'display', flag: false, column: 'right',
        value: 'The certificate has no account identifier (SID), so it gives no SID-based Kerberos mapping. VERNIMP refuses requests that contain one, for example when the Intune profile uses {{OnPremisesSecurityIdentifier}}.' },
      { name: 'keyTypes', label: 'Device keys', type: 'choices', column: 'right', options: rsaChoices, value: p?.keyTypes || rsaChoices.map((k) => k.value), required: true,
        hint: 'SCEP replies are encrypted to the device key, so only RSA keys work.' },
      number('validityDays', 'Validity (days)', { max: 1825, required: !!p, hint: p ? undefined : 'Empty uses the validity of the CA.' }),
      number('maxPerHour', 'Certificates per hour', { max: 10000, value: p?.maxPerHour || 60, required: true }),
      { name: 'allowRenewal', label: 'Allow renewal with the existing certificate', section: 'Renewal', type: 'checkbox', column: 'right', value: p ? p.allowRenewal : true,
        hint: 'Intune provides a new challenge for each renewal. With a list, the device ID must still be on it.' },
      number('renewalDays', 'Renewal window (days before expiry)', { max: 1825, half: false, required: !!p, showWhen: (v) => v.allowRenewal !== false,
        hint: p ? undefined : 'Empty uses the last fifth of the validity.' }),
    ].filter(Boolean).map((f) => f.showWhen ? { ...f, showWhen: (v) => f.showWhen({ ...v, authorization: 'intune' }) } : f);
  }
  function deviceBody(v, p) {
    const values = { ...v, authorization: 'intune' };
    return {
      name: v.name, kind: DEVICE_KIND, protocol: 'scep', caId: p ? p.caId : v.caId, authorization: 'intune',
      ...(v.devices === 'all' && { withoutList: true }),
      names: { ...Object.fromEntries(NAMES.map(([key]) => [key, []])), commonNames: v.devices === 'all' ? [] : deviceIDs(v.commonNames), subject: {} },
      keyUsages: ['digital_signature'], extendedKeyUsages: ['client_auth'], validityDays: v.validityDays || 0,
      ...(existingApp(p, values) && { intune: { tenantId: (p?.intune ? p.intune.tenantId : v.tenantId).trim(), clientId: v.clientId.trim() } }),
      keyTypes: v.keyTypes, allowRenewal: !!v.allowRenewal, renewalDays: v.renewalDays || (p ? p.renewalDays : 0), maxPerHour: v.maxPerHour || 0, allowHttp: false,
    };
  }

  // Give the choice its own history entry so Back can return here. The
  // original /new link continues to open the full form.
  const choosePurpose = home + '/new?purpose=choose';
  const needsEST = (data) => data.estAvailable === false && data.serverAddressSet !== false;
  const noEST = 'This server has no EST address yet.';
  views['settings-scep-purpose'] = {
    base: home, opener: choosePurpose, title: 'How will devices enroll?',
    load: (_, data) => data,
    bind(_root, data, _route, { host }) {
      const options = [
        ['?purpose=intune', 'Devices managed by Microsoft Intune', 'Uses SCEP. Intune checks every request. Connect to your Entra tenant before devices enroll.'],
        ['?purpose=device-id', 'Intune devices: certificate with the Entra device ID', 'For Wi-Fi, VPN and network sign-in. The certificate names the device ID alone. Needs a VERNIMP CA.'],
        ['?purpose=printer', 'Printer or other device that uses SCEP', 'Each new device gets a one-time password. RSA keys only.'],
        ['?purpose=est', 'Device that uses EST', 'Enrolls over HTTPS with an enrollment secret you create. RSA or elliptic-curve keys.', needsEST(data)],
        ['', 'All options', 'Choose the protocol and authorization yourself.'],
      ];
      V.ui.put(host, html`<div class="form"><div class="editor-fields">
        <ul class="secure-list">${options.map(([query, label, hint, off]) => html`<li><a class="secure-row" href="${home}/new${query}">
          <span class="secure-name"><strong>${label}</strong><small>${hint}</small>
            ${off && html`<small>${chip('neutral', 'Off. ' + noEST)}</small>`}</span><span class="secure-chevron" aria-hidden="true">›</span>
        </a></li>`)}</ul>
        <p class="hint">Not sure? Check the device’s certificate page or its manual.</p>
      </div><div class="form-actions">${button('Cancel', { action: 'cancel-editor' })}</div></div>`);
    },
  };

  views['settings-scep'] = {
    section: 'settings',
    title: 'SCEP and EST',
    load: () => Promise.all([load('scepProfiles'), load('caProfiles')]).then(([data, { caProfiles }]) => ({ ...data, caProfiles })),
    render({ profiles, caProfiles, attempts = [], unmatchedAttempts }) {
      const add = may('manage') && !api.isSample() ? linkButton('New profile', choosePurpose, 'primary') : '';
      const failed = attempts.length + (unmatchedAttempts?.length || 0) > 0;
      return html`${V.settingsTitle('scep', 'Issue certificates to printers, network devices and managed clients that request them through SCEP or EST.', add)}
        ${failed && deviceAttempts(attempts, unmatchedAttempts, profiles)}
        ${panel('Profiles', profiles.length ? table(['Profile', fit('Protocol'), 'Issuing CA', 'Authorization', fit('Status'), fit('Environment')],
          profiles.map((p) => [
            html`<a href="${profileHref(p.id)}"><strong>${p.name}</strong></a>${p.pending > 0 && html`<small>${plural(p.pending, 'request')} waiting</small>`}`,
            protocolName(p), caProfiles.find((ca) => ca.id === p.caId)?.name || p.caId, authorizationName(p),
            html`${statusChip(p.status)}${endsSoon(p) && html`<small>${daysLeft(p) < 1 ? 'Grant ends today' : `Grant ends in ${plural(daysLeft(p), 'day')}`}</small>`}`, environment(p.environment),
          ]), 'SCEP and EST profiles') : may('manage')
            ? empty('No profiles', 'A profile has its own address and decides which devices get a certificate, for which names and from which CA.')
            : empty('No profiles', 'A VERNIMP administrator creates the profiles. Ask one for the address your device should use.'), { count: profiles.length })}
        ${!failed && profiles.length > 0 && deviceAttempts(attempts, unmatchedAttempts, profiles)}`;
    },
  };

  const estSetup = {
    base: home, opener: choosePurpose, title: 'New EST profile',
    load: (_, data) => data,
    bind(_root, _data, _route, { host, onCancel }) {
      const allowed = V.serverSettings.allowed();
      V.ui.put(host, html`<p>${noEST}${!allowed && ' Ask a platform administrator to set it.'}</p>
        <div class="dialog-footer actions">${button('Cancel', { action: 'cancel-editor' })}
          ${allowed && button('Set the EST address…', { tone: 'primary', data: { 'est-address': '' } })}</div>`);
      if (allowed) $('[data-est-address]', host).onclick = async () => {
        // Let the list restore focus to New profile before the next dialog saves its opener.
        const token = V.current.token;
        await onCancel();
        if (V.current.token !== token + 1 || location.hash !== home || $('#modal').open || !V.serverSettings.allowed()) return;
        V.serverSettings.estAddress(() => { location.hash = home + '/new?purpose=est'; });
      };
    },
  };

  views['settings-scep-new'] = {
    base: home, opener: choosePurpose,
    forPage: (data, { purpose }) => (purpose === 'est' && needsEST(data) && estSetup)
      || (purpose === 'device-id' && { ...views['settings-scep-new'], forPage: undefined, description: 'Intune devices request a certificate with their Entra device ID. Test one device first.' }),
    title: ({ purpose } = {}) => purpose === 'est' ? 'New EST profile' : purpose === 'printer' ? 'SCEP for printers and other devices' : purpose === 'intune' ? 'SCEP for Microsoft Intune' : purpose === 'device-id' ? 'Entra device ID for Intune devices' : 'New SCEP or EST profile',
    description: 'Choose the names a device may request and the certificate it receives.',
    wide: true,
    async load({ purpose }, { caProfiles, estAvailable, serverAddressSet, intuneNames }) {
      if (purpose === 'device-id') return { purpose, caProfiles, dnsProfiles: [], serverAddressSet, registrations: {} };
      const { dnsProfiles } = purpose === 'intune' ? { dnsProfiles: [] } : await load('dnsProfiles');
      return { purpose, caProfiles, dnsProfiles, estAvailable, serverAddressSet, intuneNames, registrations: purpose === 'printer' || purpose === 'est' ? {} : await registrationsOf(caProfiles) };
    },
    destination: (profile) => profileHref(profile.id),
    unavailable({ purpose, caProfiles, dnsProfiles, serverAddressSet }) {
      const est = purpose === 'est';
      if (purpose && serverAddressSet === false) return html`<p>${missing(`${est ? 'EST' : 'SCEP'} needs a server address.`, 'public_url', 'console', 'Settings → Server settings → Console access → Server address')}</p>
        ${est && html`<p>${checkListener()}</p>`}`;
      if (purpose === 'device-id') return !vernimpChoices(caProfiles).length && html`<p>Create and activate a VERNIMP issuing CA first. A device identity profile cannot use AD CS or a public CA.</p>
        <p>${linkButton('Certificate authorities', '#settings/ca')}</p>`;
      return !issuingChoices(caProfiles, dnsProfiles).length && html`<p>${purpose === 'intune' ? 'Create and activate a VERNIMP issuing CA or add Microsoft AD CS for Windows devices.' : 'Create and activate a VERNIMP issuing CA first, add Microsoft AD CS, or add an ACME CA and a DNS provider.'}</p>
        <p>${linkButton('Certificate authorities', '#settings/ca')}</p>`;
    },
    bind(root, data, _route, { host, labelledBy, onSaved, onCancel }) {
      // The purpose fixes two choices. Use the same values for visibility,
      // validation and the submitted policy, including after a redraw.
      const device = data.purpose === 'device-id';
      const choicesFor = (v) => data.purpose ? { ...v, protocol: data.purpose === 'est' ? 'est' : 'scep', authorization: data.purpose === 'intune' ? 'intune' : 'one_time' } : v;
      const form = V.forms.mount(host, {
        id: 'scep-profile', labelledBy, submit: 'Create profile', onCancel, columns: true,
        fields: (values) => device ? deviceFields(null, data, values) : profileFields(null, data, choicesFor(values)).map((f) => data.purpose && f.showWhen ? { ...f, showWhen: (v) => f.showWhen(choicesFor(v)) } : f),
        redrawOn: ['caId', 'protocol', 'authorization', 'nameSource', 'intuneKinds'],
        onSubmit: (v, { keyFor }) => { const body = device ? deviceBody(v, null) : profileBody(choicesFor(v), null, data); return api.call('createSCEPProfile', { body, idempotencyKey: keyFor(body) }); },
        async onSuccess(result) {
          const secret = take(result);
          await onSaved(result);
          if (secret) showChallenge(secret, `Enter it on every device that enrolls through ${result.name}.`);
        },
      });
      bindRegistration(root, form, data);
    },
  };

  views['settings-scep-profile'] = {
    section: 'settings',
    parent: ['settings/scep', 'SCEP and EST'],
    title: (d) => d.profile.name,
    async load({ id }) {
      const own = (name) => load(name, id).catch((error) => { error.gone = error.missing; throw error; });
      const [profile, { caProfiles }, { requests, attempts }, { dnsProfiles }] = await Promise.all([own('scepProfile'), load('caProfiles'), own('scepRequests'), load('dnsProfiles')]);
      const { challenges } = profile.authorization === 'one_time' && may('manage') ? await own('scepChallenges') : { challenges: [] };
      const ca = caProfiles.find((c) => c.id === profile.caId);
      const registrations = !isEST(profile) && isADCS(ca) && may('manage') ? await registrationsOf([ca]) : {};
      const script = may('manage') && Date.parse(profile.intuneCertificate?.expiresAt) > Date.now()
        ? await load('getSCEPIntuneScript', id).catch((error) => ({ problem: V.forms.explain(error, { write: false }) })) : null;
      return { profile, caProfiles, dnsProfiles, ca, requests, attempts, challenges, registrations, script };
    },
    bind(main, { profile: p, script }) {
      // A choice in the comparison with Intune outlives a redraw of the page.
      const names = $('#scep-intune-names', main);
      if (names) names.onchange = ({ target }) => { const now = readingOf(V.current.data.profile); if (now?.list && target.name === 'intuneSource') (now.list.chosen ||= {})[target.value] = target.checked; };
      const host = $('#scep-intune-connect', main);
      if (!host) return;
      V.forms.mount(host, {
        id: 'scep-intune', labelledBy: 'scep-intune-connect-title', submit: 'Save and check connection',
        fields: [{ name: 'result', label: 'Result of the script', type: 'textarea', rows: 2, mono: true, required: true, flag: false, requiredText: 'Paste the last line of the script.',
          hint: 'The last line of the script. It starts with VERNIMP-INTUNE.', validate: (value) => scriptResult(value, p).problem || '' }],
        onSubmit: ({ result }) => api.call('connectSCEPIntune', { params: { id: p.id }, body: scriptResult(result, p).intune }),
        onSuccess: (saved) => checkIntune(p.id, script, saved.status === 'grant_needed'),
      });
      // The script stays the one primary action of this panel.
      $('button[type=submit]', host)?.classList.remove('primary');
    },
    render({ profile: p, ca, dnsProfiles = [], requests, attempts = [], challenges, script }) {
      const admin = may('manage');
      const issued = requests.some((r) => r.certificateId);
      const actions = admin && html`${button('Edit…', { action: 'edit-scep-profile' })}
        ${button(p.enabled ? 'Turn off…' : 'Turn on', { action: p.enabled ? 'stop-scep-profile' : 'start-scep-profile' })}
        ${!issued && button('Delete…', { action: 'delete-scep-profile' })}`;
      return html`${title(p.name, `${protocolName(p)}, ${authorizationName(p).toLowerCase().replace('intune', 'Intune').replace('microsoft', 'Microsoft')}${isDevice(p) ? ', Entra device ID' : ''}`, html`${environment(p.environment)}${statusChip(p.status)}${actions}`)}
        ${attention(p, ca, admin, script)}
        ${p.registrationCertificate?.delivered && html`<div class="notice" role="status"><p>A delivery is or was set up for the registration certificate <a href="#certificates/${p.registrationCertificateId}">${p.registrationCertificate.name}</a>. Whoever has its key on that system can read recorded requests of devices, including their challenges. Use a certificate that is delivered nowhere.</p>${
          admin && html`<div class="actions">${button('Choose another certificate…', { action: 'edit-scep-profile' })}</div>`}</div>`}
        ${p.status === 'connect_needed' && intunePanel(p, ca, admin, script)}
        ${connection(p, ca)}
        ${admin && p.authorization === 'static' && panel('Shared challenge', html`<p>${p.challengeSet
          ? 'A challenge is stored encrypted and cannot be shown again. Replacing it stops new devices that still use the old one. Renewals continue.'
          : 'No challenge is set. New devices cannot enroll.'}</p>
          ${button(p.challengeSet ? 'Replace challenge…' : 'Create challenge', { action: 'rotate-scep-challenge' })}`)}
        ${admin && p.authorization === 'one_time' && challengePanel(p, challenges)}
        ${p.authorization === 'intune' && p.status !== 'connect_needed' && intunePanel(p, ca, admin, script)}
        ${admin && p.authorization === 'intune' && p.intune && profileNames(p, ca)}
        ${attempts.length > 0 && deviceAttempts(attempts)}
        ${history(p, ca, requests, admin)}
        ${policy(p, ca, dnsProfiles)}
        ${p.environment === 'production' && p.grantId && panel('Production grant', html`<dl class="facts">
          <div><dt>State</dt><dd>${p.grantState === 'active' ? chip('success', 'Active') : chip('warning', { expired: 'Expired', scope_changed: 'Does not cover the change' }[p.grantState] || 'Ended')}</dd></div>
          <div><dt>Ends</dt><dd>${dateTime(p.grantExpiresAt)}</dd></div></dl>
          ${p.grantState === 'active' && html`<p>${endsIn(p)}${daysLeft(p) >= GRANT_SOON && ' Devices then receive no certificates, and renewals are refused, until you approve the profile again.'}</p>`}
          <div class="actions">${admin && p.grantState === 'active' && html`${button('Extend…', { action: 'grant-scep-profile', data: { extend: 1 } })} ${button('End grant…', { action: 'revoke-scep-grant' })}`}
            <a href="#approvals">Approvals</a></div>`)}`;
    },
  };

  const timeLeft = (p) => (Date.parse(p.grantExpiresAt) - V.ui.clock.now()) / 864e5;
  const daysLeft = (p) => Math.floor(timeLeft(p));
  // Rounded, so that a grant of 365 days does not read as 364 a moment after its approval.
  const endsIn = (p) => (daysLeft(p) < 1 ? 'The production grant ends in less than a day.' : `The production grant ends in ${plural(Math.round(timeLeft(p)), 'day')}.`);
  const GRANT_SOON = 14; // days, as the alert of the server starts by default
  const endsSoon = (p) => p.status !== 'disabled' && p.grantState === 'active' && daysLeft(p) < GRANT_SOON;

  // The certificates that AD CS issued and VERNIMP withheld, each with its link and the ID to revoke.
  const withheldItems = (list, device) => html`<ul>${list.map((c) => html`<li>${c.adcsRequestId ? `CA request ${c.adcsRequestId}` : device ? 'Certificate' : 'A request without a known ID'}: <a class="break" href="#certificates/${c.certificateId}">${c.names.join(', ') || 'Open certificate'}</a></li>`)}</ul>`;
  const withheldList = (p) => { const all = p.stopped.certificates, device = isDevice(p);
    return html`${withheldItems(all.slice(0, 20), device)}${
      all.length > 20 && html`<details class="destination"><summary>Show ${all.length - 20} more</summary>${withheldItems(all.slice(20), device)}</details>`}`; };

  function attention(p, ca, admin, script) {
    if (p.stopped && isDevice(p)) return html`<div class="notice" role="status"><p><strong>This profile issues no certificates.</strong> VERNIMP kept a signed certificate from its device. It is still valid until you revoke it. New requests are refused.</p>
      <ol>
        <li>Open the certificate and revoke it there: ${withheldList(p)}</li>
        <li>Read the reason under Enrollments. If the certificate had more than the device ID or another use, correct the settings of <a href="${caHref(ca, p.caId)}">${ca?.name || 'the issuing CA'}</a>.</li>
        <li>${admin ? 'Let the profile go on. Saving a change of the profile does that too.' : 'An administrator then lets the profile go on.'}</li>
      </ol>
      ${admin && html`<div class="actions">${button('Go on…', { action: 'resume-scep-profile', tone: 'primary' })} ${button('Edit profile…', { action: 'edit-scep-profile' })}</div>`}</div>`;
    if (p.stopped) return html`<div class="notice" role="status"><p><strong>This profile sends nothing to the CA.</strong> AD CS issued a certificate that the profile does not allow, so the device did not receive it. New requests are refused, and their challenges or secrets stay valid.</p>
      <ol>
        <li>Revoke at the CA: ${withheldList(p)}</li>
        <li>Open the certificate to see what was wrong. Correct the template <code class="break">${p.template}</code> or this profile.</li>
        <li>${admin ? 'Let the profile go on. Saving a change of the profile does that too.' : 'An administrator then lets the profile go on.'}</li>
      </ol>
      ${admin && html`<div class="actions">${button('Go on…', { action: 'resume-scep-profile', tone: 'primary' })} ${button('Edit profile…', { action: 'edit-scep-profile' })}</div>`}</div>`;
    const notice = (text, action) => html`<div class="notice" role="status"><p>${text}</p>${admin && action && html`<div class="actions">${action}</div>`}</div>`;
    if (p.status === 'grant_needed') return notice(p.grantState === 'scope_changed'
      ? 'The CA configuration or the template has changed, or none of the approved Windows agents is left. Nothing is sent to the CA until you approve the profile again.' : p.grantId
      ? 'The production grant has ended. Devices receive no certificates, and renewals are refused, until you approve a new one.'
      : 'This profile issues production certificates. Devices can enroll after you approve it. You choose for how long, 90 days by default.',
    button('Approve enrollment…', { action: 'grant-scep-profile', tone: 'primary' }));
    if (p.status === 'connect_needed') return notice(`This profile is not connected to Intune yet, so devices cannot enroll. ${admin ? 'Run the script below.' : 'An administrator connects it on this page.'}`);
    if (p.status === 'proof_needed') return enrollmentNotice(p, admin, script);
    if (p.status === 'credential_needed') return notice('The certificate for the app registration has expired or is missing. VERNIMP cannot ask Intune, and devices receive no certificates.',
      button('Create certificate…', { action: 'replace-scep-intune-certificate', tone: 'primary' }));
    if (p.status === 'listener_needed') return notice(`This profile has no EST address for devices. It needs the address of the EST listener and the server address. ${V.ui.settingOpen('server') ? 'Check both in the server settings.' : 'Ask a platform administrator to check both.'}`,
      V.ui.settingOpen('server') && linkButton('Open Server settings', '#settings/server/listeners?setting=est_listen'));
    if (p.status === 'agent_update_needed') return notice(p.authorization === 'intune'
      ? 'Windows requests with a validity period wait until an approved agent runs version 1.1.51 or later. Requests without a validity period can go ahead with version 1.1.42 or later.'
      : 'SCEP and EST requests wait until an approved Windows agent runs version 1.1.42 or later.',
    linkButton('Open Agents', '#agents'));
    if (p.status === 'unavailable') return notice('The registration certificate of this profile has expired or is missing. VERNIMP renews it while the issuing CA is active.',
      linkButton('Open issuing CA', caHref(ca, p.caId)));
    const r = p.registrationCertificate;
    const certificate = r && (r.problem === 'missing' ? 'the chosen certificate' : html`<a href="#certificates/${r.id}">${r.name}</a>`);
    if (p.status === 'registration_needed') return notice(html`Devices get no answer, because ${certificate} cannot be the registration certificate: ${r?.message}. VERNIMP does not use another one instead.`,
      button('Choose another certificate…', { action: 'edit-scep-profile' }));
    if (r?.otherIssuer) return notice(html`${ca?.name || 'The CA'} now signs with a new CA certificate, but ${certificate} still comes from the previous one. Windows devices refuse new certificates until you renew it.`);
    if (p.unapprovedAgents?.length) return notice(`The production grant does not name ${new Intl.ListFormat('en-GB').format(p.unapprovedAgents)}. Requests of this profile go only to the approved Windows agents until you approve it again.`,
      button('Approve enrollment…', { action: 'grant-scep-profile' }));
    if (p.authorization === 'intune' && isADCS(ca) && !p.registrationCertificateId && p.status !== 'disabled') return notice(html`Windows devices cannot enroll. They need a registration certificate from ${ca.name}, and this profile has none. ${REGISTRATION_NEEDS}`,
      button('Choose a certificate…', { action: 'edit-scep-profile' }));
    if (endsSoon(p)) return notice(`${endsIn(p)} Devices then receive no certificates, and renewals are refused.${admin ? '' : ' An administrator can extend it.'}`, button('Extend…', { action: 'grant-scep-profile', data: { extend: 1 } }));
    if (p.status === 'disabled') return notice('This profile is off. Its address answers like one that does not exist. Issued certificates stay valid.');
    return '';
  }

  // Why the mark of a profile without a list no longer counts.
  const MARK_LOST = {
    open: 'Another Intune profile could request the ID of any device.', format: 'The Intune profile with the mark had other settings.', copy: 'Two Intune profiles had the mark.',
    changed: 'The Intune profile was changed, replaced or deleted.', early: 'The Intune profile was assigned before VERNIMP could check the others.',
    gap: 'VERNIMP could not read Intune for a while, and another SCEP profile changed meanwhile.', restored: 'VERNIMP was restored from a backup and does not know what happened since.',
  };
  // The one thing that is missing before devices without a list can enroll, and the button that settles it.
  function enrollmentStep(e, script) {
    const name = html`<strong class="break">${e.intuneProfile || 'without a name'}</strong>`;
    const check = button('Check now', { action: 'check-scep-intune', tone: 'primary' });
    const step = (why, next, action = check) => ({ why, next, action });
    const format = script?.subject ? html`: <code class="break">${script.subject}</code>` : ', shown below under Set up by hand.';
    switch (e.state) {
      case 'unread': return step('VERNIMP has not read the SCEP profiles in Intune yet, or not for a while.', 'Wait, VERNIMP reads them by itself. Or check now.');
      case 'refused': return step('The app registration may not read the profiles in Intune.', 'Run the script below again. It adds the permission that is missing. Entra ID can then need a few minutes.');
      case 'failed': return step(html`The profiles in Intune could not be read. ${e.detail}`, 'Wait, VERNIMP tries again by itself. Or check now.');
      case 'missing': return step('No Intune profile has the mark of this profile yet.', html`Run the script below, which creates it. If you have one already, set its <strong>Subject name format</strong> to the current value${format}`);
      case 'assign': return step(html`The Intune profile ${name} is assigned to nobody.`, html`In Intune, assign it and its trusted certificate profiles to the same group of devices. Start with one device, and check the ID in its certificate before you add more.`);
      case 'confirm': return step(html`The assignments of the Intune profile ${name} changed.`, 'Compare its groups and filters with Intune, then accept them.', button('Accept assignments…', { action: 'confirm-scep-intune-assignments', tone: 'primary' }));
      case 'open': return step(html`The Intune profile ${name} could request the ID of any device. ${e.detail}`, 'Correct or delete it in Intune, or use a list of devices here.');
      case 'format': return step(html`The Intune profile ${name} has the mark, but other settings.`, html`Correct it in Intune. It needs a device certificate, no alternative names and exactly this <strong>Subject name format</strong>${format}`);
      case 'copy': return step(html`Another Intune profile has the same mark: ${name}.`, 'Keep one and delete the others in Intune.');
      case 'changed': return step('The Intune profile was changed, replaced or deleted.', 'Check now to see what is missing.');
      case 'new_mark': return step(html`The mark no longer counts. ${MARK_LOST[e.cause] || ''}`, 'Create a new mark, then set it in Intune.', button('New mark…', { action: 'new-scep-intune-mark', tone: 'primary' }));
    }
    return step('VERNIMP has not checked the profiles in Intune.', 'Check now.');
  }
  function enrollmentNotice(p, admin, script) {
    const e = p.deviceEnrollment || {};
    const { why, next, action } = enrollmentStep(e, script);
    return html`<div class="notice" role="status"><p><strong>Devices get no certificates from this profile now.</strong>${admin && html` ${why}`}</p>
      ${admin ? html`<p><strong>Next:</strong> ${next}${e.markLost && e.state !== 'new_mark' && ' This profile needs a new mark after that.'}</p><div class="actions">${action}${['missing', 'format'].includes(e.state) && script?.subject && html` ${button('Copy subject name format', { action: 'copy-scep-value', data: { value: script.subject, label: 'Subject name format' } })}`}</div>`
        : html`<p>An administrator sees on this page what is missing. Issued certificates stay valid.</p>`}</div>`;
  }

  function connection(p, ca) {
    if (!p.url && isEST(p)) return panel('Connection', html`<p>The enrollment address appears here when both addresses are set.</p>`);
    if (!p.url) return panel('Connection', html`<p>${may('manage') && V.ui.settingOpen('address') ? html`Set the <a href="#settings/address">server address</a>` : `Ask ${V.ui.inTenant() ? 'the server administrator' : 'an administrator'} to set the server address`} to get the enrollment address of this profile.</p>`);
    return panel('Connection', html`<dl class="facts">
        <div><dt>${protocolName(p)} URL</dt><dd><code class="break">${p.url}</code> ${copyButton(protocolName(p) + ' URL', p.url)}</dd></div>
        ${p.httpUrl && html`<div><dt>Plain HTTP URL</dt><dd><code class="break">${p.httpUrl}</code> ${copyButton('Plain HTTP URL', p.httpUrl)}
          <small>Only for devices that cannot use HTTPS. Compare the fingerprint on the device.</small></dd></div>`}
        ${p.caFingerprint && html`<div><dt>${p.caFingerprintOf === 'registration_authority' ? 'Registration certificate' : 'CA'} fingerprint (SHA-256)</dt><dd><code class="break">${p.caFingerprint}</code> ${copyButton('CA fingerprint', p.caFingerprint)}</dd></div>`}
        ${p.registrationCertificateId && p.caThumbprint && html`<div><dt>CA thumbprint (SHA-1)</dt><dd><code class="break">${p.caThumbprint}</code> ${copyButton('CA thumbprint', p.caThumbprint)}
          <small>${ca?.name} as Windows shows it. Windows devices use it to recognize the CA.</small></dd></div>`}
        ${isEST(p) && withoutLabel(p)}
      </dl>
      ${isEST(p) ? estInstructions(p, ca) : html`${isPublic(ca) && html`<p>Devices get the registration certificate of VERNIMP as the CA certificate, because a public CA has none for SCEP. VERNIMP renews it every year. A device that stored it then has to fetch it again.</p>`}
      ${isADCS(ca) && p.registrationCertificateId && html`<p>Devices get the certificate of ${ca.name} together with the registration certificate. After its renewal, a device that stored the old one can use it until that one expires.</p>`}
      ${isADCS(ca) && !p.registrationCertificateId && html`<p>Devices get the registration certificate of VERNIMP together with the certificates of the AD CS CA. VERNIMP renews it every year. A device that stored it then has to fetch it again.</p>`}
      ${p.authorization !== 'intune' && instructions(p, ca)}`}`);
  }
  // RFC 7030 3.2.2: a client that cannot enter a label uses the address without one. One profile can answer there.
  function withoutLabel(p) {
    const admin = may('manage'), now = p.withoutLabelNow, mine = p.withoutLabel || now?.id === p.id;
    const row = (body, action) => html`<div><dt>Address without a label</dt><dd>${body}${admin && action && html`<span class="actions">${action}</span>`}</dd></div>`;
    // What is stored can always be cleared, also where the server cannot answer there.
    const off = (label) => button(label, { action: 'scep-without-label', data: { on: '' } }), stop = off('Stop answering there…'), clear = off('Clear the choice…');
    if (!p.withoutLabelOffered) return row(html`Not offered on this server.
      <small>Tenants share its EST address, and without a label a device cannot say which tenant it means. Enter the EST URL with the label.${mine ? ' This profile is still chosen for the address from before. It answers nobody there.' : ''}</small>`,
    mine && clear);
    const address = p.withoutLabelUrl && html`<code class="break">${p.withoutLabelUrl}</code> ${copyButton('Address without a label', p.withoutLabelUrl)}`;
    if (mine && !p.enabled) return row(html`${address || 'Chosen for this profile.'}
      <small><strong>Nobody gets an answer there now,</strong> because this profile is turned off. Turn it on, or let another profile answer there.</small>`, clear);
    if (mine && !address) return row(html`Chosen for this profile.<small>Nobody gets an answer there until the EST listener is set.</small>`, stop);
    if (mine) return row(html`${address}
      <small>EST clients that cannot enter a label reach this profile here. The secret, the names and the approvals are the same as at the EST URL.</small>`, stop);
    if (!p.withoutLabelUrl) return row(html`Off.<small>The address appears when the EST listener is set.</small>`);
    const link = now && html`<a href="${profileHref(now.id)}">${now.name}</a>`;
    return row(html`Off.<small>${!now ? 'No profile answers there now.' : now.enabled === false ? html`${link} is chosen for it and turned off, so nobody gets an answer there now.` : html`${link} answers there now.`}
      ${p.enabled ? 'Turn it on only for EST clients that cannot enter a label.' : 'Turn on this profile first. Then it can answer there.'}</small>`,
    p.enabled ? button('Answer there…', { action: 'scep-without-label', data: { on: '1' } }) : button('Turn on', { action: 'start-scep-profile' }));
  }
  const copyButton = (label, value) => button(html`Copy<span class="visually-hidden"> ${label}</span>`, { action: 'copy-scep-value', data: { value, label } });

  const STEP_CHALLENGE = {
    static: 'Enter the shared challenge as the challenge password.',
    one_time: 'Create a one-time challenge for the names of this device and enter it as the challenge password.',
    manual: 'Leave the challenge password empty. After the device sends its request, approve it under Enrollments. Devices ask again by themselves.',
  };
  // AD CS answers at once, or after a CA manager has decided.
  const waitText = (ca, est) => isPublic(ca) ? ` The public CA needs a few minutes. The device ${est ? 'has to repeat the request' : 'asks again by itself'} until the certificate is ready.`
    : isADCS(ca) && ` The certificate comes from AD CS, which can take a few minutes, or longer if a CA manager has to issue it. The device ${est ? 'has to repeat the request' : 'asks again by itself'} until then.`;
  function instructions(p, ca) {
    return html`<details class="destination"><summary>Set up a printer or network device</summary>
      <ol>
        <li>Set the clock of the device, or its time server. A wrong clock makes the request invalid.</li>
        <li>Open the certificate or security settings of the device and choose SCEP. Enter the SCEP URL. If the device asks for a CA name or identifier, leave it empty.</li>
        <li>Let the device fetch the CA certificate and compare its fingerprint with the one above.</li>
        <li>Choose one of these keys: ${labels(keyChoices, p.keyTypes)}. If the device offers a choice, use AES and SHA-256.</li>
        <li>Enter the name of the device. This profile allows ${allowedText(p.names)}.</li>
        <li>${STEP_CHALLENGE[p.authorization]}</li>
        <li>Start the enrollment. The result appears under Enrollments.${waitText(ca)}</li>
      </ol>
      ${ca && !isOrdered(ca) && html`<p>Services that check these certificates need the <a href="#settings/ca/vernimp/${p.caId}">CA certificate of ${ca.name}</a>.</p>`}</details>`;
  }

  // Commands for a device without an EST client of its own. The shell asks for the secret and hands it to curl
  // through a pipe, so it is in no argument list and in no file.
  const EST_HELPER = `est() {  # est <operation> <certificate file> [curl options]
  local operation=$1 file=$2 status pause; shift 2
  while :; do
    rm -f answer.b64 answer.head
    status=$(printf '%s' "\${secret:+user = \\"device:$secret\\"}" |
      curl --silent --show-error --config - --dump-header answer.head --output answer.b64 \\
        --write-out '%{http_code}' --header 'Content-Type: application/pkcs10' "$@" "$EST/$operation") || return
    [ "$status" = 202 ] || break
    pause=$(sed -n 's/^[Rr]etry-[Aa]fter: *\\([0-9]*\\).*/\\1/p' answer.head)
    echo "The certificate is being issued. Next try in \${pause:-30} seconds."
    sleep "\${pause:-30}"
  done
  [ "$status" = 200 ] || { echo "HTTP $status: $(cat answer.b64)" >&2; return 1; }
  openssl base64 -d -A -in answer.b64 | openssl pkcs7 -inform DER -print_certs -out "$file.new" &&
    mv "$file.new" "$file" && echo "Saved $file."
}`;
  function estCommands(p) {
    const name = (p.names.dns[0] || 'device01.example.test').replace('*', 'device01');
    const key = p.keyTypes.find((k) => k.startsWith('ecdsa')) || p.keyTypes[0];
    const newKey = key.startsWith('ecdsa') ? `ec -pkeyopt ec_paramgen_curve:${key.replace('ecdsa-p', 'P-')}` : 'rsa:' + key.slice(4);
    const request = (file) => `openssl req -new -newkey ${newKey} -noenc -keyout ${file}.key -subj "/CN=${name}" -addext "subjectAltName=DNS:${name}" -outform DER -out ${file}.csr\nopenssl base64 -in ${file}.csr -out ${file}.b64`;
    return {
      helper: `EST=${p.url}\n\n${EST_HELPER}`,
      ca: 'est cacerts ca.crt && openssl x509 -in ca.crt -noout -fingerprint -sha256',
      request: request('device'),
      enroll: `read -rsp 'Enrollment secret: ' secret && echo && est simpleenroll device.crt --data @device.b64; unset secret`,
      renewRequest: request('device-new'),
      renew: 'est simplereenroll device-new.crt --cert device.crt --key device.key --data @device-new.b64 &&\n  mv device-new.key device.key && mv device-new.crt device.crt',
    };
  }
  function estInstructions(p, ca) {
    const run = estCommands(p);
    const command = (label, text) => html`<div class="host-command"><pre class="update-command">${text}</pre>${copyButton(label, text)}</div>`;
    return html`<details class="destination"><summary>Set up a device with an EST client</summary>
      <ol>
        <li>Set the clock of the device, or its time server.</li>
        <li>Let the device trust the certificate of this address. EST sends the secret over this connection.</li>
        <li>Enter the EST URL. If the device asks for a host, a port and a label, take them from the URL. The label is <code class="break">${p.id}</code>. Aruba Instant access points need it with a slash in front, <code class="break">/${p.id}</code>, in all three label fields: for the CA certificates, enrollment and re-enrollment.</li>
        <li>Choose one of these keys: ${labels(keyChoices, p.keyTypes)}.</li>
        <li>Enter the name of the device. This profile allows ${allowedText(p.names)}.</li>
        <li>Create an enrollment secret and enter it as the password. The user name can be anything.</li>
        <li>Start the enrollment. The result appears under Enrollments.${waitText(ca, true)}</li>
      </ol></details>
    <details class="destination"><summary>Enroll with openssl and curl</summary>
      <p>Replace the example name with the name of the device. The private key stays on the device. curl must trust the certificate of this address. If it does not, set <code>CURL_CA_BUNDLE</code> to a file with the CA certificate of the server.</p>
      <ol>
        <li>Open bash in an empty folder and paste this. It defines the command <code>est</code>, which sends a request, waits while the certificate is being issued and shows the reason if the request is refused. ${command('Commands to prepare the shell', run.helper)}</li>
        <li>Fetch the CA certificates${p.caFingerprint && ' and compare the fingerprint with the one above'}.${isPublic(ca) && ' They are available after the first certificate of this CA.'} ${command('Commands for the CA certificates', run.ca)}</li>
        <li>Create a key and a request. ${command('Commands for the request', run.request)}</li>
        <li>Send the request and enter the enrollment secret when asked. ${isOrdered(ca) && `The ${isADCS(ca) ? 'AD CS' : 'public'} CA can need a few minutes. The command waits for it. `}${command('Commands for the enrollment', run.enroll)}</li>
        ${p.allowRenewal && html`<li>Renew from ${plural(p.renewalDays, 'day')} before expiry. Create a new key and a new request first${isADCS(ca) && ', because the AD CS CA gets each request only once'}. ${command('Commands for the request of the renewal', run.renewRequest)}</li>
        <li>Send it with the current certificate. The new key and certificate then replace the current ones. If this is interrupted, repeat only this step. ${command('Commands for the renewal', run.renew)}</li>`}
      </ol></details>`;
  }

  // The last line of the script names this profile and the two IDs. A console can break it into several lines.
  function scriptResult(text, p) {
    const found = /VERNIMP-INTUNE:((?:scp|est)_[0-9a-z]+):([0-9a-f-]{36}):([0-9a-f-]{36})/i.exec(String(text).replace(/\s+/g, ''));
    if (!found || !UUID.test(found[2]) || !UUID.test(found[3])) return { problem: 'This is not the result of the script. Paste its last line, which starts with VERNIMP-INTUNE.' };
    if (found[1] !== p.id) return { problem: 'This line belongs to another profile. Run the script from this page and paste its last line.' };
    return { intune: { tenantId: found[2].toLowerCase(), clientId: found[3].toLowerCase() } };
  }

  // The way to run the script comes first. What it changes stands behind a disclosure, and the script itself shows it again and asks.
  function scriptSteps(p, script) {
    if (script.problem) return html`<p>The script could not be created. ${script.problem}</p>`;
    const profiles = script.scepProfile ? [...script.certificateProfiles, script.scepProfile] : [];
    return html`<ol class="host-steps">
      <li><h3>Run the script</h3>
        <p>Paste it into PowerShell 7 and sign in as Global Administrator of the Entra tenant that manages the devices. The script shows the tenant and asks before it changes anything.</p>
        ${script.verify && html`<p>${script.verify}</p>`}
        ${script.missing && html`<p>The script sets up only the app registration. Create the certificate profiles by hand, as shown below.</p>`}
        ${profiles.length > 0 && !p.extendedKeyUsages.includes('client_auth') && html`<p class="notice" role="status">These certificates cannot sign a device in to Wi-Fi, VPN or a network, because this profile leaves out client authentication. If you need that, choose <strong>Edit…</strong> and select it under Certificate use before you run the script. The issuing CA has to allow it.</p>`}
        <div class="actions">${button('Copy script', { action: 'copy-scep-intune-script', tone: p.intune ? '' : 'primary' })} ${button('Download script', { action: 'download-scep-intune-script' })}</div>
        <details class="destination"><summary>What the script needs and changes</summary>
          <p>It sets up what is missing:</p>
          <ul>
            ${!p.intune && html`<li>The app registration <strong class="break">${script.appName}</strong>, without a password.</li>`}
            <li>The certificate of this profile in the app registration. The private key stays in VERNIMP.</li>
            <li>Admin consent for the permissions <code>scep_challenge_provider</code> and <code>Application.Read.All</code>.</li>
            ${p.withoutList && html`<li>Admin consent for <code class="break">DeviceManagementConfiguration.Read.All</code>. With it VERNIMP can read all device configuration and compliance policies of Intune with their assignments, at any time. It cannot change them.</li>`}
            ${profiles.length > 0 && html`<li>For Windows devices, the Intune profiles ${profiles.map((name, i) => html`${i > 0 && (i === profiles.length - 1 ? ' and ' : '; ')}<strong class="break">${name}</strong>`)}. Devices request the subject <code class="break">${script.subject}</code>. New profiles are assigned to nobody, and existing ones stay as they are.</li>`}
          </ul>
          <p>Instead of Global Administrator, Privileged Role Administrator together with Cloud Application Administrator${profiles.length > 0 && ' and Intune Administrator'} is enough.</p>
          <p>If the Microsoft Graph module is missing, the script shows the command that installs it. Windows can block a downloaded script. In that case copy it. You can run the script again at any time.</p>
        </details></li>
      ${p.intune ? html`<li><h3>Check the connection</h3><p>Choose <strong>Check connection</strong> above.</p></li>`
        : html`<li><h3 id="scep-intune-connect-title">Save the result</h3><div id="scep-intune-connect"></div></li>`}
    </ol>`;
  }

  // An approval ends long before most certificates do, so the page says when the next one has to be there.
  // Every time is an estimate, because a CA can issue for a shorter time.
  function renewalStart(p, { renewalThreshold: share, validitySeconds, validityReadAt }) {
    if (!share || !p.allowRenewal) return '';
    const about = (seconds) => `about ${seconds < 86400 ? plural(Math.round(seconds / 3600), 'hour') : plural(Math.round(seconds / 86400), 'day')}`;
    const left = validitySeconds * share / 100;
    const ends = p.grantState === 'active' && validitySeconds && Date.parse(p.grantExpiresAt);
    const covered = p.environment !== 'production' || ends > V.ui.clock.now() + (validitySeconds - left) * 1000;
    return html`<p>With the Intune profile from the script, Windows starts to renew ${validitySeconds ? `${about(left)} before a certificate expires` : `when about ${share} % of the validity is left`}${
      validityReadAt && ` (AD CS template read on ${date(validityReadAt)})`}${
      !covered && html`, and the production grant has to be valid then${ends > 0 && html`: it ends on ${date(p.grantExpiresAt)}, and a certificate issued today is renewed after ${about(validitySeconds - left)}`}`}.</p>`;
  }

  function intunePanel(p, ca, admin, script) {
    const c = p.intuneCertificate;
    const connected = !!p.intune;
    const validity = script?.validitySeconds || p.validityDays * 86400;
    return panel('Microsoft Intune', html`${connected && html`<dl class="facts">
        <div><dt>Directory (tenant) ID</dt><dd><code class="break">${p.intune.tenantId}</code></dd></div>
        <div><dt>Application (client) ID</dt><dd><code class="break">${p.intune.clientId}</code></dd></div>
        ${p.deviceEnrollment && html`<div><dt>Check of the Intune profiles</dt><dd>${chip(...(p.deviceEnrollment.state === 'on' ? ['success', 'Passed'] : ['warning', 'Not passed']))}<small>${p.deviceEnrollment.readAt ? 'Last check ' + dateTime(p.deviceEnrollment.readAt) : 'Not checked yet'}</small></dd></div>`}
        ${c && html`<div><dt>Certificate for the app</dt><dd>Expires ${dateTime(c.expiresAt)}<small class="break">SHA-256 ${c.sha256}</small></dd></div>`}
      </dl>`}
      ${managedKinds(p).length > 0 && html`<p>Intune manages these names and confirms them for every request: ${managedText(p)}.</p>`}
      ${!connected && !admin && html`<p>Not connected.</p>`}
      ${connected && c?.replacing && html`<p class="notice" role="status">Run the script below again, or upload the new certificate to the app registration. VERNIMP uses the previous one until Entra ID accepts the new one.</p>`}
      ${validity > 0 && validity < 5 * 86400 && html`<p><strong>Microsoft recommends at least 5 days of validity.</strong> With a shorter period, a device may reject the certificate before installation because it is close to expiry.</p>`}
      ${connected && script && renewalStart(p, script)}
      ${connected && html`<p>Windows checks a pending request three times, one minute apart. If it still has no answer, it starts a new request at the next Intune sync. The CA may still issue the earlier certificate without Windows collecting it.</p>`}
      ${connected && admin && html`<div class="actions">${c && button('Check connection', { action: 'check-scep-intune' })}
        ${p.status !== 'credential_needed' && button('Create new certificate…', { action: 'replace-scep-intune-certificate' })}
        ${isDevice(p) && button('New mark…', { action: 'new-scep-intune-mark' })}</div>`}
      ${p.withoutList && html`<details class="destination"><summary>What VERNIMP checks</summary>
        <p>The mark is a random text in the subject name format of the Intune profile. VERNIMP refuses every request without it and never puts it into a certificate.</p>
        <p>VERNIMP also reads the SCEP profiles that Microsoft Graph returns under device configurations. It issues only while exactly one of them has the mark and no other one can request a name with it. Other SCEP profiles in that list, also those of other VERNIMP profiles, are no problem if their names come from the device ID or have fixed text that rules it out.</p>
        <p><strong>Limit of this check:</strong> ${UNSEEN} ${UNSEEN_STEP}</p>
        <p>Administrators and every device with the profile can know the mark.</p></details>`}
      ${script && (connected ? html`<details class="destination" ${['missing', 'refused'].includes(p.deviceEnrollment?.state) && 'open'}><summary>Set up again with a script</summary>${scriptSteps(p, script)}</details>` : html`${scriptSteps(p, script)}${renewalStart(p, script)}`)}
      ${script?.missing && html`<h3>Certificate profiles in Intune</h3><p><strong>The script cannot create them for this profile.</strong> ${script.missing}</p>${intuneProfiles(p, ca, script)}`}
      ${admin && html`<details class="destination"><summary>Set up by hand</summary>
        <p>${p.withoutList ? 'This profile works with exactly one SCEP certificate profile in Intune, for Windows devices.' : 'The script covers Windows only. Create the profiles for macOS, iOS and Android by hand.'}</p>
        <h3>App registration in Entra ID</h3>
        <ol>
          <li>In the <strong>Microsoft Entra admin center</strong>, ${connected ? 'open the app registration with the client ID above' : 'create an app registration'}.</li>
          <li>Under <strong>Certificates &amp; secrets › Certificates</strong>, upload the certificate of this profile. The private key stays in VERNIMP.${c && html`<div class="actions">${button('Download certificate', { action: 'download-scep-intune-certificate' })}</div>`}</li>
          <li>Under <strong>API permissions</strong>, add ${p.withoutList ? 'three' : 'two'} <strong>application permissions</strong>: <code>scep_challenge_provider</code> of <strong>Microsoft Intune API</strong> and <code>Application.Read.All</code>${p.withoutList && html` and <code class="break">DeviceManagementConfiguration.Read.All</code>`} of <strong>Microsoft Graph</strong>.</li>
          <li>Choose <strong>Grant admin consent</strong>.</li>
          <li>${!connected && html`Choose <strong>Edit…</strong> on this page, then <strong>Use an existing one</strong>, and enter the two IDs from the <strong>Overview</strong> page of the app registration. `}Choose <strong>Check connection</strong> here.</li>
        </ol>
        ${!script?.missing && html`<h3>Certificate profiles in Intune</h3>${intuneProfiles(p, ca, script)}`}</details>`}
      ${!admin && connected && html`<details class="destination"><summary>Certificate profiles in Intune</summary>${intuneProfiles(p, ca)}</details>`}`);
  }

  // What the certificate profiles of Intune can request. It lasts for this visit only, because Intune can change at any
  // time. The token of the page ends it, also when the tenant or the person changes. It belongs to one connection:
  // another tenant, app registration or certificate ends it too, and so does an answer that names another one.
  let reading = null;
  const connectionKey = (c) => [c?.profileId, c?.tenantId, c?.clientId, c?.certificateSha256].join(' ');
  const connectionOf = (p) => connectionKey({ profileId: p.id, ...p.intune, certificateSha256: p.intuneCertificate?.sha256 });
  const readingOf = (p) => {
    if (reading && (!p || reading.token !== V.current.token || reading.connection !== connectionOf(p))) reading = null;
    return reading;
  };
  const NAME_CLASS = {
    device_id: ['success', 'Always the device ID'], not_device_id: ['success', 'Never a device ID'],
    open: ['warning', 'Could be the ID of another device'], unknown: ['neutral', 'Unknown'],
  };
  const PROFILE_NAMES = 'Names in the Intune profiles';
  const profileNames = (p, ca) => html`<div id="scep-intune-names">${profileNamesPanel(p, ca)}</div><p class="visually-hidden" role="status" id="scep-intune-names-status"></p>`;
  function profileNamesPanel(p, ca) {
    const now = readingOf(p);
    const { busy, answer } = now || {};
    // An earlier list stays below a failure. That there was none before says nothing then.
    const list = now?.list && (now.list === answer || now.list.profiles.length) ? now.list : null;
    return panel(PROFILE_NAMES, html`${!isDevice(p) && html`<p>Compare the SCEP certificate profiles in Intune with the names that this profile allows. VERNIMP proposes the missing entries, and you decide what is saved.</p>`}
      <p>${isDevice(p) ? 'See' : 'Also see'} whether a SCEP certificate profile in Intune can request, as its common name, the ID that another device has in Entra ID. This matters if a system, for example network access, recognizes devices by that name. The list is information only.${p.withoutList ? ' VERNIMP checks the same profiles by itself before it issues.' : ' It does not change what VERNIMP issues.'}</p>
      ${busy && html`<p class="inspect-status"><span class="spinner" aria-hidden="true"></span> <span>Reading the profiles from Microsoft Graph…</span></p>`}
      ${!busy && answer?.state === 'refused' && accessRefused(p, now)}
      ${!busy && answer?.state === 'failed' && html`<div class="notice" role="group" aria-label="Reading failed"><p><strong>The profiles could not be read.</strong> ${answer.message}</p></div>`}
      ${!busy && !answer && html`<p>Not read yet. VERNIMP does not store the profiles, so you see them until you leave this page.</p>`}
      ${list && !isDevice(p) && proposal(p, ca, now)}
      ${list && nameList(list, answer !== list)}`, {
      count: list?.profiles.length,
      actions: html`<button type="button" data-action="read-scep-intune-profiles" aria-disabled="${String(!!busy)}">${now ? 'Read again' : 'Read profiles'}</button>`,
    });
  }
  function accessRefused(p, { answer, script }) {
    return html`<div class="notice" role="group" aria-label="Access refused"><p><strong>The profiles could not be read.</strong> ${answer.message}${!p.withoutList && ' Devices enroll without this list.'}</p></div>
      <ol class="host-steps">
        <li><h3>Check the permission</h3>
          <p>In the <strong>Microsoft Entra admin center</strong>, under <strong>Enterprise apps</strong>, open the app with the client ID <code class="break">${p.intune.clientId}</code> and look at <strong>Permissions</strong>. If <code class="break">DeviceManagementConfiguration.Read.All</code> is there, do not grant it again. Check the Intune license and the policies of the tenant.</p></li>
        <li><h3>If the permission is missing, grant it</h3>
          <p>With it VERNIMP can read all device configuration and compliance policies of Intune with their assignments, at any time and without a signed-in user. It cannot change them. ${p.withoutList ? 'VERNIMP uses it to check the SCEP profiles before it issues, and for this list.' : 'VERNIMP uses it only to read the device configurations when somebody asks for this list, and keeps only the SCEP profiles.'}</p>
          ${script?.script ? html`<p>Paste the script into PowerShell 7 and sign in as Global Administrator of the Entra tenant that manages the devices. The sign-in can ask for your consent to read apps and to grant permissions in your name. The app itself gets no additional rights to read apps and none to grant permissions. The script shows the app, asks first, and adds only this permission.</p>
            <div class="actions">${button('Copy script', { action: 'copy-scep-intune-read-script' })} ${button('Download script', { action: 'download-scep-intune-read-script' })}</div>`
            : script?.problem && html`<p>The script could not be created. ${script.problem}</p>`}
          <details class="destination" data-detail="intune-read-by-hand"><summary>Grant it by hand</summary>
            <ol>
              <li>In the <strong>Microsoft Entra admin center</strong>, under <strong>App registrations</strong>, open the app with the client ID above.</li>
              <li>Under <strong>API permissions</strong>, add only the <strong>application permission</strong> <code class="break">DeviceManagementConfiguration.Read.All</code> of <strong>Microsoft Graph</strong>.</li>
              <li>Compare this list with what the app has now, under <strong>Enterprise apps</strong> › <strong>Permissions</strong>. <strong>Grant admin consent</strong> covers the whole list and can take away a permission that is not in it. If any other permission would be added or lost, stop and ${script?.script ? 'use the script above' : html`choose <strong>Read again</strong> to get the script`}: it only adds this one.</li>
              <li>If nothing else differs, choose <strong>Grant admin consent</strong>.</li>
            </ol></details></li>
        <li><h3>Read the profiles</h3><p>Entra ID can need a few minutes. Then choose <strong>Read again</strong> above.</p></li>
      </ol>`;
  }
  // ---- the entries that the Intune profiles need. Only the form that edits the profile saves them.
  const LISTS = [...NAMES.map(([key, label]) => [key, label]), ['subject', 'Other subject fields']];
  const listName = (key) => LISTS.find(([list]) => list === key)[1];
  const isAccount = ({ list, value = '' }) => ['emailDomains', 'upnSuffixes'].includes(list) || (list === 'uriPrefixes' && ACCOUNT_URI.test(value)) || (list === 'subject' && value.startsWith('EMAILADDRESS='));
  const ACCOUNT_NAMES = 'A certificate with an email address, a user name or an account identifier (SID) can sign in to Windows as that account.';
  // An open name whose list has entries can be allowed already, so it is only worth a look.
  const toEnter = (names) => names.open.filter((o) => o.list && !o.listed);
  const toTake = ({ names }) => !!names && (names.missing.length > 0 || toEnter(names).length > 0);
  const openText = (o) => `${o.reason}${!o.list ? '' : o.listed ? ` Check that the entries under ${listName(o.list)} cover it.` : ` Enter it under ${listName(o.list)}.`}`;
  const chosenSources = ({ profiles, chosen = {} }) => profiles.filter((i, n) => toTake(i) && (chosen[n] ?? i.here));
  // Whether the names of the profile are still those that the server compared.
  const sameNames = (p, list) => JSON.stringify(list.comparedNames) === JSON.stringify(p.names);
  function proposal(p, ca, { list }) {
    const heading = html`<h3>Names this profile has to allow</h3>`;
    // The rules can change while the list stays in sight.
    if (!sameNames(p, list)) return html`${heading}<p>The allowed names changed after this comparison. Choose <strong>Read again</strong> to compare them.</p>`;
    const compared = list.profiles.map((i, n) => ({ ...i, n })).filter((i) => i.names);
    const own = compared.some((i) => i.here);
    const elsewhere = !own && html`<p>No Intune profile in this list has the address of this profile. In Intune, enter <code class="break">${p.url}</code> under <strong>SCEP Server URLs</strong>, then choose <strong>Read again</strong>.</p>`;
    const some = compared.filter((i) => i.names.missing.length || i.names.open.length);
    const take = some.some(toTake);
    if (!some.length) return html`${heading}${elsewhere || html`<p>No entries are missing.</p>`}`;
    const account = isADCS(ca) && some.some((i) => [...i.names.missing, ...toEnter(i.names)].some(isAccount));
    const source = (i) => html`<strong class="break">${i.name || 'Without a name'}</strong><small>${[i.platform, CERTIFICATE_TYPE[i.certificateType]].filter(Boolean).join(' · ')}</small>
      ${!i.here && html`<small>Microsoft Graph sent no server address for it. Select it only if its devices use this profile.</small>`}`;
    return html`${heading}${elsewhere}
      ${!some.some((i) => i.names.missing.length) && html`<p>VERNIMP has no entry to propose.</p>`}
      <div class="intune-names">${some.map((i) => html`<section aria-label="${i.name}">
        ${toTake(i) ? html`<label class="check"><input type="checkbox" name="intuneSource" value="${i.n}" ${(list.chosen?.[i.n] ?? i.here) && html`checked`} /><span>${source(i)}</span></label>` : html`<p>${source(i)}</p>`}
        ${i.names.missing.length > 0 && html`<dl class="definition">${LISTS.map(([key, label]) => [label, i.names.missing.filter((e) => e.list === key)]).filter(([, entries]) => entries.length)
          .map(([label, entries]) => html`<div><dt>${label}</dt><dd>${entries.map((e) => html`<div>${e.list === 'commonNames' && e.value === '*' ? 'Any common name' : html`<code class="break">${e.value}</code>`}${e.wider && html`<small class="break">Wider than ${e.wider.join(', ')} in Intune.</small>`}</div>`)}</dd></div>`)}</dl>`}
        ${i.names.open.length > 0 && html`<ul>${i.names.open.map((o) => html`<li class="break">${openText(o)}</li>`)}</ul>`}</section>`)}</div>
      ${account && html`<p>${ACCOUNT_NAMES}</p>`}
      ${take && html`<div class="actions intune-names-add">${button('Add names…', { action: 'add-scep-intune-names', tone: 'primary' })}</div>`}`;
  }
  // The profile as the form shows it, with the entries of the chosen Intune profiles. What it has stays.
  function withNames(p, data, entries) {
    const names = structuredClone(p.names);
    const add = (list, value) => { if (!list.includes(value)) list.push(value); };
    for (const { list, value } of entries) {
      if (list !== 'subject') { add(names[list] ||= [], value); continue; }
      const [field, ...rest] = value.split('=');
      add((names.subject ||= {})[field] ||= [], rest.join('='));
    }
    // The form has a box for any common name. The other entries wait behind it, for somebody who clears it.
    const anyName = !!names.commonNames?.includes('*') && mayAllowAny(p, p, data);
    if (anyName) names.commonNames = names.commonNames.filter((name) => name !== '*');
    return { ...p, names, anyName };
  }
  // The server refuses a longer list. Each Intune profile fits alone, but several together can be too many.
  const MAX_ENTRIES = 200;
  const overfull = ({ names, anyName }) => [
    ...NAMES.filter(([key]) => !(anyName && key === 'commonNames')).map(([key, label]) => ({ name: label, length: names[key]?.length || 0 })),
    ...Object.entries(names.subject || {}).map(([field, values]) => ({ name: `The subject field ${field}`, length: values.length })),
  ].find((list) => list.length > MAX_ENTRIES);
  V.actions.register('add-scep-intune-names', async (el) => {
    const page = V.current;
    const { token, data } = page;
    const asked = readingOf(data.profile);
    if (!asked?.list || asked.busy || asked.opening) return;
    if (!chosenSources(asked.list).length) return toast('Select at least one Intune profile.');
    // Saving replaces the whole profile, so the form starts from what is stored now, not from what this page read earlier.
    let fresh;
    asked.opening = true;
    try { fresh = await load('scepProfile', data.profile.id); } catch (error) {
      if (page.token === token) toast(V.forms.explain(error, { write: false }));
      return;
    } finally { asked.opening = false; }
    if (page.token !== token || $('#modal')?.open) return;
    const now = readingOf(fresh);
    if (now && now !== asked) return; // another reading has begun
    page.data = { ...page.data, profile: fresh };
    if (!now?.list || !sameNames(fresh, now.list)) {
      toast('This profile changed after the comparison. Choose “Read again”.');
      await V.app.reload();
      return $('#scep-intune-names [data-action=read-scep-intune-profiles]')?.focus();
    }
    const chosen = chosenSources(now.list);
    const full = overfull(withNames(fresh, page.data, chosen.flatMap((i) => i.names.missing)));
    if (full) return toast(`${full.name} would have ${full.length} entries, and a list holds up to ${MAX_ENTRIES}. Select fewer Intune profiles.`);
    const unique = (rows) => [...new Map(rows.map((row) => [JSON.stringify(row), row])).values()];
    editProfile(el, { entries: unique(chosen.flatMap((i) => i.names.missing)), open: unique(chosen.flatMap((i) => toEnter(i.names))) });
  });
  // From another place of the page, or from the dialog after the check of the connection.
  const mayCompare = (p) => may('manage') && p?.authorization === 'intune' && !!p.intune && !isDevice(p);
  V.actions.register('compare-scep-intune-names', async () => {
    if ($('#modal')?.open) { closeModal(); await V.app.reload(); }
    const start = $('#scep-intune-names [data-action=read-scep-intune-profiles]');
    if (!start) return;
    $('#scep-intune-names').scrollIntoView({ block: 'start' });
    start.focus({ preventScroll: true });
    await readProfileNames();
  });

  const CERTIFICATE_TYPE = { machine: 'Device certificate', user: 'User certificate' };
  function nameList({ profiles, readAt }, old) {
    const scope = html`<p>The list holds the SCEP profiles that Microsoft Graph returned for this app in device configurations. Certificate requests in custom profiles and in other lists of Intune do not show here.</p>`;
    if (!profiles.length) return html`<p>Read ${dateTime(readAt)}.</p>${scope}${empty('No SCEP profiles returned')}`;
    const unsettled = profiles.some((i) => i.remedy);
    return html`<p>${old && 'This is the earlier result. '}Read ${dateTime(readAt)}. Later changes in Intune show when you read again.</p>
      ${scope}
      ${unsettled && html`<p><strong>Before you change a profile in Intune:</strong> Intune can then request new certificates for its devices. The SCEP server of that profile has to allow the new names first. Try it with one device.</p>`}
      ${table(['Intune profile', 'Subject name format', 'Common name'], profiles.map((i, n) => [
        html`<strong class="break">${i.name || 'Without a name'}</strong><small>${[i.platform, CERTIFICATE_TYPE[i.certificateType]].filter(Boolean).join(' · ') || 'Unknown kind'}</small>${i.here && html`<small>Uses this SCEP profile</small>`}`,
        i.format ? html`<code class="break">${i.format}</code>` : 'Not readable',
        html`${chip(...(NAME_CLASS[i.class] || NAME_CLASS.unknown))}<small>${i.reason}</small>
          ${i.remedy && html`<details class="name-remedy" data-detail="intune-name-${n}"><summary>${i.class === 'open' ? 'What would settle it' : 'What you can do'}<span class="visually-hidden"> for ${i.name}</span></summary><small>${i.remedy}</small></details>`}`,
      ]), PROFILE_NAMES)}`;
  }
  async function readProfileNames() {
    const { profile: p } = V.current.data;
    const last = readingOf(p);
    if (last?.busy || last?.opening) return;
    const mine = reading = { ...reading, opening: false, token: V.current.token, connection: connectionOf(p), busy: true };
    const wanted = () => readingOf(V.current.data?.profile) === mine;
    // Somebody else changed the connection or removed the profile, and this page still shows the earlier one. A 409 can
    // have another reason, which the server names. Either way nothing that belongs to the earlier state stays.
    const RELOAD = 'Reload the page and read the profiles again.';
    const elsewhere = (result) => connectionKey(result.connection) !== mine.connection && `The connection to Intune changed. ${RELOAD}`;
    const ended = (error) => {
      if (![400, 404, 409].includes(error.status)) return '';
      const reason = error.status === 409 ? V.forms.explain(error, { write: false }) : 'The connection to Intune changed.';
      return reason.includes('Reload the page') ? reason : `${reason} ${RELOAD}`;
    };
    const show = (words) => {
      const host = $('#scep-intune-names');
      if (!wanted() || !host) return;
      const back = host.contains(document.activeElement);
      const open = [...host.querySelectorAll('details[open]')].map((d) => d.dataset.detail);
      put(host, profileNamesPanel(V.current.data.profile, V.current.data.ca));
      for (const d of host.querySelectorAll('details')) d.open = open.includes(d.dataset.detail);
      if (back) $('[data-action=read-scep-intune-profiles]', host).focus({ preventScroll: true });
      $('#scep-intune-names-status').textContent = words;
    };
    show('Reading the profiles.');
    try {
      const answer = await api.call('readSCEPIntuneProfiles', { params: { id: p.id }, body: {} });
      if (!wanted()) return;
      let message = elsewhere(answer);
      if (!message && answer.state === 'refused') {
        mine.script = await api.call('getSCEPIntuneScript', { params: { id: p.id }, query: { for: 'reading' } })
          .catch((error) => ({ ended: ended(error), problem: V.forms.explain(error, { write: false }) }));
        message = mine.script.script ? elsewhere(mine.script) : mine.script.ended;
      }
      mine.answer = message ? { state: 'failed', message } : answer;
      if (message) mine.list = mine.script = null;
      if (mine.answer.state === 'read') mine.list = answer;
    } catch (error) {
      const message = ended(error);
      if (message) mine.list = mine.script = null;
      mine.answer = { state: 'failed', message: message || V.forms.explain(error, { write: false }) };
    }
    mine.busy = false;
    // Somebody else changed the names since this page read them. Without the new ones, reading again would not help.
    if (mine.answer.state === 'read' && mine.list?.comparedNames && !sameNames(V.current.data.profile, mine.list)) await V.app.reload();
    show(mine.answer.state === 'read' ? `${plural(mine.answer.profiles.length, 'profile')} read.` : mine.answer.state === 'failed' ? 'The profiles could not be read.' : 'Microsoft Graph refused access.');
  }

  // What to enter in Intune for a profile that leaves names to it.
  function managedNames(p, adcs) {
    const { commonNames } = p.names;
    const alternative = allowedText({ ...p.names, commonNames: [], subject: {} }), mark = intuneMark(p), whole = intuneSubject(p);
    const byDevice = managedKinds(p).includes('common_name') && !commonNames?.length;
    return html`<li>${byDevice ? html`For devices, set <strong>Subject name format</strong> to <code class="break">${whole}</code> ${copyButton('subject name format', whole)}`
        : html`Under <strong>Subject name format</strong>, use a common name that this profile allows${commonNames?.length > 0 && html`: <span class="break">${allowedText({ commonNames })}</span>`}. Add <code class="break">${mark}</code> to it once ${copyButton('profile ID for the subject', mark)}`}
        <div><small>The OU is the ID of this profile. VERNIMP refuses requests without it.</small></div></li>
      <li>${alternative ? html`Under <strong>Subject alternative name</strong>, add only names that match: <span class="break">${alternative}</span>.` : html`Leave <strong>Subject alternative name</strong> empty.`}</li>
      ${adcs && html`<li>If the computer of a Windows agent has <code>adcs-operations.json</code>, add <code class="break">${mark}</code> under <code>subject</code> in its limits for devices.</li>
      <li>Windows may accept such a certificate as the sign-in of the account with that name, and whoever holds a device can forge names like <code>{{DeviceName}}</code>.</li>`}`;
  }

  function anyNames(p) {
    const alternative = allowedText({ ...p.names, commonNames: [], subject: {} }), fields = subjectLines(p.names.subject);
    return html`<li>Under <strong>Subject name format</strong>, use any common name, for example <code>CN={{AAD_Device_ID}}</code>. ${fields.length ? html`Of the other fields, add only: <span class="break">${fields.join(', ')}</span>.` : 'Add no other field.'}</li>
      <li>${alternative ? html`Under <strong>Subject alternative name</strong>, add only names that match: <span class="break">${alternative}</span>.` : html`Leave <strong>Subject alternative name</strong> empty.`}</li>`;
  }

  // Intune renews when this percentage of the lifetime is left. It must lie inside the renewal window.
  // The format has the mark, so only administrators get it, with the script.
  const markedFormat = (script) => script?.subject ? html`<code class="break">${script.subject}</code>` : 'the value that an administrator sees on this page';
  const renewalShare = (p) => Math.min(99, Math.floor(100 * p.renewalDays / p.validityDays));
  function intuneProfiles(p, ca, script) {
    const one = p.withoutList; // the mark may be in one Intune profile only
    return html`<ol>
        <li>In the <strong>Microsoft Intune admin center</strong>, create a <strong>Trusted certificate</strong> profile for ${one ? 'Windows' : 'each platform'} with the root certificate of <a href="${caHref(ca, p.caId)}">${ca?.name || 'the issuing CA'}</a>. Add another one for each CA between the root and the device certificate.</li>
        ${one ? html`<li>Create exactly one <strong>SCEP certificate</strong> profile, for Windows. Do not assign it yet. The mark is lost if a device can have it before VERNIMP has checked the others.</li>`
          : html`<li>Create a <strong>SCEP certificate</strong> profile for each platform and assign it to the same groups as the trusted certificate profiles.</li>`}
        ${isDevice(p) ? html`<li>${one ? 'Set' : 'For Windows devices, set'} <strong>Certificate type</strong> to Device and <strong>Subject name format</strong> to ${markedFormat(script)}. Leave <strong>Subject alternative name</strong> empty, and leave out {{OnPremisesSecurityIdentifier}}.${script?.subject && html`<div class="actions">${copyButton('subject name format', script.subject)}</div>`}</li>`
          : managedKinds(p).length ? managedNames(p, isADCS(ca)) : anyCommonName(p.names) ? anyNames(p) : html`<li>Choose a subject and alternative names that this profile allows: ${allowedText(p.names)}.</li>`}
        <li>Set <strong>Key usage</strong> to ${p.keyUsages.includes('key_encipherment') ? 'Digital signature and Key encipherment' : 'Digital signature'}, <strong>Key size</strong> to ${p.keyTypes.map((k) => k.slice(4)).filter((size) => size !== '3072').join(' or ') || '2048 or 4096, after you allow one of them in this profile'} and <strong>Extended key usage</strong> to ${labels(usageChoices, p.extendedKeyUsages)}. Use SHA-2 where you can choose it.${p.keyTypes.includes('rsa-4096') && ' On Windows, 4096 needs the Software KSP.'}</li>
        <li>Under <strong>Root certificate</strong>, choose the trusted certificate profile with the root certificate.</li>
        ${p.allowRenewal && !isOrdered(ca) && renewalShare(p) > 0 && html`<li>Set <strong>Renewal threshold</strong> to at most ${renewalShare(p)} %. This profile renews from ${plural(p.renewalDays, 'day')} before expiry.</li>`}
        <li>Enter the SCEP URL of this profile under <strong>SCEP Server URLs</strong>. ${!one && 'Android requires HTTPS, and the'}${one && 'The'} devices must trust the certificate of this address.</li>
        ${one && html`<li>Wait until this page asks you to assign the profile. Then assign it and the trusted certificate profiles to the same group. Start with one device, and check the ID in its certificate.</li>`}
      </ol>
      <p>Enrollment decisions appear under Enrollments. VERNIMP can return the certificate once Intune accepts the report.</p>`;
  }

  const allowedList = (names) => [...NAMES.map(([key, label]) => [label, names[key]]), ['Other subject fields', subjectLines(names.subject)]].filter(([, values]) => values?.length);
  const allowedText = (names) => allowedList(names).filter(([label]) => label !== 'Other subject fields').flatMap(([, values]) => values).slice(0, 4).join(', ')
    + (allowedList(names).flatMap(([, values]) => values).length > 4 ? ' and more' : '');

  function policy(p, ca, dnsProfiles) {
    const publicCA = isPublic(ca);
    return panel('Policy', html`<dl class="facts">
      <div><dt>Protocol</dt><dd>${protocolName(p)}</dd></div>
      ${isDevice(p) && html`<div><dt>Kind</dt><dd>Entra device ID<small>Subject ${DEVICE_SUBJECT} alone, for client sign-in. No SID mapping.</small></dd></div>`}
      <div><dt>Issuing CA</dt><dd><a href="${caHref(ca, p.caId)}">${ca?.name || p.caId}</a>${publicCA && html`<small>Public or external CA through ACME</small>`}${isADCS(ca) && html`<small>Microsoft AD CS</small>`}</dd></div>
      ${isADCS(ca) && html`<div><dt>AD CS template</dt><dd><code class="break">${p.template}</code></dd></div>`}
      ${isADCS(ca) && !isEST(p) && html`<div><dt>Registration certificate</dt><dd>${p.registrationCertificate ? html`<a href="#certificates/${p.registrationCertificateId}">${p.registrationCertificate.name || p.registrationCertificateId}</a>
        ${p.registrationCertificate.problem ? html`<small>Cannot be used</small>` : html`<small>Valid until ${date(p.registrationCertificate.expiresAt)}</small>`}` : html`Made by VERNIMP<small>Windows devices cannot use this profile</small>`}</dd></div>`}
      ${isADCS(ca) && ca.adcs?.agents?.length > 0 && html`<div><dt>Windows agents</dt><dd>${ca.adcs.agents.map((a) => a.name).join(', ')}</dd></div>`}
      ${publicCA && html`<div><dt>DNS providers</dt><dd>${p.dnsProfileIds.map((id) => dnsProfiles.find((d) => d.id === id)?.name || id).join(', ')}</dd></div>`}
      ${managedKinds(p).length > 0 && html`<div><dt>Managed by Intune</dt><dd>${managedText(p).replace(/^./, (c) => c.toUpperCase())}<small>Intune confirms them for every request.</small></dd></div>`}
      ${p.withoutList && html`<div><dt>Allowed devices</dt><dd>Every device that Intune assigns the profile to<small>Without a list of device IDs.</small></dd></div>`}
      ${allowedList(p.names).map(([label, values]) => html`<div><dt>${isDevice(p) && label === 'Common names' ? 'Allowed device IDs' : label}</dt><dd class="break">${label === 'Common names' && anyCommonName(p.names) ? 'Any' : values.join(', ')}${isDevice(p) && may('manage') && html`<div class="actions">${button('Remove the list…', { action: 'unlist-scep-profile' })}</div>`}</dd></div>`)}
      <div><dt>Certificate use</dt><dd>${labels(usageChoices, p.extendedKeyUsages)}${p.keyUsages.includes('key_encipherment') && html`<small>With key encipherment</small>`}</dd></div>
      <div><dt>Device keys</dt><dd>${labels(keyChoices, p.keyTypes)}</dd></div>
      <div><dt>Validity</dt><dd>${publicCA ? 'Set by the CA' : isADCS(ca) ? 'Set by the template' : plural(p.validityDays, 'day')}</dd></div>
      <div><dt>Renewal</dt><dd>${p.allowRenewal ? `With the existing certificate${p.authorization === 'intune' ? ' and a new Intune challenge' : ''}, from ${plural(p.renewalDays, 'day')} before expiry` : 'Off. Devices enroll again.'}</dd></div>
      <div><dt>Limit</dt><dd>${plural(p.maxPerHour, 'certificate')} per hour</dd></div>
      ${!isEST(p) && html`<div><dt>Plain HTTP</dt><dd>${p.allowHttp ? 'Accepted' : 'Refused'}</dd></div><div><dt>3DES</dt><dd>${p.allow3des ? 'Accepted' : 'Refused'}</dd></div>`}
    </dl>`);
  }

  const CHALLENGE = { open: ['success', 'Unused'], used: ['neutral', 'Used'], revoked: ['warning', 'Revoked'], expired: ['warning', 'Expired'] };
  const boundNames = (c) => c.names.length ? c.names.join(', ') : 'Every name of the profile';
  function secretPanel(secrets) {
    const state = (c) => chip(...(c.state === 'open' ? ['success', 'Valid'] : c.state === 'used' ? ['neutral', 'Used up'] : CHALLENGE[c.state]));
    return panel('Enrollment secrets', html`<p>${button('Create secret…', { action: 'new-scep-challenge', tone: 'primary' })}</p>
      ${secrets.length ? table(['Names', fit('Devices'), fit('Status'), fit('Created'), fit('Valid until'), ''], secrets.map((c) => [
        html`<strong class="break">${boundNames(c)}</strong>`, `${c.uses} of ${c.maxUses}`, state(c), dateTime(c.createdAt), dateTime(c.expiresAt),
        c.state === 'open' && button('Revoke…', { action: 'revoke-scep-challenge', data: { id: c.id } }),
      ]), 'Enrollment secrets') : empty('No enrollment secrets', 'A new device needs one for its first certificate. It is shown once.')}`, { count: secrets.length });
  }
  function challengePanel(p, challenges) {
    if (isEST(p)) return secretPanel(challenges);
    return panel('One-time challenges', html`<p>${button('Create challenge…', { action: 'new-scep-challenge', tone: 'primary' })}</p>
      ${challenges.length ? table(['Names', fit('Status'), fit('Created'), fit('Valid until'), ''], challenges.map((c) => [
        html`<strong class="break">${c.names.join(', ')}</strong>`, chip(...CHALLENGE[c.state]), dateTime(c.createdAt), dateTime(c.expiresAt),
        c.state === 'open' && button('Revoke…', { action: 'revoke-scep-challenge', data: { id: c.id } }),
      ]), 'One-time challenges') : empty('No challenges', 'Create one for the first device. It is shown once.')}`, { count: challenges.length });
  }

  function attemptSource(r) {
    const addresses = r.sources.map((s) => s.source);
    if (addresses.length === 1) return V.parts.copy(addresses[0], 'source address ' + addresses[0]);
    const key = ['attempt', r.protocol, r.profileId, r.cause].join('-');
    const label = addresses.some((a) => a.includes('/')) ? 'sources' : 'addresses';
    return html`<details class="attempt-sources" data-detail="${key}">
      <summary>${addresses.length} ${label}</summary>
      <ul tabindex="0" aria-label="Attempts by source, most recent first">${r.sources.map((s) => html`<li>
        <code class="break">${s.source}</code><small>${plural(s.count, 'attempt')} · Last seen ${dateTime(s.lastAt)}</small>
      </li>`)}</ul>
      ${button('Copy addresses', { action: 'copy-scep-value', data: { value: addresses.join('\n'), label: 'Addresses' } })}
    </details>`;
  }

  function deviceAttempts(attempts, unmatched, profiles) {
    // An initial password challenge may be part of a normal exchange.
    const rank = (r) => {
      if (r.cause === 'client_key' || r.cause === 'server_certificate') return 0;
      if (r.cause === 'password') return 3;
      return r.profileId ? 1 : 2;
    };
    const rows = [...attempts, ...(unmatched || [])].sort((a, b) => rank(a) - rank(b) || Date.parse(b.lastAt) - Date.parse(a.lastAt));
    const limited = profiles && !unmatched;
    const hasNetwork = rows.some((r) => r.sources.some((s) => s.source.endsWith('/64')));
    const note = html`<p class="hint attempt-note">${!rows.length && (limited ? 'No early failures recorded for these profiles.' : 'No early failures recorded.')}
      ${limited && html`Only ${V.ui.inTenant() ? 'a platform administrator' : 'an administrator'} can see attempts that ended before the profile was known.`}
      ${hasNetwork && 'IPv6 addresses in the same /64 network count as one source.'}
      ${profiles && 'A device can connect without sending a request and leave no entry.'}
      ${rows.length > 0 && 'Older attempts drop off.'} A server restart clears this list.</p>`;
    if (!rows.length) return note;
    const show = (group) => table([fit('Source'), 'What happened', 'What to check', fit('Last seen')], group.map((r) => {
      const profile = profiles?.find((p) => p.id === r.profileId);
      return [
        html`${attemptSource(r)}<small class="break">${protocolName(r)}${profiles && html` · ${profile
          ? html`<a href="${profileHref(profile.id)}">${profile.name}</a>` : 'No profile identified'}`}</small>
          ${r.moreSources && html`<small>Counts cover only the ${r.sources.length} most recent sources.</small>`}`,
        chip('warning', r.message), r.nextStep,
        html`${dateTime(r.lastAt)}<small>${plural(r.count, 'attempt')}${r.count > 1 && ' since ' + dateTime(r.firstAt)}</small>`,
      ];
    }), 'Device attempts that stopped before enrollment');
    return panel('Attempts that stopped before enrollment', html`${note}
      ${show(rows.slice(0, 3))}
      ${rows.length > 3 && html`<details class="destination" data-detail="device-attempts"><summary>Show ${plural(rows.length - 3, 'more issue')}</summary>${show(rows.slice(3))}</details>`}`);
  }

  const requested = (r) => r.names?.length ? r.names.join(', ') : r.state === 'deleted' ? 'Name deleted with the certificate' : 'Name not readable';
  function history(p, ca, requests, admin) {
    return panel('Enrollments', html`
      <details class="attempt-note" data-detail="missing-request"><summary>Missing a request?</summary>
        <p class="hint">${V.ui.inTenant() ? 'A platform administrator' : 'An administrator'} can check <a href="${home}">the list of attempts</a> for connections that ended before the server could identify a profile.</p>
      </details>
      ${requests.some((r) => r.state === 'issued' && !r.revoked && !REPORT[r.report]) && html`<p class="hint attempt-note">Issued means the CA signed the certificate. Check installation on the device.</p>`}
      ${requests.length ? table(['Requested names', fit('Outcome'), 'Cause', fit('Received'), ''], requests.map((r) => [
      html`<strong class="break">${r.certificateId ? html`<a href="#certificates/${r.certificateId}">${requested(r)}</a>` : requested(r)}</strong>
        <small>${r.renewal ? 'Renewal' : 'New enrollment'}${r.keyType && ' · ' + labels(keyChoices, [r.keyType])}</small>${r.namesConfirmedByIntune && html`<small>Name confirmed by Intune</small>`}`,
      html`${requestStatus(r, ca)}${r.state === 'issued' && r.report === 'sent' && html`<small>Reported to Intune</small>`}${r.state === 'issued' && r.notAfter && html`<small>${Date.parse(r.notAfter) <= V.ui.clock.now() ? 'Expired' : 'Expires'} ${dateTime(r.notAfter)}</small>`}`,
      html`${r.message || (r.renewsRevoked && !r.revoked && 'A certificate that this one was renewed from is revoked. VERNIMP does not hand out this one any more. Revoke it too.') ||
        (r.state === 'issued' && !r.revoked && r.report === 'pending' && 'VERNIMP retries the report for up to 7 days after receiving the request.') ||
        (r.state !== 'issuing' ? '–' : r.adcsRequestId ? 'A CA manager may have to issue the request at the CA.' : `The ${isADCS(ca) ? 'request' : 'order'} is running. Open the certificate for its steps.`)}${r.adcsRequestId && (r.caMessage || !r.message?.includes(`request ${r.adcsRequestId}`)) && html`<small class="break">AD CS request ${r.adcsRequestId}${r.caMessage && ': ' + r.caMessage}</small>`}${r.decidedBy && html`<small>${r.state === 'denied' ? 'Denied' : 'Approved'} by ${r.decidedBy}</small>`}`,
      dateTime(r.createdAt),
      admin && V.ui.rowActions(`enrollment-actions-${r.id}`, requested(r), r.state === 'pending' ? button('Approve…', { action: 'approve-scep-request', data: { id: r.id } })
        : r.state === 'refused' && /^(name|subject(:.*)?)$/.test(r.cause || '') && mayCompare(p) && button('Compare names', { action: 'compare-scep-intune-names' }), [
        r.state === 'pending' && button('Deny…', { action: 'deny-scep-request', data: { id: r.id } }),
        r.state === 'issued' && !r.revoked && (isPublic(ca) ? linkButton('Open to revoke', '#certificates/' + r.certificateId)
          : isADCS(ca) ? button('Mark as revoked…', { action: 'record-scep-revocation', data: { id: r.id } }) : button('Revoke…', { action: 'revoke-scep-certificate', data: { id: r.id } }))]),
    ]), 'Enrollments through this profile') : empty('No enrollments yet', p.status === 'active'
      ? 'Set up a device with the address above. Requests appear here once VERNIMP can process them.' : 'Requests appear here once the profile is active.')}`, { count: requests.length });
  }

  // ---- actions ---------------------------------------------------------------------------------
  async function copy(value, label) {
    try { await navigator.clipboard.writeText(value); toast(label + ' copied.'); }
    catch { toast('Could not copy. Select the ' + label + ' and copy it.'); }
  }
  V.actions.register('copy-scep-value', (el) => copy(el.dataset.value, el.dataset.label));

  // A challenge leaves the answer at once, so no state of the page keeps it.
  function take(result) {
    const secret = result?.challenge || '';
    if (result) result.challenge = '';
    return secret;
  }
  function showChallenge(secret, text, noun = 'Challenge') {
    const root = openModal(html`<h2 id="modal-title">${noun} created</h2>
      <p>${text} It is shown only now.</p>
      <dl class="facts"><div><dt>${noun}</dt><dd><code class="break" id="scep-challenge-value"></code></dd></div></dl>
      <div class="dialog-footer"><button type="button" id="close-scep-challenge">Done</button>
        <button type="button" class="primary" id="copy-scep-challenge">Copy ${noun.toLowerCase()}</button></div>`);
    const value = $('#scep-challenge-value', root);
    value.textContent = secret;
    const dialog = root.closest('dialog');
    const finish = () => {
      if (dialog.open && value.isConnected) return;
      dialog.removeEventListener('close', finish);
      value.textContent = '';
      void V.app.reload();
    };
    dialog.addEventListener('close', finish);
    $('#close-scep-challenge', root).onclick = closeModal;
    const copyButton = $('#copy-scep-challenge', root);
    copyButton.onclick = () => copy(value.textContent, noun);
    copyButton.focus();
  }

  // One dialog for a single decision: what happens, Cancel and the named action.
  function decide(heading, detail, action, send, { danger = true, done } = {}) {
    const root = openModal(html`<h2 id="modal-title">${heading}</h2>${detail}
      <p role="alert" class="error-text" id="scep-decision-error"></p>
      <div class="dialog-footer"><button type="button" id="scep-decision-cancel">Cancel</button>
        <button type="button" class="${danger ? 'danger' : 'primary'}" id="scep-decision-confirm">${action}</button></div>`);
    const confirm = $('#scep-decision-confirm', root);
    const cancel = $('#scep-decision-cancel', root);
    cancel.onclick = closeModal;
    cancel.focus();
    confirm.onclick = async () => {
      confirm.disabled = true;
      try {
        const result = await send();
        if (result === V.forms.CANCELLED) return;
        if (confirm.isConnected) closeModal();
        if (done) await done(result);
        else await V.app.reload();
      } catch (error) {
        if (confirm.isConnected) $('#scep-decision-error', root).textContent = V.forms.explain(error);
      } finally { confirm.disabled = false; }
    };
  }

  const settingsOf = ({ name, kind, withoutList, protocol, caId, template, registrationCertificateId, dnsProfileIds, authorization, names, keyTypes, keyUsages, extendedKeyUsages, validityDays, allowRenewal, renewalDays, maxPerHour, allowHttp, allow3des, enabled, intune }) =>
    ({ name, ...(kind && { kind }), ...(withoutList && { withoutList }), protocol, caId, ...(template && { template }), ...(registrationCertificateId && { registrationCertificateId }), dnsProfileIds, authorization, names, keyTypes, keyUsages, extendedKeyUsages, validityDays, allowRenewal, renewalDays, maxPerHour, allowHttp, ...(allow3des && { allow3des }), enabled, ...(intune && { intune }) });
  const update = (p, changes) => api.call('updateSCEPProfile', { params: { id: p.id }, body: { ...settingsOf(p), ...changes, revision: p.revision } });

  // Compare only editable values. A profile response can also carry a one-time challenge.
  // namesEdited: the person changed the common names, so every other change of them needs an answer.
  function changedSettings(before, latest, data, draft = {}, namesEdited = false) {
    const fields = (p) => [
      ...(isDevice(p) ? deviceFields(p, data) : profileFields(p, data)),
      { name: 'enabled', label: 'Profile enabled', value: p.enabled },
    ].filter((f) => !['display', 'secret', 'secretText'].includes(f.type) && !['devices', 'anyCommonName', 'appRegistration'].includes(f.name));
    // The checkbox or device scope and the list it hides represent one decision.
    const value = (p, f) => {
      if (f.name === 'template') return p.template;
      if (f.name === 'commonNames') return p.withoutList ? 'All assigned devices' : p.names.commonNames || [];
      return f.value;
    };
    const original = new Map(fields(before).map((f) => [f.name, value(before, f)]));
    const same = (a, b) => JSON.stringify(a ?? '') === JSON.stringify(b ?? '');
    const changes = [];
    for (const f of fields(latest)) {
      const old = original.get(f.name), current = value(latest, f);
      if (same(old, current)) continue;
      let mine = f.name === 'template' ? draft.template?.template : draft[f.name];
      if (f.name === 'commonNames' && draft.devices === 'all') mine = 'All assigned devices';
      if (f.name === 'commonNames' && draft.anyCommonName) mine = ['*'];
      const both = mine !== undefined && !same(mine, current) && (!same(mine, old) || (namesEdited && f.name === 'commonNames'));
      changes.push({ name: f.name, label: f.label, current, both,
        latestText: settingText(f, current), mineText: both && settingText(f, mine) });
    }
    return changes;
  }

  function settingText(field, value) {
    if (typeof value === 'boolean') return value ? 'Yes' : 'No';
    if (field.name === 'authorization') return AUTHORIZATION[value]?.[0] || 'Unknown method';
    const text = (v) => {
      if (!field.options) return v;
      const option = field.options.find((o) => o.value === v);
      // A retired registration certificate can have only its ID and a status.
      if (!option || option.label === v || (field.name === 'registrationCertificateId' && option.label.startsWith(v + ' ('))) return 'Unavailable';
      return option.label;
    };
    return (Array.isArray(value) ? value.map(text).join(', ') : text(value)) || 'None';
  }
  const grantWarning = (p, ca) => `Any change other than the name${isADCS(ca) && !isEST(p) ? ' or the registration certificate' : ''} ends the production grant. Approve the profile again afterwards.`;
  const reviewChanges = (changes) => html`<h3 tabindex="-1">Someone else changed this profile.</h3>
    <p>Nothing was saved. Review the latest settings.</p>
    <ul class="break">${changes.map(({ name, label, latestText, mineText, both }) => html`<li>
      <strong>${label}</strong> · Latest value: ${latestText}
      ${both && html`<div class="radio-choices stacked" role="radiogroup" aria-label="${label}">
        <label class="check"><input type="radio" name="${name}" value="mine" required><span>Keep mine · ${mineText}</span></label>
        <label class="check"><input type="radio" name="${name}" value="latest" required><span>Use latest · ${latestText}</span></label>
      </div>`}
    </li>`)}</ul>`;

  /**
   * The common names after a merge. The box and the list are one decision. "Any" from the box relies on Intune, which checks
   * each request, so it never moves to a method without the box, whoever ticked it.
   * keepMine: the person edited the names and did not choose the latest value. listEdited: also the list, not only the box.
   */
  function mergedNames({ latest, data, draft, merged, keepMine, listEdited }) {
    const list = draft.commonNames || [], saved = latest.names.commonNames || [];
    const offered = mayAllowAny(latest, merged, data), savedAny = anyCommonName(latest.names), fromBox = savedAny && mayAllowAny(latest, latest, data);
    if (keepMine && draft.anyCommonName && offered) return { overrides: { anyCommonName: true } }; // the list waits behind the box
    if (!keepMine && offered && savedAny) return { overrides: { anyCommonName: true, commonNames: [] } };
    const typed = keepMine && listEdited && list.length > 0;
    const lost = !offered && (keepMine ? !!draft.anyCommonName && (typed || !savedAny || fromBox) : fromBox);
    const mine = keepMine ? !draft.anyCommonName || typed || fromBox : lost;
    return { overrides: { anyCommonName: false, commonNames: mine ? list : saved }, lost };
  }

  function reviewProfile(host, form, before, latest, data, edited, apply) {
    const draft = form.values();
    // The form leaves out hidden fields. The list behind the box still counts.
    if (draft.anyCommonName) draft.commonNames = $('[name=commonNames]', host).value.split('\n').map((name) => name.trim()).filter(Boolean);
    // Leaving Intune takes the box away and shows an empty list. That is no edit of the names.
    const changes = isDevice(latest) ? changedSettings(before, latest, data, draft)
      : changedSettings(before, latest, data, edited.box || edited.list ? draft : { ...draft, commonNames: undefined, anyCommonName: undefined }, edited.box || edited.list);
    const review = document.createElement('form');
    review.className = 'notice editor-fields';
    review.id = 'scep-review';
    put(review, html`${reviewChanges(changes)}
      ${latest.grantState === 'active' && html`<p>${grantWarning(latest, data.ca)}</p>`}
      <p>Your other edits will stay in the form. Check the result before saving again.</p>
      <div class="actions"><button type="submit" class="primary">Update form</button>
        <button type="button">Back to my entries</button></div>`);
    host.before(review);
    host.hidden = true;
    $('h3', review).focus();
    const back = () => {
      host.hidden = false;
      review.remove();
      V.ui.focusEditor(host.parentElement);
    };
    $('button[type=button]', review).onclick = back;
    review.onsubmit = (event) => {
      event.preventDefault();
      const overrides = {};
      let still = edited;
      for (const { name, current, both } of changes) {
        if (both && review.elements.namedItem(name).value === 'mine') continue;
        if (name === 'template') overrides.template = { template: current, caConfig: data.ca.adcs.caConfig };
        else if (name === 'commonNames') {
          if (!isDevice(latest)) continue;
          overrides.devices = latest.withoutList ? 'all' : 'list';
          overrides.commonNames = latest.names.commonNames || [];
        } else overrides[name] = current;
      }
      if (!isDevice(latest)) {
        const change = changes.find((c) => c.name === 'commonNames');
        const chosen = change?.both && review.elements.namedItem('commonNames').value;
        // Without a question, the other person left the names alone or wants the same.
        const keepMine = (edited.box || edited.list) && chosen !== 'latest';
        const { overrides: names, lost } = mergedNames({ latest, data, draft, merged: { ...draft, ...overrides }, keepMine, listEdited: edited.list });
        Object.assign(overrides, names);
        if (!keepMine) still = {};
        if (lost) toast('“Allow any common name” needs Microsoft Intune. Check the common names in the form.');
      }
      apply(still);
      form.redraw(overrides);
      back();
    };
  }

  V.actions.register('edit-scep-profile', (el) => editProfile(el));
  // With additions, the form starts with entries that the Intune profiles need. They are not saved before somebody saves the form.
  function editProfile(el, additions) {
    const data = V.current.data;
    let p = data.profile;
    const granted = p.grantState === 'active';
    const adcsNote = isADCS(data.ca) ? ' A request that already waits at the CA can end with a certificate to revoke.' : '';
    let shown = additions ? withNames(p, data, additions.entries) : p;
    const touched = additions && [...additions.entries, ...additions.open].map((e) => e.list);
    // The names come first here. What changed, and what it means for accounts, does not wait in a closed part of the form.
    const inSight = (fields) => {
      if (!additions) return fields;
      const all = fields.map((f) => touched.includes(f.name) || f.name === 'agentLimits' ? { ...f, advanced: false } : f);
      const from = all.findIndex((f) => f.section?.startsWith('Allowed names')), to = all.findIndex((f) => f.name === 'subject') + 1;
      return [...all.slice(from, to), ...all.slice(0, from), ...all.slice(to)];
    };
    const root = V.ui.openEditor((additions ? 'Add names to ' : 'Edit ') + p.name, { wide: true, invoker: el,
      description: (granted ? grantWarning(p, data.ca)
        : p.intune && !managedKinds(p).length ? 'Issued certificates stay as they are.' : 'Changes apply to the next request. Issued certificates stay as they are.') + adcsNote });
    const host = $('#form-host', root);
    if (host.querySelector('form')) return V.ui.focusEditor(root);
    // What this person changed about the common names: the box, the list or both.
    let namesEdited = { list: !!additions?.entries.some((e) => e.list === 'commonNames') };
    for (const type of ['input', 'change']) host.addEventListener(type, ({ target }) => {
      if (target.name === 'anyCommonName') namesEdited = { ...namesEdited, box: true };
      if (target.name === 'commonNames') namesEdited = { ...namesEdited, list: true };
    });
    const form = V.forms.mount(host, {
      id: 'scep-profile-edit', labelledBy: 'modal-title', submit: 'Save profile', columns: true,
      fields: (values) => isDevice(p) ? deviceFields(p, data, values) : inSight(profileFields(shown, data, values)), redrawOn: ['authorization'],
      ...(additions && { intro: html`<div class="notice" role="group" aria-label="Names from Intune"><p><strong>${additions.entries.length ? 'The form has the entries from Intune. Check them, then save.' : 'Enter the names that Intune does not show, then save.'}</strong></p>
        ${additions.open.length > 0 && html`<ul>${additions.open.map((o) => html`<li>${openText(o)}</li>`)}</ul>`}</div>` }),
      onCancel: () => V.ui.requestModalClose(),
      // A list ends the time without one, so the old value must not come along.
      async onSubmit(v) {
        try {
          return await update(p, isDevice(p) ? { withoutList: false, ...deviceBody(v, p) } : profileBody(v, p, data));
        } catch (error) {
          if (error.code !== 'scep_profile_changed') throw error;
          const latest = await load('scepProfile', p.id);
          if (root.isConnected) reviewProfile(host, form, p, latest, data, namesEdited, (still) => { p = shown = latest; namesEdited = still; });
          return V.forms.CANCELLED;
        }
      },
      async onSuccess(result) {
        const secret = take(result);
        if (!root.isConnected) return;
        closeModal();
        toast('Profile saved.', { tone: 'success' });
        await V.app.reload();
        if (secret) showChallenge(secret, `Enter it on every device that enrolls through ${result.name}.`);
      },
    });
    V.ui.focusEditor(root);
  }

  V.actions.register('scep-without-label', (el) => {
    const { profile: p } = V.current.data;
    const on = el.dataset.on === '1';
    const other = p.withoutLabelNow && p.withoutLabelNow.id !== p.id && p.withoutLabelNow;
    const send = () => api.call('setSCEPWithoutLabel', { params: { id: p.id }, body: { on, current: p.withoutLabelNow?.id || '' } });
    if (on) return decide(`Let ${p.name} answer without a label`, html`<p>EST clients that cannot enter a label reach this profile at <code class="break">${p.withoutLabelUrl}</code>. They need the same secret, names and approvals as at its EST URL.</p>
      ${other && html`<p>${other.name} ${other.enabled === false ? 'is chosen for it and turned off, so nobody gets an answer there now. When it is on again, its clients that use this address' : 'answers there now. Its clients that use this address then'} reach ${p.name} and are refused unless this profile allows them. Its own EST URL keeps working.</p>`}`,
    'Answer there', send, { danger: Boolean(other) });
    return decide('Stop answering without a label', html`<p>Clients that use ${p.withoutLabelUrl ? html`<code class="break">${p.withoutLabelUrl}</code>` : 'the address without a label'} are then refused, as if the address did not exist. Clients that use the EST URL of ${p.name} are not affected.</p>`,
      'Stop answering', send);
  });

  V.actions.register('resume-scep-profile', () => {
    const { profile: p } = V.current.data;
    decide('Let ' + p.name + ' go on', isDevice(p) ? html`<p>VERNIMP issues certificates of this profile again. The device whose certificate was withheld has to send a new request with a new Intune challenge. The refusal of its old request stays. Revoke the withheld certificate on its page if you have not. If the CA adds something again, one more certificate is withheld and the profile stops again.</p>`
      : html`<p>VERNIMP sends requests of this profile to the CA again. If the template still gives something that the profile does not allow, the CA issues one more certificate to revoke, and the profile stops again.</p>`,
      'Go on', () => api.call('resumeSCEPProfile', { params: { id: p.id }, body: {} }), { danger: false });
  });

  V.actions.register('new-scep-intune-mark', () => {
    const { profile: p } = V.current.data;
    decide('Create a new mark', html`<p>VERNIMP refuses the current mark at once, and it never counts again. Devices get no certificates until the Intune profile has the new one. Issued certificates stay valid.</p>
      <p>If a signed certificate still waits for its device, VERNIMP withholds it, and the profile stops until you let it go on.</p>
      <p>This page then shows the new subject name format for the Intune profile.</p>`,
    'Create new mark', () => api.call('newSCEPIntuneMark', { params: { id: p.id }, body: {} }), { done: async () => { await V.app.reload(); toast('New mark created.', { tone: 'success' }); } });
  });
  const TARGETS = { group: 'Group', excluded_group: 'Excluded group', all_devices: 'All devices', all_users: 'All users', other: 'A target that VERNIMP does not know' };
  const targetText = (a) => html`${TARGETS[a.kind] || TARGETS.other}${a.groupId && html` <code class="break">${a.groupId}</code>`}${a.filterId && html`, ${a.filterMode === 'exclude' ? 'without devices that match the filter' : 'only devices that match the filter'} <code class="break">${a.filterId}</code>`}`;
  V.actions.register('confirm-scep-intune-assignments', () => {
    const { profile: p } = V.current.data;
    decide('Accept the assignments', html`<p>VERNIMP read these assignments of <strong class="break">${p.deviceEnrollment?.intuneProfile || 'the Intune profile'}</strong>:</p>
      <ul id="scep-assignments">${(p.deviceEnrollment?.assignments || []).map((a) => html`<li>${targetText(a)}</li>`)}</ul>
      <p>Compare the IDs with Intune first. Devices that get the profile this way can then get certificates.</p>`,
      'Accept assignments', async () => {
        try { await api.call('confirmSCEPIntuneAssignments', { params: { id: p.id }, body: { revision: p.deviceEnrollment?.assignmentsRevision || '' } }); } catch (error) {
          if (error.status !== 409) throw error;
          toast(V.forms.explain(error)); // the page then shows what is asked now
        }
      }, { danger: false });
  });
  // These actions also PUT the whole profile. Repeat only the requested change on the latest settings.
  async function profileAction(p, action, changes, options) {
    const page = V.current;
    const asking = $('#modal')?.open && $('#scep-decision-confirm');
    try {
      return await update(p, changes(p));
    } catch (error) {
      if (error.code !== 'scep_profile_changed') throw error;
      const latest = await load('scepProfile', p.id);
      if (V.current === page && (asking ? asking.isConnected && $('#modal').open : !$('#modal')?.open)) {
        decide(action + ' · ' + latest.name, html`${reviewChanges(changedSettings(p, latest, page.data))}
          <p>Keep the latest settings and ${action.toLowerCase()}?</p>`,
          action, () => profileAction(latest, action, changes, options), options);
      } else toast(V.forms.explain(error));
      return V.forms.CANCELLED;
    }
  }

  V.actions.register('unlist-scep-profile', () => {
    const { profile: p } = V.current.data;
    decide('Remove the list of ' + p.name, html`<p>Every device that Intune assigns the profile to can then enroll. Anyone who can edit or assign SCEP profiles in this Intune tenant can then cause certificates.</p>
      <p><strong>Limit of this check:</strong> ${UNSEEN} ${UNSEEN_STEP}</p><p>${UNLISTED}</p>`,
      'Remove list', () => profileAction(p, 'Remove list', (current) => ({ withoutList: true, names: { ...current.names, commonNames: [] } })));
  });

  V.actions.register('stop-scep-profile', () => {
    const { profile: p } = V.current.data;
    decide('Turn off ' + p.name, html`<p>Devices can no longer enroll or renew through this profile. Certificates already issued stay valid.</p>
      ${p.withoutLabel && html`<p>The address without a label then answers nobody. It stays with this profile until another one answers there.</p>`}`,
      'Turn off', () => profileAction(p, 'Turn off', () => ({ enabled: false })));
  });
  V.actions.register('start-scep-profile', async () => {
    const { profile: p } = V.current.data;
    try {
      const success = () => toast('Profile turned on.', { tone: 'success' });
      if (await profileAction(p, 'Turn on', () => ({ enabled: true }), {
        danger: false, done: async () => { success(); await V.app.reload(); },
      }) === V.forms.CANCELLED) return;
      success();
    } catch (error) { toast(V.forms.explain(error)); }
    await V.app.reload();
  });
  V.actions.register('delete-scep-profile', () => {
    const { profile: p } = V.current.data;
    decide('Delete ' + p.name, html`<p>The address, the ${isEST(p) ? 'secrets' : 'challenges'} and the history of refused requests are removed. A profile that issued certificates can only be turned off.</p>`,
      'Delete profile', () => api.call('deleteSCEPProfile', { params: { id: p.id } }), { done: () => { location.hash = home; } });
  });

  V.actions.register('rotate-scep-challenge', () => {
    const { profile: p } = V.current.data;
    const send = () => api.call('rotateSCEPChallenge', { params: { id: p.id }, body: {} });
    const done = (result) => showChallenge(take(result), `Enter it on every device that enrolls through ${p.name}.`);
    decide(p.challengeSet ? 'Replace the shared challenge' : 'Create a shared challenge',
      html`<p>${p.challengeSet ? 'New devices with the old challenge are refused from now on. Devices that already have a certificate keep renewing.' : 'New devices use it to enroll.'}</p>`,
      p.challengeSet ? 'Replace challenge' : 'Create challenge', send, { danger: p.challengeSet, done });
  });

  function download(name, text, type) {
    const link = document.createElement('a');
    link.download = name;
    link.href = URL.createObjectURL(new Blob([text], { type }));
    try { link.click(); } finally { setTimeout(() => URL.revokeObjectURL(link.href), 1000); }
  }
  V.actions.register('download-scep-intune-certificate', () => download('vernimp-intune.cer', V.current.data.profile.intuneCertificate.pem, 'application/x-pem-file'));
  V.actions.register('download-scep-intune-script', () => download('vernimp-intune.ps1', V.current.data.script.script, 'text/plain'));
  const copyScript = async (text) => {
    try { await navigator.clipboard.writeText(text); toast('Script copied.'); }
    catch { toast('Could not copy. Download the script instead.'); }
  };
  V.actions.register('copy-scep-intune-script', () => copyScript(V.current.data.script.script));
  V.actions.register('read-scep-intune-profiles', readProfileNames);
  const readScript = (use) => () => { const script = readingOf(V.current.data.profile)?.script?.script; if (script) use(script); };
  V.actions.register('download-scep-intune-read-script', readScript((text) => download('vernimp-intune-read.ps1', text, 'text/plain')));
  V.actions.register('copy-scep-intune-read-script', readScript(copyScript));

  // script is given right after the IDs were saved. Entra ID can then still need a moment, and the profiles wait for their group.
  async function checkIntune(id, script, approve) {
    const page = V.current;
    const token = page.token;
    const p = page.data.profile;
    let result;
    try { result = await api.call('checkSCEPIntune', { params: { id }, body: {} }); } catch (error) {
      toast(script ? `The app registration is saved, but the check did not run. ${V.forms.explain(error)}` : V.forms.explain(error));
      if (script && page.token === token) await V.app.reload();
      return;
    }
    if (page.token !== token) return;
    if (script || p?.withoutList) await V.app.reload();
    const { ok, message } = result;
    const now = p?.withoutList && V.current.data?.profile?.id === id && V.current.data.profile;
    const root = openModal(html`<h2 id="modal-title">${ok ? 'VERNIMP can sign in' : 'The connection does not work yet'}</h2><p>${message}</p>
      ${script && !ok && html`<p>The IDs are saved. Entra ID can need a few minutes for a new app registration. Then choose <strong>Check connection</strong> again.</p>`}
      ${ok && !approve && now && (now.status === 'proof_needed' ? html`<p>${enrollmentStep(now.deviceEnrollment).why}</p><p><strong>Next:</strong> ${enrollmentStep(now.deviceEnrollment).next}</p>` : now.deviceEnrollment?.state === 'on' && html`<p>The Intune profile is right.${now.status === 'active' ? ' Devices can enroll.' : ' Devices cannot enroll yet. The profile page says why.'}</p>`)}
      ${script && ok && approve && html`<p><strong>Next:</strong> approve the enrollment on this page. Devices get no certificate before that.${script.scepProfile && !now && ' Then assign the profiles that the script named in Intune.'}</p>`}
      ${script?.scepProfile && ok && !approve && !now && html`<p><strong>Next:</strong> in Intune, assign the profiles that the script named to the same group of Windows devices. Start with one device.</p>`}
      ${ok && mayCompare(p) && html`<p>Before devices enroll, compare the names in the Intune profiles with the names this profile allows.</p>`}
      <div class="dialog-footer">${ok && mayCompare(p) && button('Compare names', { action: 'compare-scep-intune-names' })}<button type="button" class="primary" id="close-scep-check">Done</button></div>`);
    $('#close-scep-check', root).onclick = () => { closeModal(); void V.app.reload(); };
    $('#close-scep-check', root).focus();
  }
  V.actions.register('check-scep-intune', async (el) => {
    el.disabled = true;
    try { await checkIntune(V.current.data.profile.id); } finally { el.disabled = false; }
  });
  V.actions.register('replace-scep-intune-certificate', () => {
    const { profile: p } = V.current.data;
    const working = p.intuneCertificate && p.status !== 'credential_needed';
    decide('Create a new certificate', html`<p>VERNIMP creates a new key and certificate for the app registration. Run the script on this page again afterwards, or upload the certificate by hand.
      ${working ? 'The current certificate stays in use until Entra ID accepts the new one.' : 'Devices can enroll again after the upload.'}</p>`,
      'Create certificate', () => api.call('replaceSCEPIntuneCertificate', { params: { id: p.id }, body: {} }), { danger: false });
  });

  V.actions.register('new-scep-challenge', () => {
    const { profile: p } = V.current.data;
    const est = isEST(p);
    const root = openModal(html`<h2 id="modal-title">${est ? 'Create an enrollment secret' : 'Create a one-time challenge'}</h2>
      <p>${est ? 'A device sends it with its first request.' : 'It authorizes one request for the names below.'} This profile allows ${allowedText(p.names)}.</p><div id="scep-challenge-form"></div>`);
    const host = $('#scep-challenge-form', root);
    V.forms.mount(host, {
      id: 'scep-challenge', labelledBy: 'modal-title', submit: est ? 'Create secret' : 'Create challenge', onCancel: closeModal,
      fields: [
        ...(est ? [{ name: 'maxUses', label: 'Number of devices', type: 'number', required: true, min: 1, max: 1000, value: 1, hint: 'Each device uses the secret once, for its first certificate.' }] : []),
        { name: 'names', label: 'Names in the request', type: 'list', rows: 3, required: !est, hint: 'One per line: the common name and every alternative name the device asks for.'
          + (est ? ' For several devices you can leave this empty. The secret then works for every name of the profile.' : ''),
        ...(est && { validateEmpty: true, validate: (names, all) => names.length || Number(all.maxUses) > 1 ? '' : 'Enter the names of the device.' }) },
        { name: 'validMinutes', label: 'Valid for', type: 'select', required: true, value: '1440',
          options: choices([['60', '1 hour'], ['1440', '1 day'], ['10080', '7 days'], ['43200', '30 days']]) },
      ],
      onSubmit: ({ names, validMinutes, maxUses }, { keyFor }) => {
        const body = { names, validMinutes: Number(validMinutes), ...(est && { maxUses: Number(maxUses) }) };
        return api.call('createSCEPChallenge', { params: { id: p.id }, body, idempotencyKey: keyFor(body) });
      },
      onSuccess(result, { names, maxUses }) {
        const secret = take(result);
        if (!host.isConnected) return;
        if (est && maxUses > 1) return showChallenge(secret, `Enter it on up to ${maxUses} devices as the password for EST.`, 'Enrollment secret');
        showChallenge(secret, `Enter it on the device for ${names.join(', ')}${est ? ' as the password for EST' : ''}.`, est ? 'Enrollment secret' : undefined);
      },
    });
    host.querySelector(est ? 'input' : 'textarea').focus();
  });
  V.actions.register('revoke-scep-challenge', (el) => {
    const { profile: p, challenges } = V.current.data;
    const c = challenges.find((x) => x.id === el.dataset.id);
    if (c) decide(isEST(p) ? 'Revoke this enrollment secret' : 'Revoke this challenge', isEST(p)
      ? html`<p>No further device can enroll with it. Names: <strong class="break">${boundNames(c)}</strong>. Certificates already issued stay valid and can be renewed.</p>`
      : html`<p>The device for <strong class="break">${c.names.join(', ')}</strong> can no longer use it to enroll.</p>`, isEST(p) ? 'Revoke secret' : 'Revoke challenge',
      () => api.call('revokeSCEPChallenge', { params: { id: p.id, challenge: c.id } }));
  });

  const request = (el) => V.current.data.requests.find((r) => r.id === el.dataset.id);
  function identity(r) {
    return html`<dl class="facts"><div><dt>Requested names</dt><dd class="break">${requested(r)}</dd></div>
      ${r.subject?.length > 0 && html`<div><dt>Subject</dt><dd class="break">${r.subject.map((a, i) => html`${i > 0 && html`<br>`}${a.type}=${a.value}`)}</dd></div>`}
      <div><dt>Key</dt><dd>${labels(keyChoices, [r.keyType])}<small class="break">SHA-256 ${r.keySha256}</small></dd></div>
      <div><dt>Received</dt><dd>${dateTime(r.createdAt)}</dd></div></dl>`;
  }
  V.actions.register('approve-scep-request', (el) => {
    const { profile: p, ca } = V.current.data;
    const r = request(el);
    if (r) decide('Approve this request', html`${identity(r)}<p>Anyone on the network can send a request with any name. Compare the key fingerprint with the device if it shows one. ${isPublic(ca) ? `VERNIMP orders the certificate from ${ca.name}, and the device collects it when it is ready.`
      : isADCS(ca) ? `The Windows agent sends the request to ${ca.name}, and the device collects the certificate when it is ready.`
      : `${ca?.name || 'The CA'} issues the certificate now, and the device collects it when it asks again.`}</p>`,
      'Approve request', () => api.call('approveSCEPRequest', { params: { id: p.id, request: r.id }, body: {} }), { danger: false });
  });
  V.actions.register('deny-scep-request', (el) => {
    const { profile: p } = V.current.data;
    const r = request(el);
    if (r) decide('Deny this request', html`${identity(r)}<p>The device gets a refusal and has to send a new request.</p>`,
      'Deny request', () => api.call('denySCEPRequest', { params: { id: p.id, request: r.id }, body: {} }));
  });
  // VERNIMP cannot revoke at an AD CS CA. It has to know, so that the certificate renews nothing.
  const recordRevocation = (heading, facts, ca, caRequest, profile, id) => decide(heading, html`${facts}<p>First revoke the certificate at ${ca}, in the Certification Authority console${caRequest && ` under request ${caRequest}`}. VERNIMP cannot do that.</p>
    <p>After this the device cannot renew with the certificate and has to enroll again. If the device has renewed it or is waiting for a renewal, revoke the newer certificate too. You cannot undo this.</p>`,
    'Mark as revoked', () => api.call('recordSCEPRevocation', { params: { id: profile, request: id }, body: {} }));
  V.actions.register('record-scep-revocation', (el) => {
    const { profile: p, ca } = V.current.data;
    const r = request(el);
    if (r) recordRevocation('Mark this certificate as revoked', identity(r), ca.name, r.adcsRequestId, p.id, r.id);
  });
  // The same from the certificate page. The history of a profile shows only its newest requests.
  V.actions.register('record-version-revocation', (el) => {
    const c = V.current.data;
    const v = c.versions.find((x) => x.id === el.dataset.id);
    if (v?.adcsDevice) recordRevocation(`Mark version ${v.number} as revoked`, html`<dl class="facts"><div><dt>Names</dt><dd class="break">${c.names.join(', ')}</dd></div>
      <div><dt>Serial number</dt><dd class="break">${v.serial}</dd></div>
      <div><dt>Valid until</dt><dd>${dateTime(v.notAfter)}</dd></div></dl>`, v.caProfile || c.caProfile, v.adcsDevice.requestId, v.adcsDevice.profileId, v.adcsDevice.id);
  });
  V.actions.register('revoke-scep-certificate', async (el) => {
    const r = request(el);
    if (!r) return;
    const page = V.current;
    const token = page.token;
    try {
      const certificate = await V.revocableCertificate(r.certificateId);
      if (page.token !== token) return;
      return V.issuingCA.revokeVersion(certificate, certificate.versions.find((v) => v.id === r.versionId));
    } catch (error) { toast(V.forms.explain(error, { write: false })); }
  });

  V.actions.register('grant-scep-profile', (el) => {
    const { profile: p, ca } = V.current.data;
    const root = V.ui.openEditor(`${el.dataset.extend ? 'Extend' : 'Approve'} enrollment for ${p.name}`, { owner: null, invoker: el,
      description: html`${p.grantState === 'active' && `The present grant ends on ${dateTime(p.grantExpiresAt)}. The new one replaces it and counts from the approval. `}While the grant is active, every request that meets the policy of this profile receives a production certificate.` });
    const host = $('#form-host', root);
    V.forms.mount(host, {
      id: 'scep-grant', labelledBy: 'modal-title', submit: 'Continue to approval', onCancel: () => V.ui.requestModalClose(),
      fields: [V.ui.grantDuration.field()],
      onSubmit(body) {
        closeModal();
        const ref = { type: 'scep_profile', id: p.id };
        return V.approvals.perform({
          question: { action: 'scep_grant_create', scepProfileId: p.id, grantDays: body.grantDays },
          subjects: [{ ...ref, name: p.name, environment: p.environment }, { type: 'ca_profile', id: p.caId, name: ca?.name || p.caId, environment: p.environment }],
          confirmObject: ref, hasKey: false,
          heading: 'Allow enrollment for ' + p.name,
          body: html`<p>Devices can enroll and renew for ${V.ui.grantDuration.words(body.grantDays)}. You can end the grant here or in Approvals.</p>
            ${managedKinds(p).length > 0 && html`<p>Intune decides about these names, and VERNIMP does not limit them unless this profile lists them: <strong>${managedText(p)}</strong>.</p>`}`,
          confirm: 'Allow enrollment',
          request: () => ['grantSCEPProfile', { params: { id: p.id }, body }],
          after() { toast('Enrollment approved.', { tone: 'success' }); return V.app.reload(); },
        });
      },
    });
    host.querySelector('input').focus();
  });
  V.actions.register('revoke-scep-grant', () => {
    const { profile: p } = V.current.data;
    decide('End the production grant', html`<p>Devices can no longer enroll or renew through ${p.name} until you approve it again. Certificates already issued stay valid.</p>`,
      'End grant', () => api.call('revokeSCEPGrant', { params: { id: p.id } }));
  });
})();
