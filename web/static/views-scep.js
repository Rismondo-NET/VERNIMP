// SCEP and EST profiles: policy, challenges, the production grant and the enrollment history.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, views } = V;
  const { $, html, title, panel, table, fit, empty, chip, environment, dateTime, linkButton, button, openModal, closeModal, toast, may } = V.ui;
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
  const issuingChoices = (profiles, dnsProfiles = []) => profiles.filter((p) => p.source === 'vernimp' || (isPublic(p) && dnsProfiles.length))
    .sort((a, b) => isPublic(a) - isPublic(b))
    .map((p) => ({ value: p.id, label: `${p.name} (${isPublic(p) ? 'ACME, ' : ''}${p.environment})` }));
  const caHref = (ca, id) => isPublic(ca) ? '#settings/ca' : '#settings/ca/vernimp/' + id;

  const STATUS = {
    active: ['success', 'Active'], disabled: ['neutral', 'Off'], grant_needed: ['warning', 'Needs approval'],
    challenge_needed: ['warning', 'Needs a challenge'], credential_needed: ['warning', 'Needs a certificate'], listener_needed: ['warning', 'Needs the EST listener'], unavailable: ['error', 'Unavailable'],
  };
  const statusChip = (value) => chip(...(STATUS[value] || ['neutral', value]));
  // A device receives a certificate that Intune authorized only after Intune has its report.
  const REPORT = { pending: ['info', 'Reporting to Intune'], failed: ['warning', 'Issued, not delivered'] };
  const requestStatus = (r) => chip(...(r.revoked ? ['warning', 'Revoked'] : (r.state === 'issued' && REPORT[r.report]) || ({
    issued: ['success', 'Issued'], pending: ['info', 'Waiting for approval'], issuing: ['info', 'Waiting for the public CA'], refused: ['error', 'Refused'], denied: ['error', 'Denied'], deleted: ['neutral', 'Expired and deleted'],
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

  const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
  const intuneField = (p, name, label, hint) => ({ name, label, hint, required: true, requiredText: `Enter the ${label}.`, mono: true, value: p?.intune?.[name], showWhen: (v) => v.authorization === 'intune',
    validate: (value) => UUID.test(value.trim()) ? '' : 'Enter the ID as shown in Entra ID, for example 00000000-0000-4000-8000-000000000001.' });

  // The protocol of a new profile. Without a listener the server refuses EST, so the form says how to get it.
  const protocolField = (estAvailable, protocol) => estAvailable ? { name: 'protocol', label: 'Protocol', type: 'radio', required: true, value: protocol,
    options: [['scep', 'SCEP', 'For printers, Microsoft Intune and older network devices.'], ['est', 'EST', 'For network and IoT devices that support it. Runs over HTTPS and also allows ECDSA keys.']]
      .map(([value, label, hint]) => ({ value, label: html`${label}<small>${hint}</small>` })), hint: 'The device must support the protocol. The choice cannot be changed later.' }
    : { name: 'protocolInfo', label: 'Protocol', type: 'display', value: 'SCEP', flag: false,
      hint: `EST needs its own listener. ${V.ui.inTenant() ? 'Ask the server administrator to turn it on.' : 'To offer it, set est_listen in the configuration file of the server and restart it.'}` };

  function profileFields(p, { caProfiles, dnsProfiles = [], estAvailable }, values = {}) {
    const publicCA = isPublic(caProfiles.find((ca) => ca.id === (p ? p.caId : values.caId)));
    const est = isEST(p || values);
    const deviceKeys = est ? keyChoices : rsaChoices;
    const number = (name, label, extra) => ({ name, label, type: 'number', min: 1, value: p?.[name], column: 'right', half: true, ...extra });
    const anyName = (_, all) => NAMES.some(([key]) => all[key]?.length) ? '' : 'Allow at least one kind of name.';
    return [
      { name: 'name', label: 'Profile name', section: 'Profile', required: true, maxLength: 120, value: p?.name },
      !p && protocolField(estAvailable, 'scep'),
      p ? { name: 'caId', label: 'Issuing CA', type: 'display', value: caProfiles.find((ca) => ca.id === p.caId)?.name || p.caId }
        : { name: 'caId', label: 'Issuing CA', type: 'select', required: true, options: issuingChoices(caProfiles, dnsProfiles),
          hint: publicCA ? 'VERNIMP orders the certificate from this CA with the key of the device. The CA cannot be changed later.'
            : 'The CA sets the environment and the outer limits. It cannot be changed later.' },
      ...(publicCA ? [{ name: 'publicLimits', label: 'What a public CA does not issue', type: 'display', flag: false,
        value: 'User names, email addresses, IP addresses, internal names such as printer.local, and certificates only for client authentication. Choose a VERNIMP CA for these.' }] : []),
      est ? { name: 'authorizationInfo', label: 'Authorization of new devices', type: 'display', value: 'Enrollment secret', flag: false,
        hint: 'Create secrets on the profile page, for one device or for a limited number of devices. A device renews with its certificate.' }
      : { name: 'authorization', label: 'Authorization of new devices', type: 'radio', required: true, value: p?.authorization || 'one_time',
        ...(publicCA && { hint: 'A shared challenge is not offered. The device sends it inside the request, and the public CA would receive it.' }),
        options: Object.entries(AUTHORIZATION).filter(([value]) => !publicCA || value !== 'static').map(([value, [label, hint]]) => ({ value, label: html`${label}<small>${hint}</small>` })) },
      !est && intuneField(p, 'tenantId', 'Directory (tenant) ID', 'Create an app registration in the Entra tenant of the managed devices first. Both IDs are on its Overview page.'),
      !est && intuneField(p, 'clientId', 'Application (client) ID', p ? 'After a change, upload the certificate of this profile to the new app registration.' : 'The profile page then gives you the certificate to upload and the permissions to grant.'),
      ...(publicCA ? [{ name: 'dnsProfileIds', label: 'DNS providers', section: 'Allowed names', type: 'choices', required: true, requiredText: 'Choose at least one DNS provider.',
        options: dnsProfiles.map((d) => ({ value: d.id, label: d.name, hint: `${V.ui.ENVIRONMENTS[d.environment] || d.environment}; ${d.challenge ? d.challenge.toUpperCase() + ', names' : 'zones'}: ${d.zones.join(', ')}` })),
        value: p?.dnsProfileIds || (dnsProfiles.length === 1 ? [dnsProfiles[0].id] : []), hint: 'VERNIMP proves each name to the CA. Every allowed name must be in one of these zones, and a wildcard needs a provider that writes DNS records.' }] : []),
      ...(publicCA ? NAMES.slice(0, 1) : NAMES).map(([key, label, hint], i) => ({ name: key, label, hint, type: 'list', rows: 2, value: p?.names[key] || [],
        ...(i === 0 ? { ...(!publicCA && { section: 'Allowed names' }), validate: anyName, validateEmpty: true } : {}), ...(i > 1 && { advanced: true }) })),
      { name: 'subject', label: 'Other subject fields', type: 'list', rows: 2, advanced: true, value: subjectLines(p?.names.subject), validate: subjectProblem,
        hint: publicCA ? 'One allowed value per line, for example O=Example. For devices that always send such fields. A public CA usually leaves them out of the certificate.'
          : `One allowed value per line, for example O=Example or DC=example. An asterisk stands for any text. Possible fields: ${SUBJECT.join(', ')}. The certificate contains them as the device sends them. A request with any other value is refused.` },
      ...(publicCA ? [] : [{ name: 'extendedKeyUsages', label: 'Certificate use', section: 'Certificate', type: 'choices', column: 'right', options: usageChoices, value: p?.extendedKeyUsages || [],
        hint: p ? undefined : 'Select nothing to use what the CA issues.', required: !!p },
      { name: 'keyUsage', label: 'Key usage', type: 'select', column: 'right', required: true, noPlaceholder: true,
        options: choices([...(p ? [] : [['ca', 'What the CA issues']]), ['digital_signature', 'Digital signature'], ['digital_signature,key_encipherment', 'Digital signature and key encipherment']]),
        value: p ? (p.keyUsages.includes('key_encipherment') ? 'digital_signature,key_encipherment' : 'digital_signature') : 'ca' }]),
      { name: est ? 'estKeyTypes' : 'keyTypes', label: 'Device keys', ...(publicCA && { section: 'Certificate' }), type: 'choices', column: 'right', options: deviceKeys, value: p?.keyTypes || deviceKeys.map((k) => k.value), required: true,
        hint: est ? undefined : 'SCEP replies are encrypted to the device key, so only RSA keys work.' },
      !publicCA && number('validityDays', 'Validity (days)', { max: 1825, required: !!p, hint: p ? undefined : 'Empty uses the validity of the CA.' }),
      number('maxPerHour', 'Certificates per hour', { max: 10000, value: p?.maxPerHour || 60, required: true }),
      { name: 'allowRenewal', label: 'Allow renewal with the existing certificate', section: 'Renewal', type: 'checkbox', column: 'right', value: p ? p.allowRenewal : true,
        hint: est ? 'The device signs in with its current certificate and needs no new secret.' : 'The device signs the request with its current certificate and needs no new challenge. With Intune, each renewal brings one.' },
      number('renewalDays', 'Renewal window (days before expiry)', { max: publicCA ? 90 : 1825, half: false, required: !!p, showWhen: (v) => v.allowRenewal !== false,
        hint: p ? undefined : publicCA ? 'Empty uses 30 days.' : 'Empty uses the last fifth of the validity.' }),
      !est && { name: 'allowHttp', label: 'Accept plain HTTP', section: 'Connection', type: 'checkbox', column: 'right', value: !!p?.allowHttp,
        hint: 'For devices that cannot use HTTPS. Names become readable on the network, and the device must compare the CA fingerprint.' },
    ].filter(Boolean);
  }

  function profileBody(v, p, { caProfiles }) {
    const publicCA = isPublic(caProfiles.find((ca) => ca.id === (p ? p.caId : v.caId)));
    const est = isEST(p || v);
    const authorization = est ? 'one_time' : v.authorization;
    const subject = {};
    for (const line of v.subject || []) {
      const [field, ...value] = line.split('=');
      (subject[field.trim().toUpperCase()] ||= []).push(value.join('=').trim());
    }
    return {
      name: v.name, protocol: est ? 'est' : 'scep', caId: p ? p.caId : v.caId, authorization,
      names: { ...Object.fromEntries(NAMES.map(([key]) => [key, !publicCA || key === 'dns' ? v[key] || [] : []])), subject },
      ...(publicCA ? { dnsProfileIds: v.dnsProfileIds, keyUsages: [], extendedKeyUsages: ['server_auth'], validityDays: 0 }
        : { keyUsages: v.keyUsage === 'ca' ? [] : v.keyUsage.split(','), extendedKeyUsages: v.extendedKeyUsages, validityDays: v.validityDays || 0 }),
      ...(authorization === 'intune' && { intune: { tenantId: v.tenantId.trim(), clientId: v.clientId.trim() } }),
      keyTypes: est ? v.estKeyTypes : v.keyTypes,
      allowRenewal: !!v.allowRenewal, renewalDays: v.renewalDays || (p ? p.renewalDays : 0), maxPerHour: v.maxPerHour || 0, allowHttp: !est && !!v.allowHttp,
    };
  }

  views['settings-scep'] = {
    section: 'settings',
    title: 'SCEP and EST',
    load: () => api.isSample() ? { profiles: [], caProfiles: [] }
      : Promise.all([load('scepProfiles'), load('caProfiles')]).then(([{ profiles }, { caProfiles }]) => ({ profiles, caProfiles })),
    render({ profiles, caProfiles }) {
      const add = may('manage') && !api.isSample() ? linkButton('New profile', home + '/new', 'primary') : '';
      return html`${V.settingsTitle('scep', 'Issue certificates to printers, network devices and managed clients that request them through SCEP or EST.', add)}
        ${panel('Profiles', profiles.length ? table(['Profile', fit('Protocol'), 'Issuing CA', 'Authorization', fit('Status'), fit('Environment')],
          profiles.map((p) => [
            html`<a href="${profileHref(p.id)}"><strong>${p.name}</strong></a>${p.pending > 0 && html`<small>${plural(p.pending, 'request')} waiting</small>`}`,
            protocolName(p), caProfiles.find((ca) => ca.id === p.caId)?.name || p.caId, authorizationName(p),
            statusChip(p.status), environment(p.environment),
          ]), 'SCEP and EST profiles') : may('manage')
            ? empty('No profiles', 'A profile has its own address and decides which devices get a certificate, for which names and from which CA.')
            : empty('No profiles', 'A VERNIMP administrator creates the profiles. Ask one for the address your device should use.'), { count: profiles.length })}`;
    },
  };

  views['settings-scep-new'] = {
    base: home,
    title: 'New SCEP or EST profile',
    description: 'Choose who can enroll, the names a device may request and the certificate it receives.',
    wide: true,
    load: () => Promise.all([load('caProfiles'), load('dnsProfiles'), load('scepProfiles')]).then(([{ caProfiles }, { dnsProfiles }, { estAvailable }]) => ({ caProfiles, dnsProfiles, estAvailable })),
    destination: (profile) => profileHref(profile.id),
    unavailable: ({ caProfiles, dnsProfiles }) => !issuingChoices(caProfiles, dnsProfiles).length && html`<p>Create and activate a VERNIMP issuing CA first, or add an ACME CA and a DNS provider.</p>
      <p>${linkButton('Certificate authorities', '#settings/ca')}</p>`,
    bind(_root, data, _route, { host, labelledBy, onSaved, onCancel }) {
      V.forms.mount(host, {
        id: 'scep-profile', labelledBy, submit: 'Create profile', onCancel, columns: true,
        fields: (values) => profileFields(null, data, values), redrawOn: ['caId', 'protocol'],
        onSubmit: (v, { keyFor }) => { const body = profileBody(v, null, data); return api.call('createSCEPProfile', { body, idempotencyKey: keyFor(body) }); },
        async onSuccess(result) {
          const secret = take(result);
          await onSaved(result);
          if (secret) showChallenge(secret, `Enter it on every device that enrolls through ${result.name}.`);
        },
      });
    },
  };

  views['settings-scep-profile'] = {
    section: 'settings',
    parent: ['settings/scep', 'SCEP and EST'],
    title: (d) => d.profile.name,
    async load({ id }) {
      const [profile, { caProfiles }, { requests }, { dnsProfiles }] = await Promise.all([load('scepProfile', id), load('caProfiles'), load('scepRequests', id), load('dnsProfiles')]);
      const { challenges } = profile.authorization === 'one_time' && may('manage') ? await load('scepChallenges', id) : { challenges: [] };
      return { profile, caProfiles, dnsProfiles, ca: caProfiles.find((ca) => ca.id === profile.caId), requests, challenges };
    },
    render({ profile: p, ca, dnsProfiles = [], requests, challenges }) {
      const admin = may('manage');
      const issued = requests.some((r) => r.certificateId);
      const actions = admin && html`${button('Edit…', { action: 'edit-scep-profile' })}
        ${button(p.enabled ? 'Turn off…' : 'Turn on', { action: p.enabled ? 'stop-scep-profile' : 'start-scep-profile' })}
        ${!issued && button('Delete…', { action: 'delete-scep-profile' })}`;
      return html`${title(p.name, `${protocolName(p)}, ${authorizationName(p).toLowerCase().replace('intune', 'Intune').replace('microsoft', 'Microsoft')}`, html`${environment(p.environment)}${statusChip(p.status)}${actions}`)}
        ${attention(p, ca, admin)}
        ${connection(p, ca)}
        ${admin && p.authorization === 'static' && panel('Shared challenge', html`<p>${p.challengeSet
          ? 'A challenge is stored encrypted and cannot be shown again. Replacing it stops new devices that still use the old one. Renewals continue.'
          : 'No challenge is set. New devices cannot enroll.'}</p>
          ${button(p.challengeSet ? 'Replace challenge…' : 'Create challenge', { action: 'rotate-scep-challenge' })}`)}
        ${admin && p.authorization === 'one_time' && challengePanel(p, challenges)}
        ${p.authorization === 'intune' && intunePanel(p, ca, admin)}
        ${history(p, ca, requests, admin)}
        ${policy(p, ca, dnsProfiles)}
        ${p.environment === 'production' && p.grantId && panel('Production grant', html`<dl class="facts">
          <div><dt>State</dt><dd>${p.grantState === 'active' ? chip('success', 'Active') : chip('warning', p.grantState === 'expired' ? 'Expired' : 'Ended')}</dd></div>
          <div><dt>Ends</dt><dd>${dateTime(p.grantExpiresAt)}</dd></div></dl>
          <div class="actions">${admin && p.grantState === 'active' && html`${button('Extend…', { action: 'grant-scep-profile' })} ${button('End grant…', { action: 'revoke-scep-grant' })}`}
            <a href="#approvals">Approvals</a></div>`)}`;
    },
  };

  function attention(p, ca, admin) {
    const notice = (text, action) => html`<div class="notice" role="status"><p>${text}</p>${admin && action && html`<div class="actions">${action}</div>`}</div>`;
    if (p.status === 'grant_needed') return notice(p.grantId
      ? 'The production grant has ended. Devices receive no certificates, and renewals are refused, until you approve a new one.'
      : 'This profile issues production certificates. Devices can enroll after you approve it for up to 90 days.',
    button('Approve enrollment…', { action: 'grant-scep-profile', tone: 'primary' }));
    if (p.status === 'credential_needed') return notice('The certificate for the app registration has expired or is missing. VERNIMP cannot ask Intune, and devices receive no certificates.',
      button('Create certificate…', { action: 'replace-scep-intune-certificate', tone: 'primary' }));
    if (p.status === 'listener_needed') return notice(`This server does not accept EST connections, so devices cannot enroll or renew. ${V.ui.inTenant() ? 'Ask the server administrator to turn on the EST listener.'
      : 'Set est_listen in the configuration file of the server, check the server address and restart the server.'}`);
    if (p.status === 'unavailable') return notice('The registration certificate of this profile has expired or is missing. VERNIMP renews it while the issuing CA is active.',
      linkButton('Open issuing CA', caHref(ca, p.caId)));
    if (p.status === 'disabled') return notice('This profile is off. Its address answers like one that does not exist. Issued certificates stay valid.');
    return '';
  }

  function connection(p, ca) {
    if (!p.url && isEST(p)) return panel('Connection', html`<p>The enrollment address appears here when the server accepts EST connections.</p>`);
    if (!p.url) return panel('Connection', html`<p>${may('manage') && V.ui.settingOpen('address') ? html`Set the <a href="#settings/address">server address</a>` : `Ask ${V.ui.inTenant() ? 'the server administrator' : 'an administrator'} to set the server address`} to get the enrollment address of this profile.</p>`);
    return panel('Connection', html`<dl class="facts">
        <div><dt>${protocolName(p)} URL</dt><dd><code class="break">${p.url}</code> ${copyButton(protocolName(p) + ' URL', p.url)}</dd></div>
        ${p.httpUrl && html`<div><dt>Plain HTTP URL</dt><dd><code class="break">${p.httpUrl}</code> ${copyButton('Plain HTTP URL', p.httpUrl)}
          <small>Only for devices that cannot use HTTPS. Compare the fingerprint on the device.</small></dd></div>`}
        ${p.caFingerprint && html`<div><dt>${isPublic(ca) ? 'Registration certificate' : 'CA'} fingerprint (SHA-256)</dt><dd><code class="break">${p.caFingerprint}</code> ${copyButton('CA fingerprint', p.caFingerprint)}</dd></div>`}
      </dl>
      ${isEST(p) ? estInstructions(p, ca) : html`${isPublic(ca) && html`<p>Devices get the registration certificate of VERNIMP as the CA certificate, because a public CA has none for SCEP. VERNIMP renews it every year. A device that stored it then has to fetch it again.</p>`}
      ${p.authorization !== 'intune' && instructions(p, ca)}`}`);
  }
  const copyButton = (label, value) => button(html`Copy<span class="visually-hidden"> ${label}</span>`, { action: 'copy-scep-value', data: { value, label } });

  const STEP_CHALLENGE = {
    static: 'Enter the shared challenge as the challenge password.',
    one_time: 'Create a one-time challenge for the names of this device and enter it as the challenge password.',
    manual: 'Leave the challenge password empty. After the device sends its request, approve it under Enrollments. Devices ask again by themselves.',
  };
  function instructions(p, ca) {
    return html`<details class="destination"><summary>Set up a printer or network device</summary>
      <ol>
        <li>Set the clock of the device, or its time server. A wrong clock makes the request invalid.</li>
        <li>Open the certificate or security settings of the device and choose SCEP. Enter the SCEP URL. If the device asks for a CA name or identifier, leave it empty.</li>
        <li>Let the device fetch the CA certificate and compare its fingerprint with the one above.</li>
        <li>Choose one of these keys: ${labels(keyChoices, p.keyTypes)}. If the device offers a choice, use AES and SHA-256.</li>
        <li>Enter the name of the device. This profile allows ${allowedText(p.names)}.</li>
        <li>${STEP_CHALLENGE[p.authorization]}</li>
        <li>Start the enrollment. The result appears under Enrollments.${isPublic(ca) && ' The public CA needs a few minutes. The device asks again by itself until the certificate is ready.'}</li>
      </ol>
      ${ca && !isPublic(ca) && html`<p>Services that check these certificates need the <a href="#settings/ca/vernimp/${p.caId}">CA certificate of ${ca.name}</a>.</p>`}</details>`;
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
    return {
      helper: `EST=${p.url}\n\n${EST_HELPER}`,
      ca: 'est cacerts ca.crt && openssl x509 -in ca.crt -noout -fingerprint -sha256',
      request: `openssl req -new -newkey ${newKey} -noenc -keyout device.key -subj "/CN=${name}" -addext "subjectAltName=DNS:${name}" -outform DER -out device.csr\nopenssl base64 -in device.csr -out device.b64`,
      enroll: `read -rsp 'Enrollment secret: ' secret && echo && est simpleenroll device.crt --data @device.b64; unset secret`,
      renew: 'est simplereenroll device-new.crt --cert device.crt --key device.key --data @device.b64',
    };
  }
  function estInstructions(p, ca) {
    const run = estCommands(p);
    const command = (label, text) => html`<div class="host-command"><pre class="update-command">${text}</pre>${copyButton(label, text)}</div>`;
    return html`<details class="destination"><summary>Set up a device with an EST client</summary>
      <ol>
        <li>Set the clock of the device, or its time server.</li>
        <li>Let the device trust the certificate of this address. EST sends the secret over this connection.</li>
        <li>Enter the EST URL. If the device asks for a host, a port and a label, take them from the URL. The label is <code class="break">${p.id}</code>.</li>
        <li>Choose one of these keys: ${labels(keyChoices, p.keyTypes)}.</li>
        <li>Enter the name of the device. This profile allows ${allowedText(p.names)}.</li>
        <li>Create an enrollment secret and enter it as the password. The user name can be anything.</li>
        <li>Start the enrollment. The result appears under Enrollments.${isPublic(ca) && ' The public CA needs a few minutes. The device has to repeat the request until the certificate is ready.'}</li>
      </ol></details>
    <details class="destination"><summary>Enroll with openssl and curl</summary>
      <p>Replace the example name with the name of the device. The private key stays on the device. curl must trust the certificate of this address. If it does not, set <code>CURL_CA_BUNDLE</code> to a file with the CA certificate of the server.</p>
      <ol>
        <li>Open bash in an empty folder and paste this. It defines the command <code>est</code>, which sends a request, waits while the certificate is being issued and shows the reason if the request is refused. ${command('Commands to prepare the shell', run.helper)}</li>
        <li>Fetch the CA certificates${p.caFingerprint && ' and compare the fingerprint with the one above'}.${isPublic(ca) && ' They are available after the first certificate of this CA.'} ${command('Commands for the CA certificates', run.ca)}</li>
        <li>Create a key and a request. ${command('Commands for the request', run.request)}</li>
        <li>Send the request and enter the enrollment secret when asked. ${isPublic(ca) && 'The public CA needs a few minutes. The command waits for it. '}${command('Commands for the enrollment', run.enroll)}</li>
        ${p.allowRenewal && html`<li>To renew, repeat this command from ${plural(p.renewalDays, 'day')} before expiry. A request with a new key also works. ${command('Commands for the renewal', run.renew)}</li>`}
      </ol></details>`;
  }

  // The steps follow Microsoft's guides for the app registration and for the certificate profiles.
  function intunePanel(p, ca, admin) {
    const c = p.intuneCertificate;
    return panel('Microsoft Intune', html`<dl class="facts">
        <div><dt>Directory (tenant) ID</dt><dd><code class="break">${p.intune.tenantId}</code></dd></div>
        <div><dt>Application (client) ID</dt><dd><code class="break">${p.intune.clientId}</code></dd></div>
        ${c && html`<div><dt>Certificate for the app</dt><dd>Expires ${dateTime(c.expiresAt)}<small class="break">SHA-256 ${c.sha256}</small></dd></div>`}
      </dl>
      ${c?.replacing && html`<p class="notice" role="status">Upload the new certificate to the app registration. VERNIMP uses the previous one until Entra ID accepts the new one.</p>`}
      ${admin && html`<div class="actions">${c && html`${button('Download certificate', { action: 'download-scep-intune-certificate' })} ${button('Check connection', { action: 'check-scep-intune' })}`}
        ${p.status !== 'credential_needed' && button('Create new certificate…', { action: 'replace-scep-intune-certificate' })}</div>
      <details class="destination"><summary>Set up the app registration in Entra ID</summary>
        <ol>
          <li>In the <strong>Microsoft Entra admin center</strong>, open the app registration with the client ID above.</li>
          <li>Under <strong>Certificates &amp; secrets › Certificates</strong>, upload the certificate from this page. The private key stays in VERNIMP.</li>
          <li>Under <strong>API permissions</strong>, add two <strong>application permissions</strong>: <code>scep_challenge_provider</code> of <strong>Intune</strong> and <code>Application.Read.All</code> of <strong>Microsoft Graph</strong>.</li>
          <li>Choose <strong>Grant admin consent</strong>. Then choose <strong>Check connection</strong> here.</li>
        </ol></details>`}
      ${intuneProfiles(p, ca)}`);
  }

  // Intune renews when this percentage of the lifetime is left. It must lie inside the renewal window.
  const renewalShare = (p) => Math.min(99, Math.floor(100 * p.renewalDays / p.validityDays));
  function intuneProfiles(p, ca) {
    const publicCA = isPublic(ca);
    return html`<details class="destination"><summary>Set up the certificate profiles in Intune</summary>
      <ol>
        <li>In the <strong>Microsoft Intune admin center</strong>, create a <strong>Trusted certificate</strong> profile for each platform with the root certificate of <a href="${caHref(ca, p.caId)}">${ca?.name || 'the issuing CA'}</a>. Add another one for each CA between the root and the device certificate.</li>
        <li>Create a <strong>SCEP certificate</strong> profile for each platform and assign it to the same groups as the trusted certificate profiles.</li>
        <li>Choose a subject and alternative names that this profile allows: ${allowedText(p.names)}.</li>
        <li>Set <strong>Key usage</strong> to ${p.keyUsages.includes('key_encipherment') ? 'Digital signature and Key encipherment' : 'Digital signature'}, <strong>Key size</strong> to ${p.keyTypes.map((k) => k.slice(4)).join(' or ')} and <strong>Extended key usage</strong> to ${labels(usageChoices, p.extendedKeyUsages)}. Use SHA-2.</li>
        <li>Under <strong>Root certificate</strong>, choose the trusted certificate profile with the root certificate.</li>
        ${p.allowRenewal && !publicCA && renewalShare(p) > 0 && html`<li>Set <strong>Renewal threshold</strong> to at most ${renewalShare(p)} %. This profile renews from ${plural(p.renewalDays, 'day')} before expiry.</li>`}
        <li>Enter the SCEP URL above under <strong>SCEP Server URLs</strong>. Android requires HTTPS, and the devices must trust the certificate of this address.</li>
      </ol>
      <p>Every request appears under Enrollments. The device receives its certificate after Intune has the report about it.</p></details>`;
  }

  const allowedList = (names) => [...NAMES.map(([key, label]) => [label, names[key]]), ['Other subject fields', subjectLines(names.subject)]].filter(([, values]) => values?.length);
  const allowedText = (names) => allowedList(names).filter(([label]) => label !== 'Other subject fields').flatMap(([, values]) => values).slice(0, 4).join(', ')
    + (allowedList(names).flatMap(([, values]) => values).length > 4 ? ' and more' : '');

  function policy(p, ca, dnsProfiles) {
    const publicCA = isPublic(ca);
    return panel('Policy', html`<dl class="facts">
      <div><dt>Protocol</dt><dd>${protocolName(p)}</dd></div>
      <div><dt>Issuing CA</dt><dd><a href="${caHref(ca, p.caId)}">${ca?.name || p.caId}</a>${publicCA && html`<small>Public or external CA through ACME</small>`}</dd></div>
      ${publicCA && html`<div><dt>DNS providers</dt><dd>${p.dnsProfileIds.map((id) => dnsProfiles.find((d) => d.id === id)?.name || id).join(', ')}</dd></div>`}
      ${allowedList(p.names).map(([label, values]) => html`<div><dt>${label}</dt><dd class="break">${values.join(', ')}</dd></div>`)}
      <div><dt>Certificate use</dt><dd>${labels(usageChoices, p.extendedKeyUsages)}${p.keyUsages.includes('key_encipherment') && html`<small>With key encipherment</small>`}</dd></div>
      <div><dt>Device keys</dt><dd>${labels(keyChoices, p.keyTypes)}</dd></div>
      <div><dt>Validity</dt><dd>${publicCA ? 'Set by the CA' : plural(p.validityDays, 'day')}</dd></div>
      <div><dt>Renewal</dt><dd>${p.allowRenewal ? `With the existing certificate${p.authorization === 'intune' ? ' and a new Intune challenge' : ''}, from ${plural(p.renewalDays, 'day')} before expiry` : 'Off. Devices enroll again.'}</dd></div>
      <div><dt>Limit</dt><dd>${plural(p.maxPerHour, 'certificate')} per hour</dd></div>
      ${!isEST(p) && html`<div><dt>Plain HTTP</dt><dd>${p.allowHttp ? 'Accepted' : 'Refused'}</dd></div>`}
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

  const requested = (r) => r.names?.length ? r.names.join(', ') : r.state === 'deleted' ? 'Name deleted with the certificate' : 'Name not readable';
  function history(p, ca, requests, admin) {
    return panel('Enrollments', requests.length ? table(['Requested names', fit('Outcome'), 'Cause', fit('Received'), ''], requests.map((r) => [
      html`<strong class="break">${r.certificateId ? html`<a href="#certificates/${r.certificateId}">${requested(r)}</a>` : requested(r)}</strong>
        <small>${r.renewal ? 'Renewal' : 'New enrollment'}${r.keyType && ' · ' + labels(keyChoices, [r.keyType])}</small>`,
      html`${requestStatus(r)}${r.state === 'issued' && r.notAfter && html`<small>Expires ${dateTime(r.notAfter)}</small>`}`,
      html`${r.message || (r.state === 'issuing' ? 'The order is running. Open the certificate for its steps.' : '–')}${r.decidedBy && html`<small>${r.state === 'denied' ? 'Denied' : 'Approved'} by ${r.decidedBy}</small>`}`,
      dateTime(r.createdAt),
      admin && html`<div class="row-actions">${r.state === 'pending' && html`${button('Approve…', { action: 'approve-scep-request', data: { id: r.id } })} ${button('Deny…', { action: 'deny-scep-request', data: { id: r.id } })}`}
        ${r.state === 'issued' && !r.revoked && (isPublic(ca) ? linkButton('Open to revoke', '#certificates/' + r.certificateId) : button('Revoke…', { action: 'revoke-scep-certificate', data: { id: r.id } }))}</div>`,
    ]), 'Enrollments through this profile') : empty('No enrollments yet', p.status === 'active'
      ? 'Set up a device with the address above. Every request appears here with its outcome.' : 'Requests appear here once the profile is active.'), { count: requests.length });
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
        if (confirm.isConnected) closeModal();
        if (done) await done(result);
        else await V.app.reload();
      } catch (error) {
        if (confirm.isConnected) $('#scep-decision-error', root).textContent = V.forms.explain(error);
      } finally { confirm.disabled = false; }
    };
  }

  const update = (p, changes) => {
    const { name, protocol, caId, dnsProfileIds, authorization, names, keyTypes, keyUsages, extendedKeyUsages, validityDays, allowRenewal, renewalDays, maxPerHour, allowHttp, enabled, intune } = p;
    return api.call('updateSCEPProfile', { params: { id: p.id },
      body: { name, protocol, caId, dnsProfileIds, authorization, names, keyTypes, keyUsages, extendedKeyUsages, validityDays, allowRenewal, renewalDays, maxPerHour, allowHttp, enabled, ...(intune && { intune }), ...changes } });
  };

  V.actions.register('edit-scep-profile', (el) => {
    const data = V.current.data;
    const { profile: p } = data;
    const granted = p.grantState === 'active';
    const root = V.ui.openEditor('Edit ' + p.name, { wide: true, invoker: el,
      description: granted ? 'Any change other than the name ends the production grant. Approve the profile again afterwards.'
        : 'Changes apply to the next request. Issued certificates stay as they are.' });
    const host = $('#form-host', root);
    if (host.querySelector('form')) return V.ui.focusEditor(root);
    V.forms.mount(host, {
      id: 'scep-profile-edit', labelledBy: 'modal-title', submit: 'Save profile', columns: true,
      fields: profileFields(p, data),
      onCancel: () => V.ui.requestModalClose(),
      onSubmit: (v) => update(p, profileBody(v, p, data)),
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
  });

  V.actions.register('stop-scep-profile', () => {
    const { profile: p } = V.current.data;
    decide('Turn off ' + p.name, html`<p>Devices can no longer enroll or renew through this profile. Certificates already issued stay valid.</p>`,
      'Turn off', () => update(p, { enabled: false }));
  });
  V.actions.register('start-scep-profile', async () => {
    const { profile: p } = V.current.data;
    try { await update(p, { enabled: true }); toast('Profile turned on.', { tone: 'success' }); } catch (error) { toast(V.forms.explain(error)); }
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

  V.actions.register('download-scep-intune-certificate', () => {
    const link = document.createElement('a');
    link.download = 'vernimp-intune.cer';
    link.href = URL.createObjectURL(new Blob([V.current.data.profile.intuneCertificate.pem], { type: 'application/x-pem-file' }));
    try { link.click(); } finally { setTimeout(() => URL.revokeObjectURL(link.href), 1000); }
  });
  V.actions.register('check-scep-intune', async (el) => {
    const page = V.current;
    const token = page.token;
    el.disabled = true;
    try {
      const { ok, message } = await api.call('checkSCEPIntune', { params: { id: page.data.profile.id }, body: {} });
      if (page.token !== token) return;
      const root = openModal(html`<h2 id="modal-title">${ok ? 'VERNIMP can sign in' : 'The connection does not work yet'}</h2><p>${message}</p>
        <div class="dialog-footer"><button type="button" class="primary" id="close-scep-check">Done</button></div>`);
      $('#close-scep-check', root).onclick = () => { closeModal(); void V.app.reload(); };
      $('#close-scep-check', root).focus();
    } catch (error) { toast(V.forms.explain(error)); } finally { el.disabled = false; }
  });
  V.actions.register('replace-scep-intune-certificate', () => {
    const { profile: p } = V.current.data;
    const working = p.intuneCertificate && p.status !== 'credential_needed';
    decide('Create a new certificate', html`<p>VERNIMP creates a new key and certificate for the app registration. Download the certificate and upload it in Entra ID afterwards.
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
      : `${ca?.name || 'The CA'} issues the certificate now, and the device collects it when it asks again.`}</p>`,
      'Approve request', () => api.call('approveSCEPRequest', { params: { id: p.id, request: r.id }, body: {} }), { danger: false });
  });
  V.actions.register('deny-scep-request', (el) => {
    const { profile: p } = V.current.data;
    const r = request(el);
    if (r) decide('Deny this request', html`${identity(r)}<p>The device gets a refusal and has to send a new request.</p>`,
      'Deny request', () => api.call('denySCEPRequest', { params: { id: p.id, request: r.id }, body: {} }));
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

  V.actions.register('grant-scep-profile', () => {
    const { profile: p, ca } = V.current.data;
    const root = openModal(html`<h2 id="modal-title">Approve enrollment for ${p.name}</h2>
      <p>While the grant is active, every request that meets the policy of this profile receives a production certificate.</p><div id="scep-grant-form"></div>`);
    const host = $('#scep-grant-form', root);
    V.forms.mount(host, {
      id: 'scep-grant', labelledBy: 'modal-title', submit: 'Continue to approval', onCancel: closeModal,
      fields: [{ name: 'grantDays', label: 'Days', type: 'number', required: true, min: 1, max: 90, value: 90, hint: 'At most 90 days. VERNIMP raises an alert before the grant ends.' }],
      onSubmit(body) {
        closeModal();
        const ref = { type: 'scep_profile', id: p.id };
        return V.approvals.perform({
          question: { action: 'scep_grant_create', scepProfileId: p.id },
          subjects: [{ ...ref, name: p.name, environment: p.environment }, { type: 'ca_profile', id: p.caId, name: ca?.name || p.caId, environment: p.environment }],
          confirmObject: ref, hasKey: false,
          heading: 'Approve enrollment for ' + p.name,
          body: html`<p>Devices can enroll and renew for ${plural(body.grantDays, 'day')}. You can end the grant here or in Approvals.</p>`,
          confirm: 'Approve enrollment',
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
