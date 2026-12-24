// Settings, Sign-in: signing in to the console with Microsoft work accounts. The steps are the ones of the
// RUNBOOK in their order: name the app registration, give it a certificate, test with an administrator,
// switch it on. The private key of the certificate never leaves the server; only the public part is
// downloaded. Every change that decides who can get in is confirmed by the person making it.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, put, chip, panel, may, roleReason, button, toast, when, date, $ } = ui;

  // Both Microsoft protocols sign in at Entra, so the button keeps the Microsoft mark; only its words
  // can be chosen, so people recognise the name their organisation uses for the account.
  const DEFAULT_BUTTON = 'Sign in with Microsoft';
  const buttonText = (options) => String(options?.loginLabel || '').trim() || DEFAULT_BUTTON;
  const microsoftLabel = (options) => html`<svg class="microsoft-mark" viewBox="0 0 21 21" aria-hidden="true">
    <path fill="#f25022" d="M0 0h10v10H0z"/><path fill="#7fba00" d="M11 0h10v10H11z"/>
    <path fill="#00a4ef" d="M0 11h10v10H0z"/><path fill="#ffb900" d="M11 11h10v10H11z"/>
  </svg>${buttonText(options)}`;

  // Whose directory gets the password. A tenant's administrators choose the server behind their code, and anybody
  // can send a link with one, so the form says it before a password is typed.
  V.signInDirectory = (code, tenant) => !code
    ? html`<p class="hint">Without a code, your password goes to the directory of this installation.</p>`
    : tenant
      ? html`<p class="notice">Your password goes to the directory of the tenant <strong class="break">${tenant}</strong>, not to the one of this installation. Continue only if you belong to this tenant.</p>`
      : html`<p class="notice">Nobody can sign in with this directory code at the moment. Do not enter your password. Ask your administrator for the right code.</p>`;

  V.signInPage = ({ options, expired, message, username, source, wait, offerBootstrap, loading = false, requestFor = '', code = '' }) => {
    const { taglineFirst, taglineSecond } = $('#gate').dataset;
    const directory = !!options?.directory;
    const ldap = !!options?.ldap;
    // With tenants the form always offers LDAP and asks which directory. It opens with LDAP only for people who
    // came with a code or used LDAP here before.
    const asksCode = ldap && !!options.directoryCode;
    const passwordSource = ldap && (asksCode ? source === 'ldap' : source !== 'local') ? 'ldap' : 'local';
    const behindButton = directory && (!ldap || asksCode);
    const breakGlass = options?.localSignIn === 'break_glass_only';
    const formOpen = !behindButton || passwordSource === 'ldap' || options.unreachable || (expired && source === 'local') || !!message || !!wait;
    const resume = expired || !!message || !!wait;
    return html`<section class="login-panel" id="sign-in" role="main" aria-label="Console sign-in">
      <h1>${taglineFirst}<br />${taglineSecond}</h1>
      ${expired && html`<h2>Your session ended</h2>
        <p>Sign in again to carry on. Whatever you typed on the page is still there and nothing was sent.</p>`}
      ${!expired && requestFor && html`<p class="login-context" id="sign-in-context">Sign in to set up a certificate for <strong class="break">${requestFor}</strong>. You return to this computer after signing in.</p>`}
      ${loading ? html`<p class="muted" role="status">Loading…</p>` : html`
        ${options?.problem && html`<p class="notice" id="sign-in-problem" role="alert">${options.problem.message}</p>`}
        ${directory && options.unreachable && options.problem?.code !== 'provider_unreachable' && html`<p class="notice" id="sign-in-unreachable">This server cannot reach Microsoft at the moment. A local administrator can still sign in below.</p>`}
        ${directory && (expired
          ? html`<button type="button" class="microsoft-login" id="sign-in-microsoft" ${!formOpen && 'autofocus'}>${microsoftLabel(options)}</button>`
          : html`<a class="button microsoft-login" id="sign-in-microsoft" href="${options.startUrl}">${microsoftLabel(options)}</a>`)}
        ${directory && html`<p class="muted" id="sign-in-wait" role="status"></p>`}
        ${behindButton && html`<button type="button" class="login-recovery" data-action="show-local-sign-in"
          aria-controls="sign-in-form" aria-expanded="${String(formOpen)}">${breakGlass && !ldap ? 'Local administrator sign-in' : 'Sign in with a name and password'}</button>`}
        <form id="sign-in-form" class="${directory && !behindButton ? 'login-provider-form' : ''}" ${!formOpen && html`hidden`} novalidate>
          ${ldap && html`<div class="field"><label for="signin-source">Account type</label>
            <select id="signin-source" name="source"><option value="ldap" ${passwordSource === 'ldap' && html`selected`}>LDAP directory</option>
              <option value="local" ${passwordSource === 'local' && html`selected`}>${breakGlass ? 'Local administrator' : 'Local account'}</option></select></div>`}
          ${asksCode && html`<div class="field" id="signin-directory-field"${passwordSource !== 'ldap' && html` hidden`}><label for="signin-directory">Directory code</label>
            <input id="signin-directory" name="directory" autocomplete="off" spellcheck="false" autocapitalize="off" maxlength="64" value="${code}" aria-describedby="signin-directory-hint" />
            <p class="hint" id="signin-directory-hint">You get this code from your administrator. Leave it empty if you have none.</p>
            <div id="signin-directory-owner" role="status">${V.signInDirectory(code, options.directoryTenant)}</div></div>`}
          ${directory && !ldap && breakGlass && html`<p class="hint">Only local administrators can sign in with a name and password here: the way in when Microsoft cannot be used.</p>`}
          ${message && html`<p id="sign-in-status" role="status">${message}</p>`}
          <div class="field"><label for="signin-username">User name</label>
            <input id="signin-username" name="username" autocomplete="username" required spellcheck="false" autocapitalize="off" value="${username}" ${resume && formOpen && !username && 'autofocus'} /></div>
          <div class="field"><label for="signin-password">Password</label>
            <input id="signin-password" name="password" type="password" autocomplete="current-password" required ${resume && formOpen && username && 'autofocus'} /></div>
          <p id="sign-in-error" class="error-text" role="alert"></p>
          <button class="${directory ? '' : 'primary'}" type="submit" id="sign-in-submit">Sign in</button>
          ${offerBootstrap && html`<p class="gate-note">First start of this server? <a href="#" data-action="show-bootstrap">Set up the first administrator</a>.</p>`}
          <p class="gate-note">Lost the administrator password? <a href="#" data-action="show-admin-recovery">Recover administrator access</a>.</p>
        </form>`}
      <p class="login-support">Issue, deliver, verify and renew certificates.</p>
      <p class="gate-note"><a href="../legal/" target="_blank" rel="noopener">License and source</a></p>
    </section>`;
  };

  const LOCAL_WORDS = { break_glass_only: 'Local administrators only', all: 'Every local user' };
  const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const guid = (v) => (GUID.test(v.trim()) ? '' : 'A GUID, as the app registration shows it: 8-4-4-4-12 characters.');
  const originOf = (address) => {
    try {
      return new URL(address).origin;
    } catch {
      return '';
    }
  };

  // ---- the protocol: one Microsoft protocol at a time ----------------------------------------------
  const PROTOCOLS = {
    oidc: { name: 'OpenID Connect', title: 'Microsoft Entra ID with OpenID Connect',
      about: 'Use an app registration and a certificate created by VERNIMP.' },
    saml: { name: 'SAML 2.0', title: 'Microsoft Entra ID with SAML 2.0',
      about: 'Use an enterprise application and its public signing certificate.' },
  };
  const protocolOf = (c) => (c?.protocol === 'saml' ? 'saml' : 'oidc');
  const PEM = /^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END CERTIFICATE-----$/;
  /** The SAML identifier VERNIMP suggests: the origin of an HTTPS reply URL, never its path or query. */
  const entityIdFor = (redirectUri) => {
    try {
      const url = new URL(redirectUri);
      return url.protocol === 'https:' ? url.origin : '';
    } catch {
      return '';
    }
  };
  const labelProblem = (v) => {
    const length = Array.from(v.trim()).length;
    return length > 48 ? `Use at most 48 characters. This label has ${length}.` : '';
  };
  const entityProblem = (v) => /\s/.test(v) ? 'Enter the identifier without spaces, as Entra shows it.'
    : !/^https:\/\/[^/?#]+/i.test(v) ? 'Enter an HTTPS URL, for example the console address https://console.example.net.'
    : /[?#]/.test(v) ? 'Leave out the query and fragment: Entra matches the identifier exactly.'
    : v.length > 512 ? 'Use at most 512 characters.' : '';
  const certificateProblem = (v) => v.trim().length > 16384 ? 'Choose one public certificate of at most 16 KiB.'
    : PEM.test(v.trim()) ? '' : 'Paste one Certificate (Base64) from SAML Certificates in the enterprise application. It starts with -----BEGIN CERTIFICATE-----.';

  /** The fields of one protocol, filled from the saved settings or from what was typed before a switch. */
  function protocolFields(protocol, c, draft = {}) {
    const saml = protocol === 'saml';
    const roleSources = c.roleSources || { appRoles: true, groupMapping: false, groups: [] };
    const pick = (name, saved) => (draft[name] !== undefined ? draft[name] : saved);
    const offRule = !c.tenantId ? '' : saml
      ? 'Changing the tenant, identifier, certificate, role sources or active group assignments turns off Microsoft sign-in until you test and switch it on again.'
      : 'Changing the registration, enabled role sources or active group assignments turns off Microsoft sign-in until you test and switch it on again. You can rename or reorder groups without interrupting sign-in.';
    return [
      { name: 'tenantId', label: 'Directory (tenant) ID', type: 'text', required: true, value: pick('tenantId', c.tenantId), validate: guid,
        hint: saml ? 'On the Overview page of Microsoft Entra ID. Only accounts of this tenant can sign in.' : undefined },
      ...(saml ? [
        { name: 'samlEntityId', label: 'Identifier (Entity ID)', type: 'text', required: true, live: true, validate: entityProblem,
          value: pick('samlEntityId', c.samlEntityId || entityIdFor(c.redirectUri)),
          hint: 'Enter the same value under Basic SAML Configuration in Entra. The console address is suggested.' },
        { name: 'samlSigningCertificate', label: 'Entra signing certificate (Base64)', type: 'textarea', mono: true, rows: 5, required: true, validate: certificateProblem,
          value: pick('samlSigningCertificate', typeof c.samlSigningCertificate === 'string' ? c.samlSigningCertificate : ''), hint: `Upload the .cer file or paste its contents. Public part only. ${offRule}` },
      ] : [
        { name: 'clientId', label: 'Application (client) ID', type: 'text', required: true, value: pick('clientId', c.clientId), validate: guid, hint: offRule },
      ]),
      { name: 'loginLabel', label: 'Sign-in button label', type: 'text', live: true, value: pick('loginLabel', c.loginLabel || ''), placeholder: DEFAULT_BUTTON, validate: labelProblem,
        hint: `Shown on the sign-in page, up to 48 characters. Leave empty for “${DEFAULT_BUTTON}”.` },
      { name: 'localSignIn', label: 'Who may still sign in with a name and password', type: 'select', required: true, noPlaceholder: true, value: pick('localSignIn', c.localSignIn),
        options: [{ value: 'break_glass_only', label: 'Local administrators only (recommended)' }, { value: 'all', label: 'Every local user' }] },
      { name: 'minutes', label: 'A Microsoft session ends after (minutes)', type: 'number', required: true, min: 5, max: 720, value: pick('minutes', c.directorySessionMinutes), hint: '5 to 720. Roles are read at sign-in, so this is how long a removed role can still be used.' },
      { name: 'appRoles', label: 'Use Microsoft app roles', type: 'checkbox', value: pick('appRoles', roleSources.appRoles) },
      { name: 'groupMapping', label: 'Use Microsoft group mappings', type: 'checkbox', value: pick('groupMapping', roleSources.groupMapping) },
      { ...groupField('entra', pick('groups', roleSources.groups)), showWhen: (v) => v.groupMapping },
      ...V.confirm.passwordFields(),
    ];
  }

  /** What is sent: the fields of the chosen protocol; the other protocol's saved values stay as they are. */
  function protocolChange(protocol, v, c) {
    const saml = protocol === 'saml';
    const roleSources = c.roleSources || { groups: [] };
    // The server retains inactive credentials. Send only the selected protocol's fields.
    const samlValues = saml ? { samlEntityId: v.samlEntityId, samlSigningCertificate: v.samlSigningCertificate.trim() } : {};
    return {
      protocol, tenantId: v.tenantId, clientId: saml ? '' : v.clientId,
      loginLabel: (v.loginLabel || '').trim(),
      ...samlValues,
      localSignIn: v.localSignIn, directorySessionMinutes: v.minutes,
      roleSources: { appRoles: v.appRoles, groupMapping: v.groupMapping, groups: v.groups ?? roleSources.groups },
    };
  }

  /** The steps in Entra for one protocol, in the order its pages show them. */
  const protocolSteps = (protocol) => protocol === 'saml'
    ? html`<ol class="spaced-list">
        <li>In Entra, add an <strong>Enterprise application</strong> (<strong>Create your own application</strong>, not from the gallery) and open <strong>Single sign-on</strong>, then <strong>SAML</strong>.</li>
        <li>Under <strong>Basic SAML Configuration</strong>, use the identifier below for <strong>Identifier (Entity ID)</strong>. For <strong>Reply URL</strong>, copy the console callback address above. Leave the other fields empty.</li>
        <li>Keep the default claims. VERNIMP reads <code>tenantid</code>, <code>objectidentifier</code>, <code>role</code> and <code>groups</code>, and the sign-in time from <code>AuthnInstant</code>. No <code>auth_time</code> claim is needed.</li>
        <li>Under <strong>SAML Certificates</strong>, download <strong>Certificate (Base64)</strong> and upload it below.</li>
        <li>Turn on <strong>Assignment required</strong>. For app roles, create <code>VERNIMP.Viewer</code>, <code>VERNIMP.Operator</code> and <code>VERNIMP.Admin</code> in the application’s registration and assign the test administrator to <code>VERNIMP.Admin</code>.</li>
        <li>For group mapping, add a group claim for <strong>Groups assigned to the application</strong> with <strong>Group ID</strong> as its source, assign the groups and enter their object IDs below.</li>
      </ol>`
    : html`<ol class="spaced-list">
        <li>Choose <strong>Single tenant</strong> and the <strong>Web</strong> platform. Register the exact redirect URI above. Leave the client secret empty.</li>
        <li>Sign-in requests only <code>openid</code> and <code>profile</code>. Grant consent if your directory requires it. No Microsoft Graph application permissions are needed for console sign-in.</li>
        <li>Add the optional <code>auth_time</code> claim to the ID token. VERNIMP requires it for the first test and later confirmations. Turn on <strong>Assignment required</strong> in the enterprise application.</li>
        <li>For app roles, create <code>VERNIMP.Viewer</code>, <code>VERNIMP.Operator</code> and <code>VERNIMP.Admin</code> for users and groups in the app registration. Assign the test administrator to <code>VERNIMP.Admin</code> in the enterprise application.</li>
        <li>For group mapping, assign the groups to the application, set <code>groupMembershipClaims</code> to <code>ApplicationGroup</code> and enter their object IDs below. Map the test administrator’s group to Administrator.</li>
      </ol>`;

  /** What a switch of protocol does, said before it is saved. */
  const switchNote = (chosen, c) => chosen && c.tenantId && chosen !== protocolOf(c)
    ? html`<p class="notice" id="signin-protocol-switch">Saving with ${PROTOCOLS[chosen].name} ${c.active ? 'switches Microsoft sign-in off' : 'clears the last test'} until a new test succeeds. Local administrators can still sign in.${protocolOf(c) === 'oidc' && (c.certificate || c.prepared) ? ' The OpenID Connect certificate is kept for a switch back.' : ''}</p>`
    : '';

  const protocolNotes = (chosen, c) => chosen
    ? html`${switchNote(chosen, c)}
      <details class="setup-editor" data-detail="signin-steps-${chosen}">
        <summary>How to configure ${PROTOCOLS[chosen].name} in Microsoft Entra</summary>
        ${protocolSteps(chosen)}
      </details>`
    : html`<p class="muted">Choose a protocol to see its steps in Entra and its settings.</p>`;

  /** A file chooser next to a PEM text area, for a certificate downloaded from somewhere else. */
  function pemUpload(textarea, label) {
    if (!textarea) return;
    const file = document.createElement('input');
    file.type = 'file';
    file.accept = '.pem,.crt,.cer';
    file.setAttribute('aria-label', label);
    textarea.after(file);
    file.onchange = async () => {
      const cert = file.files?.[0];
      if (!cert) return;
      try {
        if (cert.size > 32768) throw new Error();
        textarea.value = await cert.text();
        textarea.dispatchEvent(new Event('input', { bubbles: true }));
        textarea.dispatchEvent(new Event('change', { bubbles: true }));
      } catch {
        toast('Choose a readable PEM file of at most 32 KiB.');
      } finally {
        file.value = '';
      }
    };
  }

  V.signInProtocol = { buttonText, entityIdFor, protocolFields, protocolChange, protocolOf };

  /** A certificate and, in one row under it, what can be done with it. */
  const certificate = (c, href, name, more) => html`<dl class="definition">
      <div><dt>Thumbprint (SHA-1), as the registration lists it</dt><dd><code class="break">${c.thumbprint}</code></dd></div>
      <div><dt>SHA-256</dt><dd><code class="break">${c.sha256}</code></dd></div>
      <div><dt>Valid until</dt><dd>${c.notAfter ? html`${date(c.notAfter)}<small>${when(c.notAfter)}</small>` : 'Not reported'}</dd></div>
    </dl>
    <div class="actions">${!api.isSample() && html`<a class="button" href="${href}" download="${name}">Download the public certificate</a>`}${more}</div>`;

  /** What is wrong with the address Microsoft would send the browser back to, if anything is. */
  function addressNotes(c, embedded) {
    const edit = may('manage') && !api.isSample() && html` <a href="#settings/server/console">Open Server settings</a>.`;
    if (!c.redirectUri) return html`<p class="notice">Set the console address used for sign-in before registering a redirect URI.${edit}</p>`;
    const origin = originOf(c.redirectUri);
    if (api.isSample()) return '';
    return html`${!c.redirectUriHostAllowed && html`<p class="notice" id="signin-host-refused">The name in the redirect URI is not one the console answers to. Under Console access, add it to the allowed names, or choose a server address with a name that is.${edit}</p>`}
      ${c.redirectUriIsIpAddress && html`<p class="notice" id="signin-ip-address">The callback uses an IP address. To register a DNS name, first change the server address under Console access.${edit}</p>`}
      ${origin && origin !== location.origin && html`<div class="notice" id="signin-other-address"><strong>You opened ${location.origin}</strong>
        <p>To use this address for sign-in, confirm its DNS and TLS certificate, then under Settings → Server settings → Console access add the name to the allowed names and set the server address to <code>${location.origin}</code>.${!c.redirectUriIsIpAddress && c.redirectUriHostAllowed && edit}</p>
        <p>After applying the change, verify the redirect URI above matches <code class="break">${location.origin}${new URL(c.redirectUri).pathname}</code>. Register that exact Web redirect in Entra and test before activation. Keep the old redirect until the test succeeds.</p>
        ${c.redirectUriHostAllowed && html`<a href="${origin}/#settings/${embedded ? 'setup' : 'signin'}">Open the registered address for testing</a>`}</div>`}`;
  }

  const roleWords = { viewer: 'Viewer', operator: 'Operator', admin: 'Administrator', scoped: 'Team access only', requester: 'Requester' };
  const EVERYWHERE = 'platform';
  const groupField = (provider, value, targets) => ({
    name: 'groups', label: 'Directory group mappings', type: 'groupRoles', value,
    groupLabel: provider === 'ldap' ? 'Group distinguished name (DN)' : 'Group object ID',
    // The server does not evaluate the team access of LDAP groups in a tenant.
    withoutTeams: provider === 'ldap' && ui.inTenant(), targets,
    validate: (rows) => rows.some((r) => !r.group || !r.displayName) ? 'Enter a group identifier and a display name for each mapping.'
      : targets && rows.some((r) => !targets.some(([value]) => value === r.target)) ? 'Choose a tenant or the whole installation for each mapping.'
      : targets && rows.some((r) => r.target === EVERYWHERE && r.role !== 'admin') ? 'For the whole installation, choose the role Administrator.' : '',
  });
  const resultMarkup = (result, targets) => html`<dl class="definition">
    ${result.dn && html`<div><dt>Resolved account DN</dt><dd><code class="break">${result.dn}</code></dd></div>`}
    ${!targets && html`<div><dt>Role</dt><dd>${roleWords[result.role]}</dd></div>`}
    <div><dt>Matched groups</dt><dd>${result.matchedGroups?.length ? html`<ul>
      ${result.matchedGroups.map((row) => html`<li>${row.displayName} · ${roleWords[row.role]}${targets && html` · ${targets.find(([value]) => value === row.target)?.[1] || row.target}`} <small><code class="break">${row.group}</code></small></li>`)}
    </ul>` : 'None'}</dd></div>
  </dl>`;

  // The directory of the installation and, with tenants, the one of this tenant. They share the form and the steps.
  // `targets` are the places where a group can give a role; only the directory of the installation has a choice.
  const DIRECTORIES = {
    installation: {
      id: 'ldap', config: 'ldapConfig', change: {},
      calls: { save: 'saveLDAPConfig', test: 'testLDAPSignIn', on: 'activateLDAPSignIn', off: 'deactivateLDAPSignIn', remove: 'removeLDAPSignIn' },
      heading: () => ui.inTenant() ? 'Directory of the installation' : 'LDAP directory sign-in',
      about: () => ui.inTenant()
        ? 'One directory for all tenants. Each group gets a role in one tenant, or its people become platform administrators, who are administrators in every active tenant. They sign in without a directory code. The LDAP servers must not be in a network that is assigned to a tenant.'
        : 'Use verified LDAP over TLS with Active Directory, OpenLDAP or FreeIPA. Upload the directory’s trusted CA certificates before testing. Local recovery access remains available.',
      targets: (c) => ui.inTenant() ? [...(c.tenants || []).filter((t) => t.state !== 'deleted').map((t) => [t.id, t.name]), [EVERYWHERE, 'Whole installation']] : undefined,
      switchedOn: () => 'Operators in a mapped group can sign in with their directory password.',
      removed: () => ui.inTenant() ? 'Nobody can sign in to the LDAP accounts until the directory is set up again.' : 'LDAP accounts stay in the user list for the history, but nobody can sign in to them.',
    },
    tenant: {
      id: 'tenant-ldap', config: 'tenantLDAPConfig', change: { tenantDirectory: true },
      calls: { save: 'saveTenantLDAPConfig', test: 'testTenantLDAPSignIn', on: 'activateTenantLDAPSignIn', off: 'deactivateTenantLDAPSignIn', remove: 'removeTenantLDAPSignIn' },
      heading: () => 'Directory of this tenant',
      about: () => 'People of this tenant sign in with their own Active Directory, OpenLDAP or FreeIPA over TLS. Its groups give roles in this tenant only. A private server address must be in a network that a platform administrator assigned to this tenant for connections.',
      targets: () => undefined,
      switchedOn: () => 'People in a mapped group can sign in with their directory password. They need the directory code or the sign-in link.',
      removed: () => 'Nobody can sign in to its accounts again. If you set up a directory later, it gets a new code and its people get new accounts.',
    },
  };
  const signInLink = (code) => `${location.origin}/?directory=${encodeURIComponent(code)}`;

  function ldapSection(kind, data, group, embedded) {
    const c = data[kind.config];
    const act = { directory: Object.keys(DIRECTORIES).find((key) => DIRECTORIES[key] === kind) };
    // In the setup guide only the next action is in view: enter, test, switch on.
    if (embedded) {
      const settings = html`<details class="setup-editor" data-setup-editor name="setup-editor">
        <summary id="${kind.id}-form-title">LDAP servers, trust and group mappings</summary><div id="${kind.id}-form-host"></div></details>`;
      const test = c.version > 0 && html`<details class="setup-editor" data-setup-editor name="setup-editor">
        <summary id="${kind.id}-test-title">Test with a directory account</summary><div id="${kind.id}-test-host"></div></details>`;
      const action = c.active ? html`<p>${chip('success', 'On')} People sign in with their directory account.</p>
          <div class="actions">${button('Switch off LDAP sign-in…', { action: 'ldap-deactivate', data: act, tone: 'danger' })}</div>`
        : c.canActivate ? html`<p>The test worked. Local administrators can still sign in after you switch it on.</p>
          <div class="actions">${button('Switch on LDAP sign-in…', { action: 'ldap-activate', data: act, tone: 'primary' })}</div>` : '';
      return html`<div id="${kind.id}-test-result" aria-live="polite"></div>${action}${test}${settings}
        ${c.version > 0 && !c.active && html`<div class="actions">${button('Remove LDAP connection…', { action: 'ldap-remove', data: act, tone: 'danger' })}</div>`}`;
    }
    return group(kind.heading(), html`
      <p>${kind.about()}</p>
      ${c.version > 0 && html`<p>${c.directory?.mode === 'search_bind' ? 'Before an earlier sign-in confirms an approval, VERNIMP checks the groups again with the service account.'
        : 'Without a service account, VERNIMP notices a removed group only when it asks for the password again.'}</p>`}
      <p>${c.active ? chip('success', 'On') : chip('neutral', 'Off')}
        ${c.testedAt && html`<span>Last successful test ${when(c.testedAt)}.</span>`}</p>
      ${c.code && html`<dl class="definition"><div><dt>Directory code</dt><dd class="signin-redirect"><code id="${kind.id}-code">${c.code}</code>${button('Copy sign-in link', { action: 'ldap-copy-link', data: { code: c.code } })}
        <small>The link opens the sign-in page with this code. The code is not a password.</small></dd></div></dl>`}
      <details class="setup-editor" data-setup-editor name="setup-editor">
        <summary id="${kind.id}-form-title">LDAP servers, trust and group mappings</summary>
        <div id="${kind.id}-form-host"></div>
      </details>
      ${c.version > 0 && html`<details class="setup-editor" data-setup-editor name="setup-editor">
        <summary id="${kind.id}-test-title">Test with a directory account</summary><div id="${kind.id}-test-host"></div>
      </details>`}
      <div class="actions">
        ${c.active
          ? button('Switch off LDAP sign-in…', { action: 'ldap-deactivate', data: act, tone: 'danger' })
          : button('Switch on LDAP sign-in…', { action: 'ldap-activate', data: act, tone: 'primary', allowed: c.canActivate, reason: 'Save the settings and run a successful test first.' })}
        ${c.version > 0 && !c.active && button('Remove LDAP connection…', { action: 'ldap-remove', data: act, tone: 'danger' })}
      </div>
      <div id="${kind.id}-test-result" aria-live="polite"></div>`);
  }

  // ---- how long a sign-in or a confirmation counts --------------------------------------------------
  const ASK_AGAIN = { always: 'Every time', '15m': 'After 15 minutes', '1h': 'After 1 hour', '8h': 'After 8 hours', session: 'Not again in this session' };
  const asksLess = (value, than) => Object.keys(ASK_AGAIN).indexOf(value) > Object.keys(ASK_AGAIN).indexOf(than);
  const confirmAgainPanel = (name, heading, about) => panel(heading, html`<p>${about}</p>
    ${name === 'confirm-again' && html`<p class="muted">VERNIMP always asks again before it exports a private key, deletes keys, certificates or tenants for good, deletes users, or gives lasting access: sign-in settings, accounts, roles, passwords, MCP, enrollment grants, and server settings that let somebody in or remove an approval.</p>`}
    <div id="${name}-host"></div>`, { id: `${name}-title` });
  /** One choice. Asking less often always needs the person, so only then the form asks for the proof. */
  async function bindConfirmAgain(root, name, setting) {
    const host = $(`#${name}-host`, root);
    if (!host || !setting) return;
    const covered = await V.confirm.covering('confirm_again.change');
    if (!host.isConnected) return;
    const { value: now, installation } = setting;
    const less = (value) => asksLess(value || installation, now || installation);
    const asks = (v) => !covered || less(v.value);
    const choices = Object.entries(ASK_AGAIN).filter(([value]) => !installation || !asksLess(value, installation)).map(([value, label]) => ({ value, label }));
    if (installation) choices.unshift({ value: '', label: `As the installation (${ASK_AGAIN[installation].toLowerCase()})` });
    V.forms.mount(host, {
      id: name, submit: 'Save', clearAfterAttempt: ['ownPassword'],
      fields: [
        { name: 'value', label: 'Ask again to confirm approvals', type: 'select', value: now, options: choices, noPlaceholder: true, required: true, flag: false, hint: 'Asking less often always needs a new confirmation.' },
        ...V.confirm.passwordFields().map((field) => ({ ...field, showWhen: asks })),
      ],
      onSubmit: (v) => v.value === now ? V.forms.CANCELLED : V.confirm.guarded({ covered: !asks(v), values: v, host,
        body: { action: 'confirm_again.change', confirmAgain: v.value, installation: name === 'installation-confirm-again' } },
      (proof) => api.call(name === 'installation-confirm-again' ? 'setInstallationConfirmAgain' : 'setConfirmAgain', { body: { value: v.value, ...proof } })),
      onSuccess() { toast('Saved.', { tone: 'success' }); return V.app.reload(); },
    });
  }

  V.views['settings-signin'] = {
    section: 'settings',
    title: 'Sign-in',
    async load() {
      if (!may('manage')) return null;
      if (ui.inTenant()) {
        const platform = ui.canManageTenants();
        const [tenantLDAPConfig, ldapConfig, registry, confirmAgain, installationConfirmAgain] = await Promise.all([api.call('tenantLDAPConfig'),
          platform ? api.call('ldapConfig') : null, platform ? api.call('tenants') : null, api.call('confirmAgain'), platform ? api.call('installationConfirmAgain') : null]);
        return { tenantLDAPConfig, ldapConfig, tenants: registry?.tenants, confirmAgain, installationConfirmAgain };
      }
      const [entra, ldapConfig, confirmAgain] = await Promise.all([api.call('signInConfig'), api.call('ldapConfig'), api.isSample() ? null : api.call('confirmAgain')]);
      return { ...entra, ldapConfig, confirmAgain };
    },
    // The setup guide embeds one part at a time: 'microsoft' or 'ldap'.
    render(c, { embedded, part } = {}) {
      if (!c) return html`${V.settingsTitle('signin', 'Choose how operators sign in to this console.')}${panel('Sign-in', html`<p>${roleReason('manage')}</p>`)}`;
      const section = embedded ? (heading, body) => html`<section class="setup-section"><h3>${heading}</h3>${body}</section>` : panel;
      if (ui.inTenant()) return html`${!embedded && V.settingsTitle('signin', 'LDAP directories for signing in to this console.')}
        ${!embedded && confirmAgainPanel('confirm-again', 'Confirming approvals', 'A sign-in also confirms approvals, for the time you choose here. This tenant can ask more often than the installation.')}
        ${!embedded && c.installationConfirmAgain && confirmAgainPanel('installation-confirm-again', 'Confirming approvals in every tenant', 'The default for all tenants, and the longest time that a tenant can choose.')}
        ${ldapSection(DIRECTORIES.tenant, c, section, embedded)}
        ${!embedded && c.ldapConfig && ldapSection(DIRECTORIES.installation, c, section)}
        ${!embedded && panel('Microsoft sign-in', html`<p>Sign-in with Microsoft covers the whole installation. It cannot be changed here yet.</p>`)}`;
      if (part === 'ldap') return c.ldapConfig ? ldapSection(DIRECTORIES.installation, c, section, embedded) : html`<p>Could not load the LDAP settings.</p>`;
      const saml = protocolOf(c) === 'saml';
      const tone = embedded ? 'primary' : '';
      const configured = !!c.tenantId && (saml ? !!c.samlSigningCertificate : !!c.clientId);
      const sameAddress = c.redirectUriHostAllowed && originOf(c.redirectUri) === location.origin;
      // SAML has no key of VERNIMP's: Entra signs, and the saved public certificate is all a test needs.
      const candidate = c.prepared || c.certificate;
      const testable = configured && (saml || !!candidate);
      const chosen = c.tenantId ? protocolOf(c) : embedded ? 'oidc' : '';
      const missing = saml ? 'Save the tenant ID and the Entra signing certificate first.' : 'Save the two IDs and prepare a certificate first.';
      const expiryHelp = Date.parse(candidate?.notAfter) <= V.ui.clock.now()
        ? saml ? 'Replace the expired Entra signing certificate here before saving changes. Upload the new public certificate from Entra, save and test again.'
          : c.prepared ? 'Discard the expired certificate, then prepare and register a new one.'
          : 'Prepare a replacement and register its public certificate before testing again.'
        : '';
      const addressHelp = c.redirectUriHostAllowed ? 'Open the registered address to test or switch on sign-in.'
        : 'First configure an allowed console address for the redirect URI.';
      const nextStep = !sameAddress ? addressHelp
        : !c.tenantId ? 'Save the application settings, test with a Microsoft administrator, then switch on sign-in.'
        : !configured ? (saml ? 'Save the tenant ID, the identifier and the Entra signing certificate, and choose how to assign roles.'
          : 'Create a single tenant Web registration. Save the two IDs and choose how to assign roles.')
        : !testable ? 'Prepare a certificate and upload its public part to the app registration.'
        : expiryHelp ? expiryHelp
        : c.active && !c.prepared ? ''
        : c.canActivate ? 'Review the test result and confirm you have a local recovery administrator before switching on.'
        : saml ? 'Test with an administrator assigned to the enterprise application.'
        : 'Check the public certificate on the app registration, then test with an assigned administrator.';
      const prepare = button(c.certificate ? 'Prepare a replacement…' : 'Prepare a certificate…', { action: 'signin-prepare', tone: c.certificate ? '' : tone, allowed: configured, reason: 'Save the two IDs first.' });
      const callback = html`<div><dt id="signin-callback-label">${saml ? 'Reply URL to register' : 'Redirect URI to register'}</dt><dd class="signin-redirect">${c.redirectUri ? html`<code class="break" id="signin-redirect">${c.redirectUri}</code>${!api.isSample() && button(saml ? 'Copy reply URL' : 'Copy redirect URI', { action: 'signin-copy-redirect' })}` : 'Not known'}</dd></div>`;
      const state = html`<dl class="definition">
        <div><dt>State</dt><dd id="signin-state">${c.active ? chip('success', 'On') : chip('neutral', 'Off')}</dd></div>
        ${c.tenantId && html`<div><dt>Protocol</dt><dd id="signin-protocol-state">${PROTOCOLS[protocolOf(c)].name}</dd></div>`}
        <div><dt>Button on the sign-in page</dt><dd id="signin-button-label">${buttonText(c)}</dd></div>
        <div><dt>${c.active ? 'Local access' : 'Local access after activation'}</dt><dd>${LOCAL_WORDS[c.localSignIn] || c.localSignIn}</dd></div>
        <div><dt>Session length</dt><dd>${c.directorySessionMinutes} minutes<small>A removed or changed role takes effect within this time. Disable the user to end it at once.</small></dd></div>
        ${callback}
        ${saml && c.samlEntityId && html`<div><dt>Identifier (Entity ID)</dt><dd><code class="break" id="signin-entity-id">${c.samlEntityId}</code></dd></div>`}
        ${saml && candidate && html`<div><dt>Entra signing certificate</dt><dd>Valid until ${when(candidate.notAfter)}
          <details data-detail="saml-signing-key"><summary>SHA-256 fingerprint</summary><code class="break">${candidate.sha256}</code></details></dd></div>`}
      </dl>${addressNotes(c)}${nextStep && html`<p class="next-step"><strong>Next step.</strong> ${nextStep}</p>`}`;
      const switchOff = c.active ? button('Switch off…', { action: 'signin-deactivate', tone: 'danger' }) : '';
      const group = section;
      const picker = html`<p class="field-legend" id="signin-protocol-legend">Protocol</p>
          <div class="choices" id="signin-protocol" role="radiogroup" aria-labelledby="signin-protocol-legend" aria-describedby="signin-protocol-hint">
            ${Object.entries(PROTOCOLS).map(([value, p]) => html`<label class="check"><input type="radio" name="signin-protocol" id="signin-protocol-${value}" value="${value}" ${chosen === value && html`checked`} /><span>${p.title}<small>${p.about}</small></span></label>`)}
          </div>
          <p class="hint ${embedded ? 'visually-hidden' : ''}" id="signin-protocol-hint">Select one Microsoft protocol. Both support app roles and group mappings. ${c.ldapConfig && !embedded ? 'LDAP directory sign-in has its own section below. ' : ''}Local administrators can always sign in.</p>`;
      if (embedded) {
        // Only the next action is in view: register the app, give it the certificate, test, switch on.
        const test = html`<div id="signin-test-host"></div><p class="error-text" id="signin-test-error" role="alert"></p><div id="signin-test-result" aria-live="polite"></div>`;
        const form = html`<p>Register an app for VERNIMP in Microsoft Entra, then enter what it shows.</p>
          ${addressNotes(c, embedded)}
          <dl class="definition">${callback}</dl>
          <div id="signin-protocol-notes">${protocolNotes(chosen, c)}</div>
          <details class="setup-editor" data-setup-editor name="setup-editor"><summary id="signin-form-title">Microsoft application settings</summary><div id="signin-form-host"></div></details>
          <details class="setup-more"><summary>Use SAML 2.0 instead</summary>${picker}</details>`;
        if (!configured) return form;
        const uploaded = !saml && candidate && certificate(candidate, c.prepared ? '/api/v1/auth/entra/credential/prepared' : '/api/v1/auth/entra/credential', 'vernimp-sign-in.cer',
          c.prepared && button('Discard the prepared certificate…', { action: 'signin-discard' }));
        const again = button('Test the sign-in', { action: 'signin-test', tone: c.canActivate || c.active ? '' : 'primary' });
        const action = !testable ? html`<p>VERNIMP signs in to Microsoft with a key of its own. Create it, then upload the public part to the app.</p><div class="actions">${prepare}</div>`
          : expiryHelp ? html`<p class="notice">${expiryHelp}</p>${!saml && html`<div class="actions">${prepare}</div>`}`
          : c.active && !c.prepared ? html`<p>${chip('success', 'On')} The sign-in page offers <strong>${buttonText(c)}</strong>.</p><div class="actions">${button('Switch off…', { action: 'signin-deactivate', tone: 'danger' })}</div>`
          : !sameAddress ? addressNotes(c, embedded)
          : c.canActivate ? html`<p>The test worked. Local administrators can still sign in after you switch it on.</p>
            <div class="actions">${button(c.active ? 'Take the replacement into use…' : 'Switch on…', { action: 'signin-activate', tone: 'primary' })}${again}</div>`
          : html`${!saml && html`<p>Upload the public certificate under <strong>Certificates &amp; secrets</strong> in the app.</p>${uploaded}`}
            <p>Then sign in once with a Microsoft account that has the VERNIMP Administrator role. Nothing changes for others.</p><div class="actions">${again}</div>`;
        return html`${action}${test}<details class="setup-more"><summary>Change the app registration</summary>${form}</details>`;
      }
      const registration = html`
          <p>For Application Proxy certificate delivery, use a separate registration in <a href="#consumers/connections">Connections</a>.</p>
          ${picker}
          <div id="signin-protocol-notes">${protocolNotes(chosen, c)}</div>
          ${V.confirm.note()}
          <div id="signin-form-host"></div>`;
      const ldapShortcut = c.ldapConfig && button('LDAP settings', { action: 'signin-show-ldap' });
      return html`${V.settingsTitle('signin', 'Configure Microsoft Entra ID or an LDAP directory. Keep a local recovery administrator.', ldapShortcut)}
        ${c.confirmAgain && confirmAgainPanel('confirm-again', 'Confirming approvals', 'A sign-in also confirms approvals, for the time you choose here.')}
        ${panel('Sign in with Microsoft', state, { actions: switchOff })}
        ${group('1. The app registration', html`
          ${configured ? html`<details class="setup-editor" data-detail="signin-registration"><summary>Review protocol, registration and roles</summary>${registration}</details>` : registration}`)}
        ${!saml && configured && group('2. Register the public certificate', html`<p>Upload the public certificate under <strong>Certificates &amp; secrets</strong> in the app registration. The private key stays in VERNIMP.</p>
          ${c.certificate && html`<h4>${c.active ? 'In use' : 'Activated before'}</h4><div id="signin-certificate">${certificate(c.certificate, '/api/v1/auth/entra/credential', 'vernimp-sign-in.cer', !c.prepared && prepare)}</div>`}
          ${c.prepared && html`<h4>${c.certificate ? 'Prepared replacement' : 'Prepared'}</h4><div id="signin-prepared">${certificate(c.prepared, '/api/v1/auth/entra/credential/prepared', 'vernimp-sign-in-next.cer', button('Discard the prepared certificate…', { action: 'signin-discard' }))}</div>`}
          ${!c.prepared && !c.certificate && html`<div class="actions">${prepare}</div>`}`)}
        ${saml && c.unusedCertificate && panel('Prepared OpenID Connect certificate', html`<p>It was prepared before the change to SAML, which doesn’t use it. Discard it, or switch back to OpenID Connect to take it into use.</p>
          <div class="actions">${button('Discard the prepared certificate…', { action: 'signin-discard' })}</div>`)}
        ${testable && group(`${saml ? '2' : '3'}. ${c.active && !c.prepared ? 'Test sign-in' : 'Test and switch on'}`, html`<p>Keep this session open. In the new window, sign in with an enabled Microsoft account assigned the VERNIMP Administrator role. The test creates no user or session. ${saml
            ? 'Microsoft will ask you to sign in again for this test. Switch on within 30 minutes. Test again if the reply URL, identifier or signing certificate changes.'
            : 'Activate within 30 minutes, before the certificate expires. Test again if the redirect URI changes.'}</p>
          <p id="signin-tested">${c.testedAt ? html`Last successful test ${when(c.testedAt)}.` : html`<span class="muted">${saml ? 'No successful SAML test for these settings yet.' : 'No successful test for this certificate and redirect URI yet.'}</span>`}</p>
          <div class="actions">${button('Test the sign-in', { action: 'signin-test', allowed: sameAddress && testable && !expiryHelp, reason: !sameAddress ? addressHelp : expiryHelp || missing })}
            ${(!c.active || c.prepared) && button(c.active ? 'Take the replacement into use…' : 'Switch on…', { action: 'signin-activate', tone: 'primary', allowed: sameAddress && c.canActivate && !expiryHelp, reason: !sameAddress ? addressHelp : expiryHelp || 'Test the sign-in first.' })}</div>
          <div id="signin-test-host"></div>
          <p class="error-text" id="signin-test-error" role="alert"></p>
          <div id="signin-test-result" aria-live="polite"></div>`)}
        ${c.ldapConfig && ldapSection(DIRECTORIES.installation, c, group)}`;
    },
    bind(root, c, _route, { onSaved, brief } = {}) {
      if (!c) return;
      void bindConfirmAgain(root, 'confirm-again', c.confirmAgain);
      void bindConfirmAgain(root, 'installation-confirm-again', c.installationConfirmAgain);
      for (const kind of Object.values(DIRECTORIES)) if (c[kind.config]) bindLDAP(root, kind, c, onSaved, brief);
      if (ui.inTenant()) return;
      const host = $('#signin-form-host', root);
      const notes = $('#signin-protocol-notes', root);
      let protocol = c.tenantId ? protocolOf(c) : brief ? 'oidc' : '';
      // What was typed survives a change of protocol, except the password, which is never kept.
      let draft = {};
      const keep = (v) => {
        const { ownPassword: _, ...rest } = v || {};
        draft = { ...draft, ...rest };
      };
      const mountForm = () => {
        if (!protocol) return put(host, html`<p class="muted" id="signin-form-empty">Choose a protocol above to show its settings.</p>`);
        V.forms.mount(host, {
          id: 'signin-form',
          submit: 'Save settings',
          brief: brief && !c.tenantId && ['tenantId', 'clientId', 'samlEntityId', 'samlSigningCertificate'],
          clearAfterAttempt: ['ownPassword'],
          redrawOn: [],
          fields: protocolFields(protocol, c, draft),
          onChange: (v) => keep(v),
          async onSubmit(v) {
            const change = protocolChange(protocol, v, c);
            const proof = await V.confirm.proof({ values: v, body: { action: 'sign_in.configure', ...change }, host });
            if (proof === V.forms.CANCELLED) return proof;
            return api.call('saveSignInConfig', { body: { ...change, ...proof } });
          },
          ...after,
        });
        if (protocol === 'saml') pemUpload($('#signin-form-samlSigningCertificate', host), 'Upload the Entra signing certificate');
      };
      $('#signin-protocol', root).addEventListener('change', (event) => {
        if (event.target.name !== 'signin-protocol') return;
        const form = $('#signin-form', host);
        if (form) keep(Object.fromEntries([...new FormData(form)].filter(([name]) => ['tenantId', 'clientId', 'samlEntityId', 'samlSigningCertificate', 'loginLabel'].includes(name))));
        protocol = event.target.value;
        const saml = protocol === 'saml';
        $('#signin-callback-label', root).textContent = saml ? 'Reply URL to register' : 'Redirect URI to register';
        const copy = $('[data-action=signin-copy-redirect]', root);
        if (copy) copy.textContent = saml ? 'Copy reply URL' : 'Copy redirect URI';
        put(notes, protocolNotes(protocol, c));
        mountForm();
        const editor = host.closest('details');
        if (editor) editor.open = true;
      });
      const after = {
        async onSuccess(result, _values, submitter) {
          toast('Sign-in settings saved.');
          if (onSaved) return onSaved(result, submitter);
          await V.app.reload();
          const registration = $('details[data-detail="signin-registration"]', root);
          if (!registration || host.isConnected) return;
          registration.open = false;
          const next = $('[data-action="signin-test"]:enabled', root) || $('[data-action="signin-prepare"]:enabled', root);
          (next || $('summary', registration)).focus();
        },
      };
      mountForm();
    },
  };

  function bindLDAP(root, kind, data, onSaved, brief) {
    const c = data[kind.config];
    const targets = kind.targets(data);
    const host = $(`#${kind.id}-form-host`, root);
    if (!host) return;
    const d = c.directory;
    const searchBind = (v) => v.mode === 'search_bind';
    const options = (pairs) => pairs.map(([value, label]) => ({ value, label }));
    // The first server names the domain. In most directories the rest follows from it.
    const first = brief && !c.version;
    const domain = (v) => (/^[^.:\s]+\.([a-z0-9.-]+\.[a-z0-9-]+)(:\d+)?$/i.exec(v.servers?.[0]?.trim() || '')?.[1] || '').toLowerCase();
    const mode = { name: 'mode', label: first ? 'Directory' : 'Bind mode', type: 'select', required: true, value: d.mode,
      options: options(first ? [['ad_upn', 'Active Directory'], ['search_bind', 'OpenLDAP, FreeIPA or another']] : [['ad_upn', 'Active Directory UPN'], ['search_bind', 'Search with a service account']]) };
    const trust = { name: 'caPem', label: 'Trusted CA certificates (PEM)', type: 'textarea', mono: true, rows: first ? 2 : 3, required: true, value: d.caPem, hint: 'Upload a PEM file containing the directory’s trusted CA certificates, or paste its contents.' };
    V.forms.mount(host, {
      id: `${kind.id}-form`, submit: 'Save LDAP settings', brief: first && ['mode', 'servers', 'serviceBindDn', 'serviceBindPassword'],
      propose: first && { baseDn: (v) => domain(v).split('.').filter(Boolean).map((part) => `DC=${part}`).join(','), upnSuffix: domain }, clearAfterAttempt: ['ownPassword', 'serviceBindDn', 'serviceBindPassword'],
      fields: [
        ...(first ? [mode] : []),
        { name: 'servers', label: 'Servers in connection order', type: 'list', required: true, value: d.servers, rows: first ? 2 : 3, placeholder: 'dc1.example.net',
          hint: 'One DNS name per line, up to four. Add a port only if it is not the usual one.' },
        { name: 'transport', label: 'TLS transport', type: 'select', required: true, value: d.transport,
          options: options([['ldaps', 'LDAPS (usually port 636)'], ['starttls', 'StartTLS (usually port 389)']]) },
        ...(first ? [] : [trust]),
        { name: 'baseDn', label: 'User search base DN', type: 'text', required: true, value: d.baseDn, placeholder: 'DC=example,DC=net' },
        ...(first ? [] : [mode]),
        { name: 'upnSuffix', label: 'UPN suffix', type: 'text', required: true, value: d.upnSuffix, showWhen: (v) => !searchBind(v), placeholder: 'example.net' },
        { name: 'userAttribute', label: 'Username attribute', type: 'text', value: d.userAttribute || 'uid', showWhen: searchBind },
        { name: 'groupAttribute', label: 'Membership attribute', type: 'select', required: true, value: d.groupAttribute || 'memberOf', showWhen: searchBind,
          options: options([['memberOf', 'memberOf on the user'], ['member', 'member on the group'], ['uniqueMember', 'uniqueMember on the group']]) },
        { name: 'serviceBindDn', label: 'Service account DN', type: 'secret', showWhen: searchBind,
          hint: c.bindCredentialSet ? 'Enter both fields to replace the saved credential or change servers, TLS transport, trusted CAs, or the base DN.' : 'Enter both the service account DN and its password.' },
        { name: 'serviceBindPassword', label: 'Service account password', type: 'secret', showWhen: searchBind },
        ...(first ? [trust] : []),
        { ...groupField('ldap', d.groups, targets), required: true, ...(first && { label: 'Who may sign in' }) },
        { name: 'minutes', label: 'LDAP session lifetime (minutes)', type: 'number', min: 5, max: 720, required: true, value: c.directorySessionMinutes },
        ...V.confirm.passwordFields(),
      ],
      async onSubmit(v) {
        // A name without a port means the usual port of the chosen transport.
        const servers = v.servers.map((server) => /^[^:]+$/.test(server) ? `${server}:${v.transport === 'starttls' ? 389 : 636}` : server);
        const directory = { servers, transport: v.transport, caPem: v.caPem, baseDn: v.baseDn, mode: v.mode, upnSuffix: v.upnSuffix,
          userAttribute: v.userAttribute, groupAttribute: v.groupAttribute, groups: v.groups };
        const minutes = { directorySessionMinutes: v.minutes };
        const proof = await V.confirm.proof({ values: v, body: { action: 'ldap.configure', ...kind.change, ldapVersion: c.version, ldapDirectory: directory, ...minutes,
          replaceBindCredential: !!(v.serviceBindDn || v.serviceBindPassword) }, host });
        if (proof === V.forms.CANCELLED) return proof;
        return api.call(kind.calls.save, { body: { version: c.version, directory, ...minutes, serviceBindDn: v.serviceBindDn, serviceBindPassword: v.serviceBindPassword, ...proof } });
      },
      onSuccess(result, _values, submitter) {
        toast('LDAP settings saved.');
        return onSaved ? onSaved(result, submitter) : V.app.reload();
      },
    });
    pemUpload($(`#${kind.id}-form-caPem`, host), 'Upload LDAP CA PEM');
    const testHost = $(`#${kind.id}-test-host`, root);
    if (!testHost) return;
    V.forms.mount(testHost, {
      id: `${kind.id}-test`, submit: 'Test LDAP sign-in', clearAfterAttempt: ['password'],
      fields: [
        { name: 'username', label: 'Directory user name', type: 'text', required: true },
        { name: 'password', label: 'Directory password', type: 'secret', required: true },
      ],
      onSubmit: (body) => api.call(kind.calls.test, { body }),
      async onSuccess(result, _values, submitter) {
        if (onSaved) await onSaved(result, submitter);
        else await V.app.reload();
        const output = $(`#${kind.id}-test-result`);
        if (output) put(output, resultMarkup(result, targets));
      },
    });
  }

  const reload = (el) => V.actions.context(el)?.reload || (() => V.app.reload());
  const changed = (el, message) => () => {
    toast(message);
    reload(el)();
  };

  V.actions.register('signin-prepare', (el) =>
    V.confirm.dialog({
      heading: 'Prepare a certificate',
      body: html`<p>VERNIMP creates a new key pair and keeps the private key. <strong>Nothing changes yet:</strong> afterwards you download the public certificate, register it on the app registration, test and switch it on.</p>`,
      confirm: 'Prepare',
      change: { action: 'sign_in.prepare' },
      send: (proof) => api.call('prepareSignInCertificate', { body: proof }),
      done: changed(el, 'Certificate prepared. Download it and register it.'),
    }),
  );

  V.actions.register('signin-discard', (el) =>
    V.approvals.perform({
      heading: 'Discard the prepared certificate',
      body: html`<p>The new key is deleted. The certificate in use, if there is one, is not touched. Remove the discarded certificate from the app registration if you uploaded it.</p>`,
      confirm: 'Discard',
      tone: 'danger',
      hasKey: false,
      request: () => ['discardSignInCertificate', {}],
      done: 'The prepared certificate was discarded.',
      after: reload(el),
    }),
  );

  V.actions.register('signin-show-ldap', () => {
    const label = $('#ldap-form-title');
    if (!label) return;
    label.closest('details').open = true;
    label.focus({ preventScroll: true });
    label.scrollIntoView({ block: 'center' });
  });

  V.actions.register('signin-copy-redirect', async () => {
    const uri = $('#signin-redirect')?.textContent;
    if (!uri) return;
    try {
      await navigator.clipboard.writeText(uri);
      toast('Callback address copied.');
    } catch {
      toast('Select the callback address above and copy it manually.');
    }
  });

  V.actions.register('signin-test', async (el) => {
    const host = $('#signin-test-host');
    const failed = $('#signin-test-error');
    failed.textContent = '';
    el.disabled = true;
    try {
      const flow = await V.confirm.atMicrosoft(() => api.call('testSignIn'), host, '');
      if (flow !== V.forms.CANCELLED) {
        toast('Administrator sign-in verified.');
        await reload(el)();
        const result = $('#signin-test-result');
        if (result && flow.result) put(result, resultMarkup(flow.result));
        return;
      }
    } catch (error) {
      // A failed retest can invalidate earlier administrator evidence.
      // Refresh the activation button and report the failure on the new page.
      if (!host.isConnected) return;
      const message = V.forms.explain(error);
      try {
        await reload(el)();
      } finally {
        const output = $('#signin-test-error');
        if (output) output.textContent = message;
        if (el.isConnected) el.disabled = false;
      }
      return;
    }
    el.disabled = false;
  });

  V.actions.register('signin-activate', (el) => {
    const c = V.actions.context(el)?.data.signInConfig || V.current.data;
    return V.confirm.dialog({
      heading: c.active ? 'Take the replacement certificate into use' : 'Switch on signing in with Microsoft',
      body: c.active
        ? html`<p>The tested certificate replaces the one in use. Afterwards remove the old one from the app registration.</p>`
        : html`<p>The sign-in page then offers <strong>${buttonText(c)}</strong> (${PROTOCOLS[protocolOf(c)].name}).</p>
            ${c.localSignIn === 'break_glass_only'
              ? html`<p class="notice">Name and password stay for local administrators only. Sessions of other local users end at once. Keep at least one local administrator whose password you have: it is the way in when Microsoft cannot be used.</p>`
              : html`<p>Local users can still sign in with name and password.</p>`}`,
      confirm: c.active ? 'Take it into use' : 'Switch on',
      change: { action: 'sign_in.activate' },
      send: (proof) => api.call('activateSignIn', { body: proof }),
      done: changed(el, c.active ? 'The new certificate is in use.' : 'Signing in with Microsoft is on.'),
    });
  });

  const chosenDirectory = (el) => {
    const kind = DIRECTORIES[el.dataset.directory];
    return { kind, c: V.actions.context(el)?.data[kind.config] || V.current.data[kind.config] };
  };

  for (const active of [true, false]) {
    const action = active ? 'ldap-activate' : 'ldap-deactivate';
    V.actions.register(action, (el) => {
      const { kind, c } = chosenDirectory(el);
      return V.confirm.dialog({
        heading: active ? 'Switch on LDAP sign-in' : 'Switch off LDAP sign-in',
        body: active ? html`<p>${kind.switchedOn()}</p>`
          : html`<p>LDAP sessions end immediately. Test with a mapped account to switch LDAP sign-in back on.</p>`,
        confirm: active ? 'Switch on' : 'Switch off', danger: !active,
        change: { action: active ? 'ldap.activate' : 'ldap.deactivate', ...kind.change, ldapVersion: c.version },
        send: (proof) => api.call(active ? kind.calls.on : kind.calls.off, { body: { version: c.version, ...proof } }),
        done: changed(el, active ? 'LDAP sign-in is on.' : 'LDAP sign-in is off.'),
      });
    });
  }

  V.actions.register('ldap-remove', (el) => {
    const { kind, c } = chosenDirectory(el);
    return V.confirm.dialog({
      heading: 'Remove LDAP connection',
      body: html`<p>The servers, group mappings and the saved bind credential are deleted. ${kind.removed()}</p>`,
      confirm: 'Remove connection', danger: true,
      change: { action: 'ldap.remove', ...kind.change, ldapVersion: c.version },
      send: (proof) => api.call(kind.calls.remove, { body: { version: c.version, ...proof } }),
      done: changed(el, 'The LDAP connection was removed.'),
    });
  });

  V.actions.register('ldap-copy-link', async (el) => {
    try {
      await navigator.clipboard.writeText(signInLink(el.dataset.code));
      toast('Sign-in link copied.');
    } catch {
      toast(`Copy this link: ${signInLink(el.dataset.code)}`);
    }
  });

  V.actions.register('signin-deactivate', (el) =>
    V.confirm.dialog({
      heading: 'Switch off signing in with Microsoft',
      body: html`<p>Everyone signed in through Microsoft is signed out at once${V.confirm.microsoft() ? html`, <strong>you included</strong>` : ''}, and every local user can sign in again. The settings and the certificate are kept; switching it on again needs a new test.</p>`,
      confirm: 'Switch off',
      danger: true,
      change: { action: 'sign_in.deactivate' },
      send: (proof) => api.call('deactivateSignIn', { body: proof }),
      done: changed(el, 'Signing in with Microsoft is off.'),
    }),
  );
})();
