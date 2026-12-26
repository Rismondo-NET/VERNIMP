// Read-only first registration preview for a namespaced cert-manager Issuer.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, forms } = V;
  const { $, html, panel, button, may, openModal, closeModal, put } = V.ui;
  const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const labelError = (value) => label.test(value) ? '' :
    'Use 1–63 lowercase letters, digits or hyphens. Start and end with a letter or digit.';
  const hostname = (name) => name.length <= 253 && name.includes('.') &&
    !/^\d+\.\d+\.\d+\.\d+$/.test(name) && name.split('.').every((part) => label.test(part));
  const options = [
    { value: 'http-01', label: 'HTTP-01 through ingress' },
    { value: 'dns-01', label: 'DNS-01 through RFC 2136' },
  ];
  const eligible = (p, ca) => may('manage') && !V.app.expired && !api.isSample() && p?.id &&
    ['lab', 'staging'].includes(p.environment) && ca?.environment === p.environment && ca.id === p.caId && ca.source === 'vernimp';
  const unused = (k) => k.id && !k.revoked && !k.accountId;

  function choices(p, keys, keyChoices) {
    const solvers = options.filter((o) => p.challenges.includes(o.value));
    const leafKeys = keyChoices.filter((o) => p.keyTypes.includes(o.value));
    const names = p.identifiers.filter((n) => hostname(n.replace(/^\*\./, '')));
    const credentials = keys.filter(unused).map((k) => ({ value: k.id, label: k.label + ' · ' + k.id }));
    const reason = p.activationPending || !/^https:\/\//i.test(p.directory || '') ? 'Publish an active HTTPS directory for this profile first.'
      : !names.length ? 'Choose a profile that allows a DNS name. IP certificates are unavailable here.'
      : !solvers.length ? 'Choose a profile with HTTP-01 or DNS-01. cert-manager cannot use TLS-ALPN-01 here.'
      : !leafKeys.length ? 'Choose a profile that allows ' + new Intl.ListFormat('en', { type: 'disjunction' }).format(keyChoices.map((o) => o.label)) + '.'
      : !credentials.length ? 'Prepare an unused EAB credential under External Account Binding above. Keep its value in your protected Secret provisioning process.'
      : '';
    return { solvers, leafKeys, names, credentials, reason };
  }

  function previewPanel(p, ca, keys, keyChoices) {
    if (!eligible(p, ca)) return '';
    const { reason } = choices(p, keys, keyChoices);
    return panel('cert-manager', html`<p>Prepare an Issuer and Certificate for one Kubernetes namespace. The preview does not register an account or contact the cluster.</p>
      ${reason ? html`<p>${reason}</p>` : button('Preview cert-manager resources…', { action: 'preview-cert-manager' })}`);
  }

  const http = (v) => v.solver === 'http-01';
  const dns = (v) => v.solver === 'dns-01';
  const pem = (v) => v.trust === 'pem';
  const privateIP = (v) => !v.includes('/') && !forms.validatePrivateAddresses([v]);
  function secret(name, title, value, extra = {}) {
    return { name, label: title, value, required: true, ...extra, validate(v, all) {
      const refs = [all.accountSecret, all.eabSecret, all.tlsSecret, dns(all) && all.tsigSecretName];
      return labelError(v) || (refs.filter((ref) => ref === v).length > 1 ? 'Use a different name for each Secret.' : '');
    } };
  }

  function fields(p, { names, leafKeys, credentials, solvers }) {
    const first = names.find((name) => !name.startsWith('*.')) || names[0].replace(/^\*\./, 'app.');
    const base = first.split('.')[0].slice(0, 55).replace(/-+$/, '');
    const right = { column: 'right', required: true };
    return [
      { name: 'dnsName', label: 'DNS name', section: '1. Choose the certificate', value: first, list: names, required: true,
        hint: 'Use one allowed name. A wildcard certificate requires DNS-01.', live: true, validateWith: 'solver',
        validate(v, all) {
          if (!hostname(v.replace(/^\*\./, ''))) return 'Enter one lowercase DNS name without a trailing dot.';
          if (!names.includes(v) && !names.includes('*' + v.slice(v.indexOf('.'))))
            return 'Choose a name permitted by this profile. A wildcard covers one label.';
          if (v.startsWith('*.') && !dns(all)) return 'Enter a specific host name for HTTP-01. Wildcards require DNS-01.';
        } },
      { name: 'keyType', label: 'Certificate key', type: 'select', required: true, options: leafKeys,
        value: (leafKeys.find((o) => o.value.startsWith('ecdsa-')) || leafKeys[0]).value },
      { name: 'namespace', label: 'Namespace', required: true, half: true, validate: labelError, placeholder: 'edge-' + p.environment },
      { name: 'name', label: 'Issuer and Certificate name', required: true, half: true, validate: labelError, value: base },
      { name: 'eabId', label: 'Unused EAB credential', section: '2. Match the Secret names', type: 'select',
        required: true, options: credentials, value: credentials.length === 1 ? credentials[0].value : '',
        hint: 'Choose the ID for the binding Secret. Enter only Secret names below. Never paste key material.' },
      secret('accountSecret', 'Account Secret (tls.key)', base + '-account', { half: true }),
      secret('eabSecret', 'Binding Secret (hmac)', base + '-binding', { half: true }),
      secret('tlsSecret', 'New TLS Secret', base + '-tls', { hint: 'Reserve a fresh output name in the same namespace.' }),
      { ...right, name: 'trust', label: 'How does the controller trust the HTTPS directory?', section: '3. Confirm directory trust',
        type: 'select', options: [
          { value: 'system', label: 'The controller already trusts this directory' },
          { value: 'pem', label: 'Supply a public CA certificate' },
        ] },
      { ...right, name: 'directoryCA', label: 'Public directory CA certificate', inputType: 'file', transient: true, showWhen: pem,
        hint: 'Choose one verified public CA certificate in PEM format, up to 32 KiB. Never select a private key.',
        enhance(wrap) {
          const input = $('input', wrap);
          input.accept = '.pem,.crt,.cer';
          return { read: () => input.files[0] };
        },
        validate: (file) => file.size > 32768 ? 'Choose a PEM file up to 32 KiB.' : '' },
      { ...right, name: 'solver', label: 'Validation method', section: '4. Configure validation',
        type: 'select', options: solvers, value: solvers[0].value },
      { ...right, name: 'ingressClass', label: 'Ingress class', showWhen: http, validate: labelError, placeholder: 'internal' },
      { ...right, name: 'addresses', label: 'Expected ingress IP addresses', type: 'list', rows: 3, showWhen: http,
        hint: 'Enter every private IPv4 and IPv6 address, one per line. Allowed networks: ' + (p.validationNetworks?.join(', ') || 'none listed') + '.',
        validate(values) {
          if (values.length > 100) return 'Enter no more than 100 addresses.';
          const index = values.findIndex((v) => !privateIP(v));
          return index < 0 ? '' : 'Enter a single private IP address on line ' + (index + 1) + '.';
        } },
      { ...right, name: 'serverIp', label: 'Private DNS update server IP', showWhen: dns,
        validate: (v) => privateIP(v) ? '' : 'Enter one private IP address without a port or prefix. Updates use port 53.' },
      { ...right, name: 'keyName', label: 'TSIG key name', showWhen: dns, placeholder: 'update.example.test',
        validate: (v) => hostname(v.toLowerCase()) ? '' : 'Enter a DNS name for the key without a trailing dot.' },
      secret('tsigSecretName', 'TSIG Secret name (tsig)', base + '-tsig', { ...right, showWhen: dns, hint: 'Reference the HMAC-SHA256 Secret for DNS updates.' }),
    ];
  }

  const issue = (message, field) => Object.assign(new api.ApiError(message), { field });
  async function requestBody(v) {
    const { namespace, name, dnsName, keyType, accountSecret, eabId, eabSecret, tlsSecret } = v;
    const body = { namespace, name, dnsName, keyType, accountSecret, eabId, eabSecret, tlsSecret };
    if (http(v)) body.ingress = { class: v.ingressClass, addresses: v.addresses };
    else if (dns(v)) body.rfc2136 = { serverIp: v.serverIp, keyName: v.keyName, secret: v.tsigSecretName };
    else throw issue('Choose an available validation method.', 'solver');

    if (v.trust === 'system') body.systemTrust = true;
    else if (pem(v)) {
      let text;
      try { text = await v.directoryCA.text(); }
      catch { throw issue('Choose a readable public CA certificate file.', 'directoryCA'); }
      // Reject mixed bundles and private-key blocks before sending anything.
      if (!/^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/\r\n]+={0,2}\r?\n-----END CERTIFICATE-----$/.test(text.trim()))
        throw issue('Choose a single public CA certificate in PEM format without other data.', 'directoryCA');
      body.directoryCaPem = text.trim();
    } else throw issue('Choose how the controller trusts the directory.', 'trust');
    return body;
  }

  // Match known refusals without echoing arbitrary response text into the dialog.
  function refusal(error) {
    if (error.status === 401 || error.status === 403)
      return issue('Sign in as a global administrator and reopen the profile.');
    if (error.status === 429) return issue(error.retryAfter
      ? 'Too many requests. Wait ' + error.retryAfter + ' seconds and preview again.'
      : 'Too many requests. Wait before previewing again.');
    if (error.unreachable) return issue('No preview received. Check the console connection and try again.');
    const reasons = [
      ['EAB ID', 'Reload the profile and select an unused, unrevoked EAB credential.', 'eabId'],
      ['validation resolvers', 'Configure ACME validation resolvers on the server first.'],
      ['TLS server authentication', 'Choose an issuing CA that allows TLS server authentication.'],
      ['remaining lifetime', 'Check the DNS name against the CA policy and the lifetime remaining on the issuing chain.', 'dnsName'],
      ['lower-case DNS name', 'Choose a lowercase DNS name allowed by this profile.', 'dnsName'],
      ['challenge record', 'Choose a shorter DNS name to leave room for the challenge record.', 'dnsName'],
      ['validation networks', 'Check the private validation networks on the profile.', 'addresses'],
      ['ingress addresses', 'Check that every ingress IP is private and allowed by the profile.', 'addresses'],
      ['DNS-01 requires', 'Check the private DNS update server IP and TSIG key name.', 'serverIp'],
      ['CA certificate', 'Choose one currently valid public directory CA certificate in canonical PEM format.', 'directoryCA'],
      ['canonical certificate', 'Remove extra headers or data from the public CA certificate file.', 'directoryCA'],
      ['leaf key', 'Reload the profile and choose an allowed certificate key.', 'keyType'],
      ['HTTPS directory', 'Choose an active lab or staging profile with a published HTTPS directory.'],
    ];
    const reason = reasons.find(([part]) => error.message?.includes(part));
    return reason ? issue(reason[1], reason[2]) : issue('No preview available. Reload the profile and check the CA, directory and validation policy.');
  }

  function dnsServerHost(ip) {
    if (!ip.includes(':')) return ip;
    const host = new URL('http://[' + ip + ']/').hostname;
    // URL uses hex for mapped IPv4. Go's netip uses a dotted decimal suffix.
    const mapped = /^\[::ffff:([0-9a-f]+):([0-9a-f]+)\]$/.exec(host);
    if (!mapped) return host;
    const a = parseInt(mapped[1], 16), b = parseInt(mapped[2], 16);
    return '[::ffff:' + [a >> 8, a & 255, b >> 8, b & 255].join('.') + ']';
  }

  // Fail closed on extra fields (including inline credentials) before rendering
  // or saving either server object. The server alone constructs the manifests.
  function matches(result, p, body) {
    const only = (object, ...fields) => object && typeof object === 'object' &&
      Object.keys(object).length === fields.length && fields.every((f) => Object.hasOwn(object, f));
    const resource = (item, kind) => only(item, 'apiVersion', 'kind', 'metadata', 'spec') &&
      item.apiVersion === 'cert-manager.io/v1' && item.kind === kind && only(item.metadata, 'namespace', 'name') &&
      item.metadata.namespace === body.namespace && item.metadata.name === body.name;
    const ref = (item, name, key) => only(item, 'name', 'key') && item.name === name && item.key === key;
    const { issuer, certificate } = result || {};
    if (!resource(issuer, 'Issuer') || !resource(certificate, 'Certificate') || !only(issuer.spec, 'acme')) return false;
    const { acme } = issuer.spec;
    if (!only(acme, 'server', 'disableAccountKeyGeneration', 'privateKeySecretRef', 'externalAccountBinding',
      'solvers', ...(body.systemTrust ? [] : ['caBundle']))) return false;
    if (!body.systemTrust && acme.caBundle !== btoa(body.directoryCaPem.replace(/\r\n/g, '\n') + '\n')) return false;
    const binding = acme.externalAccountBinding;
    if (acme.server !== p.directory || acme.disableAccountKeyGeneration !== true ||
        !ref(acme.privateKeySecretRef, body.accountSecret, 'tls.key') ||
        !only(binding, 'keyID', 'keySecretRef') || binding.keyID !== body.eabId ||
        !ref(binding.keySecretRef, body.eabSecret, 'hmac') || !Array.isArray(acme.solvers) || acme.solvers.length !== 1) return false;
    const [solver] = acme.solvers;
    if (body.ingress) {
      if (!only(solver, 'http01') || !only(solver.http01, 'ingress') || !only(solver.http01.ingress, 'ingressClassName') ||
          solver.http01.ingress.ingressClassName !== body.ingress.class) return false;
    } else {
      const dns = solver?.dns01?.rfc2136;
      if (!only(solver, 'dns01') || !only(solver.dns01, 'rfc2136') ||
          !only(dns, 'nameserver', 'tsigKeyName', 'tsigAlgorithm', 'tsigSecretSecretRef') ||
          dns.nameserver !== dnsServerHost(body.rfc2136.serverIp) + ':53' ||
          dns.tsigKeyName !== body.rfc2136.keyName || dns.tsigAlgorithm !== 'HMACSHA256' ||
          !ref(dns.tsigSecretSecretRef, body.rfc2136.secret, 'tsig')) return false;
    }
    const { spec } = certificate;
    const [algorithm, size] = body.keyType.split('-');
    return only(spec, 'issuerRef', 'dnsNames', 'secretName', 'duration', 'privateKey', 'usages', 'encodeUsagesInRequest') &&
      only(spec.issuerRef, 'name', 'kind', 'group') && spec.issuerRef.name === body.name &&
      spec.issuerRef.kind === 'Issuer' && spec.issuerRef.group === 'cert-manager.io' &&
      spec.secretName === body.tlsSecret && Array.isArray(spec.dnsNames) && spec.dnsNames.length === 1 && spec.dnsNames[0] === body.dnsName &&
      spec.duration === (p.validityDays * 24) + 'h' && spec.encodeUsagesInRequest === false &&
      Array.isArray(spec.usages) && spec.usages.length === 2 && spec.usages.includes('digital signature') && spec.usages.includes('server auth') &&
      only(spec.privateKey, 'algorithm', 'size', 'rotationPolicy') && spec.privateKey.rotationPolicy === 'Always' &&
      spec.privateKey.algorithm === algorithm.toUpperCase() && spec.privateKey.size === Number(size.replace(/^p/, ''));
  }

  function showResult(host, { issuer, certificate }, current) {
    const files = [issuer, certificate].map((item) => ({
      kind: item.kind, json: JSON.stringify(item, null, 2) + '\n',
    }));
    put(host, html`<h3 tabindex="-1">5. Review and download</h3>
      <p class="break">${certificate.spec.dnsNames[0]} · ${certificate.metadata.namespace} / ${certificate.metadata.name} · ${certificate.spec.duration}</p>
      <p>Review both files before deployment. Check that the Issuer is Ready before using the Certificate. This preview does not reserve the EAB credential or test connectivity.</p>
      ${files.map((file) => html`<details><summary>Review ${file.kind} JSON</summary><pre>${file.json}</pre></details>`)}
      <p role="alert" class="form-error"></p>
      <div class="form-actions">${files.map((file) => html`<button type="button" data-resource="${file.kind}">Download ${file.kind}</button>`)}
        <button type="button" data-done>Done</button></div>`);
    for (const file of files) {
      $('[data-resource="' + file.kind + '"]', host).onclick = () => {
        if (!current()) return;
        const error = $('.form-error', host);
        error.textContent = '';
        try {
          const link = document.createElement('a');
          link.download = file.kind.toLowerCase() + '.json';
          link.href = URL.createObjectURL(new Blob([file.json], { type: 'application/json' }));
          try { link.click(); } finally { URL.revokeObjectURL(link.href); }
        } catch { error.textContent = 'Could not start the download. Check browser download permissions and try again.'; }
      };
    }
    $('[data-done]', host).onclick = closeModal;
    $('h3', host).focus();
  }

  function open(data, keyChoices) {
    const { profile: p, ca, keys } = data || {};
    if (!eligible(p, ca)) return;
    const available = choices(p, keys, keyChoices);
    if (available.reason) return;
    const root = openModal(html`<h2 id="modal-title">Preview cert-manager resources</h2>
      <p class="break">${p.name} · ${p.environment} · ${p.validityDays} days<br><code>${p.directory}</code></p>
      <div id="cert-manager-form"></div><div id="cert-manager-result" class="break"></div>`, { wide: true });
    const form = $('#cert-manager-form', root);
    const result = $('#cert-manager-result', root);
    let revision = 0;
    const invalidate = () => {
      revision++;
      result.replaceChildren();
    };
    form.addEventListener('input', invalidate);
    form.addEventListener('change', invalidate);
    forms.mount(form, {
      id: 'cert-manager-preview', labelledBy: 'modal-title', columns: true, previewOnly: true,
      fields: fields(p, available), submit: 'Preview resources', onCancel: closeModal,
      async onSubmit(values) {
        invalidate();
        const submitted = revision;
        const current = () => revision === submitted && form.isConnected && V.current.data === data && eligible(p, ca);
        if (!current()) return forms.CANCELLED;
        if (!keys.some((k) => unused(k) && k.id === values.eabId))
          throw issue('Choose an unused EAB credential from this profile.', 'eabId');
        const body = await requestBody(values);
        if (!current()) return forms.CANCELLED;
        let preview;
        try { preview = await api.call('previewCertManager', { params: { id: p.id }, body }); }
        catch (error) {
          if (!current()) return forms.CANCELLED;
          throw refusal(error);
        }
        if (!current()) return forms.CANCELLED;
        if (!matches(preview, p, body)) throw issue('The resources do not match this request. Reload the profile and preview again.');
        return { preview, current };
      },
      onSuccess({ preview, current }) {
        if (current()) showResult(result, preview, current);
      },
    });
    $('#cert-manager-preview-dnsName', form).focus();
  }

  V.certManager = { panel: previewPanel, open };
})();
