// Sample data for the console's "?sample" view and the static public demo.
// Names are reserved example names and fingerprints are made up; nothing here describes a real
// system. The structures are exactly the ones api/openapi.yaml and internal/httpapi/views.go define,
// and tools check (web/brand/_review/check.mjs) compares them with what the real server returns.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});

  /** @param {number} now */
  V.sample = (now) => {
    const hour = 3600e3;
    const day = 24 * hour;
    const at = (offset) => new Date(now + offset).toISOString();
    const fp = (label) => {
      let seed = 2166136261;
      let out = '';
      for (let i = 0; i < 64; i++) {
        seed = Math.imul(seed ^ label.charCodeAt(i % label.length) ^ i, 16777619) >>> 0;
        out += '0123456789abcdef'[seed % 16];
      }
      return out;
    };

    // The public demo signs in as a viewer. As the server would, the fixture then allows no change.
    const changes = globalThis.document?.documentElement?.dataset?.publicDemo !== 'true';
    const admin = { id: 'usr_sample', name: 'sample-admin', role: 'admin', disabled: false, source: 'local' };
    const viewer = { id: 'usr_viewer', name: 'sample-viewer', role: 'viewer', disabled: false, source: 'local' };
    const session = { user: changes ? admin : viewer, csrfToken: 'sample', version: 'sample', serverTime: at(0),
      leafKeys: [{ value: 'rsa-3072', label: 'RSA 3072' }, { value: 'rsa-4096', label: 'RSA 4096' },
        { value: 'ecdsa-p256', label: 'ECDSA P-256' }, { value: 'ecdsa-p384', label: 'ECDSA P-384' }] };

    // ---- profiles ---------------------------------------------------------------------------
    const deviceCA = {
      id: 'ca_devices', name: 'Device CA', environment: 'staging', kind: 'root', status: 'active', activeGeneration: 1, notAfter: at(3000 * day),
      policy: { subject: 'Device CA', keyPolicy: 'rsa-3072', pathLength: 0, ekuTemplate: 'tls_client', keyUsages: ['digital_signature'],
        allowedNamePatterns: [], permittedDNSDomains: [], excludedDNSDomains: [], leafValidityDays: 90, caValidityDays: 3650, crlValidityDays: 7, expiryNoticeDays: 30 },
      generations: [{ generation: 1, serialNumber: '015ab8', active: true, notAfter: at(3000 * day),
        certificatePath: '/pki/ca_devices-g1.crt', crlPath: '/pki/ca_devices-g1.crl',
        issuerUrl: 'http://console.example.test/pki/ca_devices-g1.crt', crlUrl: 'http://console.example.test/pki/ca_devices-g1.crl',
        crlNumber: 125, crlThisUpdate: at(-day), crlNextUpdate: at(6 * day) }],
    };
    const caProfiles = [
      { id: 'ca_s1', name: 'Staging CA (sample)', source: 'acme', directoryUrl: 'https://acme.staging.example.test/directory', environment: 'staging', contactEmail: 'pki@example.test', allowLoopback: false, status: 'ok', abandonedOrders: 0, eabConfigured: false, eabRejected: false, accountRegistered: true,
        acmeEdit: { revision: fp('ca-revision'), tlsRootsPem: '', issuerRootsPem: '', directoryLocked: true } },
      { id: 'ca_s2', name: 'Production CA (sample)', source: 'acme', directoryUrl: 'https://acme.example.test/directory', environment: 'production', contactEmail: 'pki@example.test', allowLoopback: false, status: 'ok', abandonedOrders: 0, eabConfigured: false, eabRejected: false, accountRegistered: true,
        acmeEdit: { revision: fp('ca-production-revision'), tlsRootsPem: '', issuerRootsPem: '', directoryLocked: true } },
      { id: deviceCA.id, name: deviceCA.name, source: 'vernimp', environment: deviceCA.environment, directoryUrl: '', status: 'ok',
        allowLoopback: false, eabConfigured: false, eabRejected: false, accountRegistered: false },
    ];
    const dnsProfiles = [
      { id: 'dns_s1', name: 'Example DNS (sample)', provider: 'example-dns', environment: 'staging', zones: ['example.test'], allowLoopback: false, status: 'ok' },
      { id: 'dns_s2', name: 'Shop DNS (sample)', provider: 'example-dns', environment: 'production', zones: ['shop.example.test'], allowLoopback: false, status: 'ok' },
    ];
    const connectionProfiles = [
      { id: 'con_s1', name: 'Edge firewall (sample)', adapter: 'fortios', host: 'fw.example.test', port: 443, environment: 'staging', pins: [fp('fw-pin')], allowLoopback: false, status: 'ok', deviceIdentity: 'SAMPLE-DEVICE-0001', inUse: true },
      { id: 'con_s2', name: 'Branch firewall (sample)', adapter: 'fortios', host: 'branch.example.test', port: 443, environment: 'staging', pins: [fp('branch-pin')], allowLoopback: false, deviceIdentity: 'SAMPLE-DEVICE-0002', status: 'credential_rejected', statusDetail: 'The device answered 401: the API token was rejected.' },
      { id: 'con_vpn', name: 'VPN gateway (sample)', adapter: 'fortios', host: 'vpn.example.test', port: 443, environment: 'staging', pins: [fp('vpn-pin')], allowLoopback: false, status: 'ok', deviceIdentity: 'SAMPLE-DEVICE-0003', inUse: true, fromStore: { storeId: 'sst_sample', mount: 'secret', path: 'network/vpn', fields: { credential: 'token' } } },
      { id: 'con_s3', name: 'Application Proxy (sample)', adapter: 'entra-appproxy', host: '', port: 0, environment: 'production', pins: [], allowLoopback: false, status: 'ok', config: { tenant_id: '00000000-0000-4000-8000-000000000001', client_id: '00000000-0000-4000-8000-000000000002' }, credentialCertificateNotAfter: at(25 * 86400000) },
    ];
    const cloudCapabilities = { receives_private_key: true, async_external_actor: false, binding_affects_control_channel: false, requires_maintenance_window: false, binding_scope_shared: true, can_rollback: true, supports_dry_run: true, in_process: false, eventually_consistent_read_back: true };
    const cloudBinding = (description, params) => ({ kind: 'certificate', description, params, affects_control_channel: false, endpoint_optional: true, public_endpoint: true });
    const cloudField = (name, description, required = false, hint = '') => ({ name, description, required, type: 'string', ...(hint && { hint }) });
    const adapters = [
      {
        type: 'aws-acm',
        storeFields: ['access_key_id', 'secret_access_key'],
        sign_in: { credential: 'Access key', format: '{"access_key_id": "…", "secret_access_key": "…"}' },
        setup: ['Choose the region and the imported certificate to update.'],
        display_name: 'AWS Certificate Manager',
        binding_kinds: [cloudBinding('ACM certificate', ['certificate_arn', 'slot'])],
        config_schema: [
          cloudField('region', 'AWS region', true, 'Commercial regions only.'), cloudField('account_id', 'AWS account ID', true),
          cloudField('consumer_service', 'Service', false, 'Enter regional or cloudfront. Regional is used if you enter none.'), cloudField('role_arn', 'Role ARN', false, 'A role to assume through the STS endpoint of the region.'),
        ],
        capabilities: { ...cloudCapabilities, verification_propagation_delay_ns: 3600000000000, lossy_rollback_notice: 'VERNIMP cannot undo a first import or restore a certificate whose private key it does not hold.' },
        connection: {
          credential_kind: 'supplied_secret', environment: 'production', outbound_hosts: [], rejected_credential_cause: 'acm_authentication_failed',
          outbound_host_templates: [{ prefix: 'acm.', config_key: 'region', suffix: '.amazonaws.com' }, { prefix: 'sts.', config_key: 'region', suffix: '.amazonaws.com' }],
        },
      },
      {
        type: 'aws-secrets-manager',
        storeFields: ['access_key_id', 'secret_access_key'],
        sign_in: { credential: 'Access key', format: '{"access_key_id": "…", "secret_access_key": "…"}' },
        setup: ['Create a dedicated secret without a value and copy its full ARN.'],
        display_name: 'AWS Secrets Manager',
        binding_kinds: [cloudBinding('Secret ARN', ['secret_arn'])],
        config_schema: [
          cloudField('region', 'AWS region', true, 'Commercial regions only.'), cloudField('account_id', 'AWS account ID', true),
        ],
        capabilities: { ...cloudCapabilities, eventually_consistent_read_back: false, verification_propagation_delay_ns: 3600000000000, lossy_rollback_notice: 'VERNIMP cannot undo the first value or restore a version whose certificate and key it no longer holds.' },
        connection: {
          credential_kind: 'supplied_secret', environment: 'production', outbound_hosts: [], rejected_credential_cause: 'aws_secrets_authentication',
          outbound_host_templates: [{ prefix: 'secretsmanager.', config_key: 'region', suffix: '.amazonaws.com' }, { prefix: 'sts.', config_key: 'region', suffix: '.amazonaws.com' }],
        },
      },
      {
        type: 'azure-key-vault',
        storeFields: ['credential'],
        sign_in: { credential: 'Client secret' },
        setup: ['Use a dedicated application with access to the selected vault.'],
        display_name: 'Azure Key Vault',
        binding_kinds: [{
          ...cloudBinding('Vault certificate', ['certificate_name']),
          options: [{ name: 'option.pfx_encryption', label: 'PFX encryption', default: 'modern', values: ['modern', 'compatible'] }],
        }],
        config_schema: [
          cloudField('vault_name', 'Key Vault name', true), cloudField('tenant_id', 'Directory (tenant) ID', true),
          cloudField('client_id', 'Application (client) ID', true), cloudField('credential_kind', 'Credential type'),
        ],
        capabilities: { ...cloudCapabilities, verification_propagation_delay_ns: 86400000000000 },
        connection: {
          credential_kind: 'certificate_assertion', environment: 'production', outbound_hosts: ['login.microsoftonline.com'],
          alternative_credential_kinds: ['supplied_secret'], rejected_credential_cause: 'keyvault_authentication_failed',
          outbound_host_templates: [{ config_key: 'vault_name', suffix: '.vault.azure.net' }],
        },
      },
      {
        type: 'fortios',
        storeFields: ['credential'],
        sign_in: { port: 443, credential: 'API token' },
        setup: ['Use a dedicated API identity and verify the management certificate.'],
        display_name: 'FortiGate (FortiOS REST API)',
        binding_kinds: [
          { kind: 'system.global/admin-server-cert', description: 'Certificate of the administrative HTTPS listener (system global, admin-server-cert)', affects_control_channel: true, params: [], endpoint_optional: false },
          { kind: 'user.setting/auth-cert', description: 'Certificate of the authentication portal and the IKE SAML port (user setting, auth-cert)', affects_control_channel: false, params: [], endpoint_optional: true },
          { kind: 'user.saml/cert', description: 'SAML service-provider signing certificate (user saml, cert)', affects_control_channel: false, params: ['entry'], endpoint_optional: false, read_back_only: true },
          { kind: 'firewall.ssl-ssh-profile/server-cert', description: 'Server certificate of one SSL/SSH inspection profile (firewall ssl-ssh-profile, server-cert)', affects_control_channel: false, params: ['entry'], endpoint_optional: true },
        ],
        config_schema: [],
        capabilities: { receives_private_key: true, async_external_actor: false, binding_affects_control_channel: true, requires_maintenance_window: false, verification_propagation_delay_ns: 0, binding_scope_shared: true, can_rollback: true, supports_dry_run: true, in_process: false },
      },
      {
        type: 'entra-appproxy',
        setup: ['Use a separate application registration for each tenant. Review access before granting consent.'],
        display_name: 'Microsoft Entra Application Proxy',
        binding_kinds: [
          { kind: 'app_proxy_custom_domain', description: 'Published application', affects_control_channel: false, params: ['application_object_id'], endpoint_optional: false, endpoint_from_target: true, public_endpoint: true },
        ],
        config_schema: [
          { name: 'tenant_id', type: 'uuid', required: true, description: 'Directory (tenant) ID' },
          { name: 'client_id', type: 'uuid', required: true, description: 'Application (client) ID' },
        ],
        capabilities: { receives_private_key: true, async_external_actor: false, binding_affects_control_channel: false, requires_maintenance_window: false, verification_propagation_delay_ns: 900000000000, binding_scope_shared: false, can_rollback: true, supports_dry_run: true, in_process: false, eventually_consistent_read_back: true, can_confirm_upload_not_applied: true },
        connection: { credential_kind: 'certificate_assertion', environment: 'production', outbound_hosts: ['login.microsoftonline.com', 'graph.microsoft.com'] },
      },
    ];

    // ---- certificates and versions ----------------------------------------------------------
    const version = (certificate, number, issuedOffset, validDays) => ({
      id: `ver_${certificate}_${number}`,
      number,
      issuedAt: at(issuedOffset),
      notBefore: at(issuedOffset),
      notAfter: at(issuedOffset + validDays * day),
      fingerprint: fp(`${certificate}-${number}`),
      leafNames: { dnsNames: [`${certificate === 'prod' ? 'shop' : certificate}.example.test`] },
      serial: fp(`serial-${certificate}-${number}`).slice(0, 32),
    });
    const renewed = -2 * hour - 100e3;
    const versions = {
      crt_fw: [version('fw', 3, renewed, 90), version('fw', 2, renewed - 60 * day, 90), version('fw', 1, renewed - 120 * day, 90)],
      crt_vpn: [version('vpn', 2, -2 * hour - 100e3, 90), version('vpn', 1, -80 * day, 90)],
      crt_new: [],
      crt_prod: [version('prod', 1, -30 * day, 90)],
    };
    const baseCertificate = (id, name, names, extra = {}) => {
      const vs = versions[id];
      const profile = extra.environment === 'production' ? 1 : 0;
      const ca = caProfiles[profile], dns = dnsProfiles[profile];
      const starts = vs.length ? new Date(Date.parse(vs[0].notAfter) - 30 * day).toISOString() : null;
      return {
        id, name, names, templateId: 'default', createdAt: at(id === 'crt_fw' ? -125 * day : id === 'crt_vpn' ? -85 * day : -60 * day), environment: ca.environment, caProfile: ca.name, caProfileId: ca.id, dnsProfile: dns.name, dnsProfiles: [{ id: dns.id, name: dns.name }], keyPolicy: 'ecdsa-p256',
        renewBeforeDays: 0, paused: false, renewalTimingRange: vs.length ? { min: 15, max: 81, automaticOnly: false } : { min: 1, max: 365, automaticOnly: false },
        state: !vs.length ? 'not_issued' : Date.parse(vs[0].notAfter) <= now ? 'expired' : Date.parse(starts) <= now ? 'renewal_due' : 'valid',
        notAfter: vs.length ? vs[0].notAfter : null,
        // The API still emits a deprecated alias; no view reads it.
        renewAfter: starts, renewalStartsAt: starts, renewalSource: starts ? 'fraction' : '', renewalWindow: null,
        renewalOverrideDoesNotFit: false, renewalProblem: '', approvalNeededBy: null,
        currentVersion: vs.length, issuedAt: vs.length ? vs[0].issuedAt : null, verifiedBindings: 0, unprobedBindings: 0, failedBindings: 0, inProgressBindings: 0, notVerifiedBindings: 0, totalBindings: 0, pausedBindings: 0,
        // What the server judges for the lists: where it is used, what was seen there, and what happens next.
        servedNotAfter: null, lastCheckedAt: null, systems: [], status: { level: 'grey', code: vs.length ? 'unused' : 'not_issued' }, renewal: vs.length ? 'renew' : 'none', next: vs.length ? { kind: 'renew', at: starts } : { kind: 'none', at: null }, ...extra,
      };
    };

    // ---- deliveries -------------------------------------------------------------------------
    const endpoint = (bindingId, host, expected, served, extra = {}) => ({
      bindingId, host, port: 443, sni: host,
      configuredFingerprint: expected, configuredReadAt: at(-2 * hour),
      servedNames: served ? Object.values(versions).flat().find((v) => v.fingerprint === served)?.leafNames : null,
      servedFingerprint: served, servedNotAfter: served ? Object.values(versions).flat().find((v) => v.fingerprint === served)?.notAfter || null : null, checkedAt: served ? at(-2 * hour + 60e3) : null,
      fingerprintMatch: served ? served === expected : null,
      ...(served && { servedIssuer: 'CN=Staging issuing CA (sample),O=Example' }),
      chainResult: served ? 'trusted' : null,
      nameMatch: served ? true : null,
      ...extra,
    });
    const place = (bindingId, binding, kind, state, extra = {}) => ({
      bindingId, binding, kind, params: {}, controlChannel: kind.startsWith('system.global'), state, verifiable: true, previous: [], replaces: '', restoredUnverified: false, ...extra,
    });
    const delivery = (id, certificate, consumer, versionNumber, extra) => {
      const v = versions[certificate].find((x) => x.number === versionNumber);
      return {
        id, certificateId: certificate, certificateName: certificate === 'crt_fw' ? 'fw.example.test' : 'vpn.example.test',
        consumerId: consumer, consumerName: consumer === 'cns_fw' ? 'Edge firewall' : 'VPN gateway',
        versionId: v.id, versionNumber, versionFingerprint: v.fingerprint, jobId: 'job_' + id, stage: 'verified', state: 'succeeded',
        objectName: `vernimp-${certificate.slice(4)}-v${versionNumber}`, mode: 'deploy', previousBinding: {}, bindings: [], issuedAt: v.issuedAt,
        stagedAt: at(-2 * hour - 50e3), importedAt: at(-2 * hour - 30e3), boundAt: at(-2 * hour), verifiedAt: at(-2 * hour + 60e3), updatedAt: at(-2 * hour + 60e3),
        endpoints: [], rollbackEndpoints: [], failure: null, ...extra,
      };
    };
    const fwPlace = place('bnd_fw_admin', 'system.global/admin-server-cert', 'system.global/admin-server-cert', 'verified', { label: 'Administrative HTTPS listener', previous: ['vernimp-fw-v2'], replaces: 'vernimp-fw-v2' });
    const fwPortal = place('bnd_fw_auth', 'user.setting/auth-cert', 'user.setting/auth-cert', 'verified', { label: 'Authentication portal', previous: ['vernimp-fw-v2'], replaces: 'vernimp-fw-v2' });
    const fwDelivery = delivery('dep_fw3', 'crt_fw', 'cns_fw', versions.crt_fw[0].number, {
      bindings: [fwPlace, fwPortal], previousBinding: { 'user.setting/auth-cert': 'vernimp-fw-v2', 'system.global/admin-server-cert': 'vernimp-fw-v2' },
      endpoints: [fwPlace, fwPortal].map((p) => endpoint(p.bindingId, 'fw.example.test', versions.crt_fw[0].fingerprint, versions.crt_fw[0].fingerprint,
        { port: p === fwPlace ? 443 : 10428 })),
    });
    const vpnPlace = place('bnd_vpn_auth', 'user.setting/auth-cert', 'user.setting/auth-cert', 'bound', { label: 'Authentication portal', previous: ['vernimp-vpn-v1'], replaces: 'vernimp-vpn-v1' });
    const vpnEndpoint = endpoint('bnd_vpn_auth', 'vpn.example.test', versions.crt_vpn[0].fingerprint, versions.crt_vpn[1].fingerprint, { port: 10428 });
    const vpnAddress = `${vpnEndpoint.host}:${vpnEndpoint.port}`;
    const vpnEvidence = { endpoint: vpnAddress, expectedFingerprint: vpnEndpoint.configuredFingerprint, servedFingerprint: vpnEndpoint.servedFingerprint };
    const vpnDelivery = delivery('dep_vpn2', 'crt_vpn', 'cns_vpn', 2, {
      stage: 'bound', state: 'needs_attention', verifiedAt: null, bindings: [vpnPlace],
      error: `The endpoint ${vpnAddress} served another certificate after the change.`,
      failure: { code: 'served_other_certificate', summary: `After the change the system still served a different certificate than the one that was delivered (${vpnAddress}).`, severity: 'error', evidence: { ...vpnEvidence, endpoints: [vpnEvidence] } },
      previousBinding: { 'user.setting/auth-cert': 'vernimp-vpn-v1' },
      endpoints: [vpnEndpoint], updatedAt: at(-2 * hour + 70e3),
    });
    const deployments = [fwDelivery, vpnDelivery];

    const bindingView = (id, label, kind, certificate, deliveryView, vs) => ({
      deliveryWindowReview: fp(`window-${id}`), reviewToken: fp(`binding-${id}`),
      id, label, kind, params: {}, certificateId: certificate, certificateName: certificate === 'crt_fw' ? 'fw.example.test' : 'vpn.example.test',
      endpoints: deliveryView ? deliveryView.endpoints.filter((e) => e.bindingId === id) : [endpoint(id, 'host.example.test', '', null)], verification: 'probe',
      delivered: !!deliveryView, deployment: deliveryView || null, forceRenew: { allowed: changes }, rollback: { allowed: changes }, versions: vs,
    });
    const consumerBase = (id, name, connection, extra = {}) => ({
      id, name, connectionProfileId: id === 'cns_fw' ? 'con_s1' : 'con_vpn', adapter: 'FortiGate (FortiOS REST API)', adapterType: 'fortios', environment: 'staging', connection,
      paused: false, attention: null, attentionCause: null, capabilities: ['Receives the private key.', 'Some places change the certificate of the connection VERNIMP uses to manage it.'],
      verificationNote: 'Only the check made by this server sets Verified. It proves which certificate the listener serves, not that a sign-in over it works.', ...extra,
    });
    const validVersions = (id) => versions[id].filter((v) => Date.parse(v.notAfter) > now);
    const consumers = [consumerBase('cns_fw', 'Edge firewall', 'fw.example.test:443'), consumerBase('cns_vpn', 'VPN gateway', 'vpn.example.test:443', { attention: 'A delivery stopped and needs a person.', attentionCause: vpnDelivery.failure })];
    const consumerDetail = (id) => {
      const base = item(consumers, id);
      const bindings =
        id === 'cns_fw'
          ? fwDelivery.bindings.map((p) => bindingView(p.bindingId, p.label, p.kind, 'crt_fw', fwDelivery, validVersions('crt_fw')))
          : [bindingView('bnd_vpn_auth', 'Certificate of the authentication portal and the IKE SAML port (user setting, auth-cert)', 'user.setting/auth-cert', 'crt_vpn', vpnDelivery, validVersions('crt_vpn'))];
      return {
        ...base, bindings,
        actions: {
          remove: { allowed: false, reason: 'This system has a place and recorded deliveries. Pause scheduling to stop future deliveries.' },
          move: { allowed: false, reason: 'Keep this system on its original connection. Prepare a replacement for another destination.' },
          preview: { allowed: changes }, deploy: { allowed: changes }, redeploy: { allowed: changes },
          retry: id === 'cns_vpn' ? { allowed: changes } : { allowed: false, reason: 'No step has failed.' },
          rollback: { allowed: changes },
        },
      };
    };

    const certificates = [
      baseCertificate('crt_fw', 'fw.example.test', ['fw.example.test'], { verifiedBindings: fwDelivery.bindings.length, totalBindings: fwDelivery.bindings.length,
        seen: 'right', servedNotAfter: versions.crt_fw[0].notAfter, lastCheckedAt: at(-2 * hour + 60e3), systems: [{ id: 'con_s1', name: 'Edge firewall' }], status: { level: 'green', code: 'ok' } }),
      baseCertificate('crt_vpn', 'vpn.example.test', ['vpn.example.test'], { totalBindings: 1, failedBindings: 1,
        servedNotAfter: versions.crt_vpn[1].notAfter, lastCheckedAt: at(-2 * hour + 60e3), systems: [{ id: 'con_vpn', name: 'VPN gateway' }], status: { level: 'red', code: 'failed' }, next: { kind: 'repair', at: null, about: 'delivery' } }),
      baseCertificate('crt_new', 'portal.example.test', ['portal.example.test', '*.portal.example.test']),
      baseCertificate('crt_prod', 'shop.example.test', ['shop.example.test'], { environment: 'production' }),
    ];
    // These devices hold their own keys. Issuance is recorded, installation is not.
    const profiles = ['scep', 'est'].map((protocol, index) => {
      const id = 'scp_' + protocol, label = index ? 'printer' : 'switch', host = label + '.example.test';
      const profile = { id, name: index ? 'Office printers' : 'Access switches', protocol, caId: deviceCA.id,
        issuer: 'vernimp', environment: 'staging', enabled: true, status: 'active',
        url: 'https://console.example.test' + (index ? ':8446/.well-known/est/' : '/scep/') + id,
        authorization: 'one_time', names: { dns: [host] }, keyTypes: ['rsa-3072'], keyUsages: ['digital_signature'], extendedKeyUsages: ['client_auth'],
        validityDays: 90, allowRenewal: true, renewalDays: 30, maxPerHour: 60, pending: 0, challengeSet: false,
        caFingerprint: fp('device-ca'), caFingerprintOf: 'issuing_ca', ...(!index && { raExpiresAt: at(365 * day) }) };
      const certificateId = 'crt_' + label;
      versions[certificateId] = [version(label, 1, -(index + 1) * day, 90)];
      certificates.push(baseCertificate(certificateId, host, [host], { source: protocol, scepProfileId: id,
        createdAt: at(-(index + 1) * day - 60e3),
        enrollmentProtocol: protocol, enrollmentProfile: { id, name: profile.name }, deviceState: 'in_order',
        caProfileId: deviceCA.id, caProfile: deviceCA.name, dnsProfile: '', dnsProfiles: [], keyDeliveryRestricted: true,
        renewalSource: '', renewAfter: null, renewalStartsAt: null, keyPolicy: 'rsa-3072', renewal: 'by_client', next: { kind: 'by_client', at: null } }));
      return profile;
    });
    const certificateRows = certificates.map((c) => ({ ...c, category: c.enrollmentProtocol ? 'devices' : 'services',
      ...(versions[c.id].length && { serial: versions[c.id][0].serial }) }));
    const services = certificateRows.filter((c) => c.category === 'services');
    const devices = certificateRows.filter((c) => c.category === 'devices').map(
      ({ id, name, names, environment, caProfile, serial, enrollmentProfile, enrollmentProtocol, issuedAt, notAfter, deviceState }) =>
        ({ id, name, names, environment, caProfile, serial, enrollmentProfile, enrollmentProtocol, issuedAt, notAfter, deviceState }));
    const counts = { total: certificateRows.length, services: services.length, devices: devices.length, devicesIssued: devices.length,
      deviceStates: { in_order: devices.length, ending: 0, ended: 0, waiting: 0, revoked: 0 },
      deviceProfiles: devices.map((d) => ({ profile: d.enrollmentProfile, protocol: d.enrollmentProtocol, devices: 1,
        states: { in_order: 1, ending: 0, ended: 0, waiting: 0, revoked: 0 }, issued: 1, renewed: 0 })) };
    const sighting = {
      id: 'sight_archive', sourceId: 'network_scan', place: '192.0.2.18:443', host: '192.0.2.18', port: 443, protocol: 'tls',
      names: ['archive.example.test'], issuer: 'CN=Office CA', serial: 'ae0418', firstSeen: at(-day), lastSeen: at(-hour),
      notBefore: at(-320 * day), notAfter: at(45 * day), fingerprint: fp('archive'), spkiFingerprint: fp('archive-key'),
      keyType: 'RSA', keyBits: 3072, signatureAlgorithm: 'SHA256-RSA', chainResult: 'trusted', presentedCerts: 2,
      nameMatches: null, selfSigned: false, findings: [], match: { status: 'unmanaged', certificates: [] },
    };
    // A copy on disk and a separate network observation of the same archive certificate.
    const hostFiles = [
      ['archive', 'Archive server', [['/etc/archive/fullchain.pem', 'observed']]],
      ['backup', 'Backup server', [['/srv/backup/archive.pem', 'permission_denied'], ['/srv/backup/bundle.pem', 'contains_private_key']]],
    ];
    const sightings = [sighting];
    const sshHosts = hostFiles.map(([key, name, entries], index) => {
      const id = 'ssh_' + key, host = key + '.example.test', checked = at(-hour / 2);
      const files = entries.map(([path, outcome]) => {
        if (outcome === 'contains_private_key') return { path, outcome, checked };
        const stale = outcome !== 'observed', lastSuccess = stale ? at(-day) : checked, sightingId = 'sight_file_' + key;
        sightings.push({ ...sighting, id: sightingId, sourceId: 'ssh_files', protocol: 'ssh-file', host, port: 0,
          place: 'ssh-file://' + id + path, fileState: stale ? 'stale' : 'current', lastSeen: lastSuccess, chainResult: '', presentedCerts: 0 });
        return { path, outcome, checked, lastSuccess, sightingId, stale };
      });
      return { id, name, host, port: 22, username: 'inventory', paths: files.map((f) => f.path), files,
        hostKey: 'SHA256:' + (index ? 'B' : 'A').repeat(42) + 'A', paused: false, intervalSeconds: 3600, nextRun: at(hour / 2), revision: 1 };
    });
    const certificateDetail = (id) => {
      const c = item(certificates, id);
      return {
        ...c, category: c.enrollmentProtocol ? 'devices' : 'services', ...(c.enrollmentProtocol && { requesterKey: true }),
        approval: null, versions: versions[id].map((v) => { const live = placesOf(id).filter((p) => p.servedVersion === v.number).length; return { ...v, ownedAcme: !c.enrollmentProtocol, ...(live && { use: { live } }) }; }), deployments: deployments.filter((d) => d.certificateId === id),
        actions: { forceRenew: { allowed: changes && !c.keyDeliveryRestricted }, retryOrder: { allowed: changes && !c.keyDeliveryRestricted }, issue: changes && !c.keyDeliveryRestricted ? { allowed: versions[id].length === 0 || !validVersions(id).length, reason: 'Only an administrator can issue, and only while no valid version exists.' } : { allowed: false } },
      };
    };

    // ---- jobs, alerts, audit ----------------------------------------------------------------
    const jobs = [
      { id: 'job_dep_vpn2', kind: 'deploy', subjectType: 'deployment', subjectId: 'dep_vpn2', state: 'needs_attention', error: vpnDelivery.error, cause: vpnDelivery.failure, createdAt: at(-2 * hour - 60e3), updatedAt: at(-2 * hour + 70e3), nextRunAt: null, approvalId: '' },
      { id: 'job_dep_fw3', kind: 'deploy', subjectType: 'deployment', subjectId: 'dep_fw3', state: 'succeeded', createdAt: at(-2 * hour - 90e3), updatedAt: at(-2 * hour + 60e3), nextRunAt: null, approvalId: '' },
      { id: 'job_iss_fw3', kind: 'issue', subjectType: 'certificate', subjectId: 'crt_fw', state: 'succeeded', createdAt: at(renewed - 40e3), updatedAt: at(renewed), nextRunAt: null, approvalId: '' },
      { id: 'job_iss_prod', kind: 'issue', subjectType: 'certificate', subjectId: 'crt_prod', state: 'succeeded', createdAt: at(-30 * day - 60e3), updatedAt: at(-30 * day), nextRunAt: null, approvalId: 'apr_s2' },
    ].map((job) => ({ ...job, approvalQuestion: null }));
    const steps = (state) => [
      { name: 'stage', state: 'succeeded', outcome: 'succeeded', attempts: 1, intentAt: at(-2 * hour - 50e3), finishedAt: at(-2 * hour - 45e3) },
      { name: 'import', state: 'succeeded', outcome: 'succeeded', attempts: 1, intentAt: at(-2 * hour - 40e3), finishedAt: at(-2 * hour - 30e3) },
      { name: 'bind', state: 'succeeded', outcome: 'succeeded', attempts: 1, intentAt: at(-2 * hour - 10e3), finishedAt: at(-2 * hour) },
      state === 'failed'
        ? { name: 'verify', state: 'failed_terminal', outcome: 'failed_terminal', error: vpnDelivery.error, attempts: 3, intentAt: at(-2 * hour + 10e3), finishedAt: at(-2 * hour + 70e3) }
        : { name: 'verify', state: 'succeeded', outcome: 'succeeded', attempts: 1, intentAt: at(-2 * hour + 10e3), finishedAt: at(-2 * hour + 60e3) },
    ];
    const alerts = [
      { id: 'alt_1', severity: 'error', objectType: 'consumer', objectId: 'cns_vpn', objectName: 'VPN gateway', title: 'Delivery failed', page: 'consumers/cns_vpn', pageName: 'system', nextStep: 'Open the system, read the cause of the latest delivery and correct it. Then retry the delivery.', condition: 'deploy_failed:crt_vpn', state: 'open', message: vpnDelivery.error, cause: { code: 'deploy_failed', summary: vpnDelivery.error, severity: 'error', evidence: { detail: vpnDelivery.error } }, occurrences: 3, openedAt: at(-2 * hour + 70e3), updatedAt: at(-1 * hour), closedAt: null },
    ];
    const approvalAlert = { id: 'alt_2', severity: 'warning', objectType: 'certificate', objectId: 'crt_prod', objectName: 'shop.example.test', certificateId: 'crt_prod', certificateName: 'shop.example.test', title: 'Issuance needs approval', page: 'certificates/crt_prod', pageName: 'certificate', nextStep: 'Open the certificate to review the first order.', condition: 'approval_due', state: 'closed', message: 'The first order needed approval.', cause: { code: 'approval_due', summary: 'The first order needed approval.', severity: 'warning', evidence: { detail: 'The first order needed approval.', certificateId: 'crt_prod', certificateName: 'shop.example.test' } }, occurrences: 1, openedAt: at(-30 * day - hour), updatedAt: at(-30 * day - 60e3), closedAt: at(-30 * day - 60e3) };
    alerts.unshift(approvalAlert);
    // One row for each cause, with the alerts and jobs that belong to it.
    const [failed] = alerts.filter((a) => a.state === 'open');
    const incidents = [
      { id: 'consumer:cns_vpn:crt_vpn:failed', level: 'red', installation: false, hidden: false, failed: true, urgent: false, title: failed.title, summary: vpnDelivery.failure.summary, cause: vpnDelivery.failure, nextStep: failed.nextStep, page: failed.page, pageName: failed.pageName,
        object: { type: 'consumer', id: 'cns_vpn', name: 'VPN gateway' }, certificates: [{ id: 'crt_vpn', name: 'vpn.example.test', endsAt: versions.crt_vpn[1].notAfter, failed: true }], systems: [{ id: 'con_vpn', name: 'VPN gateway' }],
        firstEnd: versions.crt_vpn[1].notAfter, since: failed.openedAt, nextAttemptAt: null, alerts: [{ id: failed.id, condition: failed.condition, title: failed.title, objectType: failed.objectType, objectId: failed.objectId }], jobs: [{ id: 'job_dep_vpn2', kind: 'deploy' }] },
      { id: 'certificate:crt_new:not_issued', level: 'amber', installation: false, hidden: false, failed: false, urgent: false, title: 'portal.example.test is not issued yet', summary: 'Its first certificate is missing.', cause: { code: 'certificate_not_issued', summary: 'Its first certificate is missing. Issue it now.', severity: 'warning', evidence: {} },
        nextStep: 'Issue it, then deliver it to its systems.', page: 'certificates/crt_new', pageName: 'certificate', object: { type: 'certificate', id: 'crt_new', name: 'portal.example.test' }, certificates: [{ id: 'crt_new', name: 'portal.example.test', endsAt: null, failed: false }],
        systems: [], firstEnd: null, since: null, nextAttemptAt: null, alerts: [], jobs: [] },
    ];
    const finishedJobs = jobs.filter((j) => j.id === 'job_dep_fw3').map((j) => ({ ...j,
      result: { category: 'services', certificate: { id: 'crt_fw', name: 'fw.example.test' }, versionId: fwDelivery.versionId, system: { id: 'con_s1', name: 'Edge firewall' }, seenAt: at(-2 * hour + 60e3) } }));
    const entry = (seq, offset, action, objectType, objectId, objectName, outcome = 'ok', detail = {}) => ({ seq, at: at(offset), actor: 'sample-admin', action, objectType, objectId, objectName, outcome, detail });
    const entries = [
      entry(6, -2 * hour + 70e3, 'deployment.needs_attention', 'deployment', 'dep_vpn2', 'dep_vpn2', 'failed', { reason: 'fingerprint mismatch' }),
      entry(5, -2 * hour - 90e3, 'deployment.requested', 'deployment', 'dep_fw3', 'dep_fw3'),
      entry(4, renewed, 'certificate.issued', 'certificate', 'crt_fw', 'fw.example.test'),
      entry(3, -125 * day, 'certificate.created', 'certificate', 'crt_fw', 'fw.example.test'),
      entry(2, -130 * day, 'ca_profile.created', 'ca_profile', 'ca_s1', 'Staging CA (sample)'),
      entry(1, -140 * day, 'user.created', 'user', 'usr_sample', 'sample-admin'),
    ];

    const approvals = [
      { id: 'apr_s1', kind: 'standing', state: 'active', action: '', objects: [], certificateId: 'crt_prod', caProfileId: 'ca_s2', bindingIds: [], actions: ['renew', 'retry'], reason: 'Sample: unattended renewal', createdBy: 'sample-admin', createdAt: at(-21 * day), expiresAt: at(45 * day), usedAt: null, usedBy: '', revokedAt: null, revokedBy: '' },
      { id: 'apr_s2', kind: 'single_use', state: 'used', action: 'issue', objects: [{ type: 'certificate', id: 'crt_prod' }], certificateId: '', caProfileId: '', bindingIds: [], actions: [], reason: 'Sample: first order', createdBy: 'sample-admin', createdAt: at(-30 * day - 120e3), expiresAt: at(-30 * day + hour - 120e3), usedAt: at(-30 * day - 60e3), usedBy: 'job_iss_prod', revokedAt: null, revokedBy: '' },
    ].map((a) => ({ ...a, revokeName: 'shop.example.test', createdByName: 'sample-admin', revokedByName: '', supersededBy: '' }));
    const limits = { singleUse: { defaultMinutes: 60, maximumMinutes: 1440 }, standing: { defaultMinutes: null, maximumMinutes: null } };
    const noNeed = (action) => ({ action, production: false, productionObjects: [], required: 'none', covered: false, coveredBy: '', coveredByKind: '', named: [], places: [], message: '', limits });
    const lists = {
      mcpSettings: { enabled: false, endpoint: 'https://console.example.test/mcp', labApprovalRequired: true, productionApprovalRequired: true, directoryVerificationDays: 7 },
      mcpTokens: { tokens: [
        { id: 'mcpt_sample', name: 'Certificate inventory', userId: session.user.id, userName: session.user.name, role: session.user.role,
          createdBy: session.user.id, createdByName: session.user.name, createdAt: at(-3 * day), lastUsedAt: at(-hour), expiresAt: null, revokedAt: null, directory: false, directoryVerifiedUntil: null, scopes: [], beforeScopes: true },
        { id: 'mcpt_reads', name: 'Weekly report', userId: session.user.id, userName: session.user.name, role: session.user.role, scopes: ['certificates:read', 'systems:read', 'work:read'], beforeScopes: false,
          createdBy: session.user.id, createdByName: session.user.name, createdAt: at(-2 * day), lastUsedAt: null, expiresAt: at(88 * day), revokedAt: null, directory: false, directoryVerifiedUntil: null },
        { id: 'mcpt_acts', name: 'Renewal assistant', userId: session.user.id, userName: session.user.name, role: session.user.role, scopes: ['certificates:read', 'certificates:renew', 'work:read', 'work:retry'], beforeScopes: false,
          createdBy: session.user.id, createdByName: session.user.name, createdAt: at(-2 * day), lastUsedAt: null, expiresAt: null, revokedAt: null, directory: false, directoryVerifiedUntil: null },
        { id: 'mcpt_revoked', name: 'Old automation', userId: session.user.id, userName: session.user.name, role: session.user.role,
          createdBy: session.user.id, createdByName: session.user.name, createdAt: at(-13 * day), lastUsedAt: at(-3 * day), expiresAt: at(day), revokedAt: at(-2 * day), directory: false, directoryVerifiedUntil: null, scopes: ['certificates:read'], beforeScopes: false },
      ] },
      approvals: { approvals, limits, objectLabels: { 'certificate:crt_prod': 'shop.example.test', 'ca_profile:ca_s2': 'Production CA (sample)' } },
      hosts: { hosts: [] },
      certificatesElsewhere: { choices: [{ hostId: '', covers: 'service', value: 'nps', name: 'Network Policy Server (RADIUS)', by: admin.name, at: at(-3 * day), count: 2 }], selfRenewing: [{ id: 'entra_connector', name: 'Microsoft Entra private network connector', quietOn: [] }] },
      updates: { state: 'Ready to check', installedVersion: 'sample', changedAt: '0001-01-01T00:00:00Z', lastCheck: '0001-01-01T00:00:00Z', nextCheck: '0001-01-01T00:00:00Z', daily: false, tokenConfigured: false, repository: '', hold: { active: false, since: '0001-01-01T00:00:00Z', effects: [] } },
      notificationKinds: { kinds: [] }, notificationChannels: { channels: [] }, notificationRules: { rules: [] }, notificationOutbox: { messages: [] }, overviewMail: { sends: [], mail: null },
      customerReports: { provider: { revision: 1, name: 'Example Services', contact: 'Service desk', email: 'service@example.test', phone: '', website: 'https://example.test', logoType: '', logo: '' },
        reports: [{ id: 'crp_sample', revision: 1, customer: 'Example Customer', scope: 'names', domains: ['example.test'], language: 'en', timeZone: 'Europe/Vienna', showTargets: false, own: false, paper: 'a4', annex: false,
          delivery: { frequency: 'monthly', day: 1, channelId: 'nch_sample', recipients: ['it@example.test'], sendUnexplained: false },
          certificates: certificates.length, partial: 0, teamMissing: false, sends: [] }], keepDays: 1095, recordsFrom: at(-400 * day) },
      backupStatus: { lastBackup: null, ageSeconds: null },
      monitoringStatus: {
        heartbeat: { enabled: false, urlConfigured: false, intervalMinutes: 5, failureSuffix: '/fail', result: '' },
        metrics: { enabled: false, includeCertificateNames: false },
      },
      dnsProviders: { providers: [{ id: 'example-dns', common: true, displayName: 'Example DNS (sample)', tested: 'Sample provider. Nothing is contacted.', labOnly: false, fields: [{ name: 'api_token', description: 'API token', hint: 'The token needs permission to add and remove TXT records.', secret: true, required: true }] }, { id: 'sample-dns', displayName: 'Sample DNS (sample)', labOnly: false, fields: [{ name: 'api_token', description: 'API token', hint: 'The token needs permission to edit the zone.', secret: true, required: true }] }] },
      caCatalogue: { publicationOrigin: 'http://vernimp.example.test', entries: [{ id: 'example-ca', name: 'Example CA (sample)', directoryUrl: 'https://acme.staging.example.test/directory', eab: 'optional', environment: 'staging', docsUrl: 'https://example.test/acme', eabHelp: 'Your account at the CA shows both.', notes: '' }] },
      caProfiles: { caProfiles, retired: [] }, dnsProfiles: { dnsProfiles, retired: [] }, connectionProfiles: { connectionProfiles }, adapters: { adapters },
      certificates: { certificates: certificateRows, counts }, scepProfiles: { profiles, attempts: [], estAvailable: true, serverAddressSet: true, intuneNames: false },
      issuingRevocations: { revocations: [] },
      discoverySSHHosts: { items: sshHosts }, discoverySummary: { total: sightings.length, byFinding: {}, expiredInUse: 0 }, monitorEndpoints: { endpoints: [] }, certificatesElsewhere: { choices: [] },
      consumers: { consumers: consumers.map((c) => ({ ...c, lastDeliveryAt: deployments.find((d) => d.consumerId === c.id).updatedAt })) }, deployments: { deployments }, jobs: { jobs }, finishedJobs: { jobs: finishedJobs, total: finishedJobs.length, all: finishedJobs.length, next: '' }, alerts: { alerts }, incidents: { incidents, count: incidents.length },
      users: { users: [admin, { id: 'usr_op', name: 'sample-operator', role: 'operator', disabled: false, source: 'local' }] },
      ldapConfig: { directory: { mode: 'ad_upn', transport: 'ldaps', servers: [], groups: [] }, version: 0, active: false, directorySessionMinutes: 60, bindCredentialSet: false, testedAt: null, canActivate: false },
      signInConfig: { protocol: 'oidc', loginLabel: '', roleSources: { appRoles: true, groupMapping: false, groups: [] }, tenantId: '', clientId: '', localSignIn: 'break_glass_only', directorySessionMinutes: 60, active: false, redirectUri: 'https://console.example.test/api/v1/auth/entra/callback', redirectUriIsIpAddress: false, redirectUriHostAllowed: true, certificate: null, prepared: null, testedAt: null, canActivate: false },
      secretStores: { secretStores: [{ id: 'sst_sample', name: 'OpenBao (sample)', address: 'https://bao.example.test:8200', trustedRootsPem: '', namespace: '', roleId: 'sample', revision: 1, usedBy: [{ kind: 'connection_profile', id: 'con_vpn', name: 'VPN gateway (sample)' }] }] },
      blackouts: { blackouts: [{ id: 'blk_s1', name: 'Year end (sample)', reason: 'No changes while the accounts are closed', startsAt: at(5 * day), endsAt: at(9 * day), starts: at(5 * day).slice(0, 16), ends: at(9 * day).slice(0, 16), timeZone: 'UTC', allSystems: true, systems: [], revision: 1, state: 'upcoming', effects: [] }] },
      audit: { entries, chainHead: fp('head') },
      policy: { autoRollback: true, redelivery: true, redeliveryAttempts: 10, continueHeld: true, inspectDays: 7, renewalAttempts: 8, renewalSpacingMinutes: 60, dnsFixedDelaySeconds: 60, backupMaxAgeDays: 7, approvalNoticeDays: 7, expiryAlertDays: 14, renewalSharePercent: 0 },
      health: { status: 'ok', version: 'sample', serverTime: at(0), bootstrapRequired: false, internalCaFingerprint: fp('internal-ca'), instanceId: 'inst_sample0000000000000000', consoleNamesWithoutCertificate: [],
        clockOffset: { seconds: 0, uncertaintySeconds: 1, observedAt: at(-hour) } },
    };

    /** What GET /systems says about a connection: its places and whether the last check saw the right certificate there. */
    const systemOf = (p) => {
      const uses = consumers.filter((c) => c.connectionProfileId === p.id).map((c) => consumerDetail(c.id));
      const places = uses.flatMap((c) => c.bindings.flatMap((b) => (b.endpoints.length ? b.endpoints : [null]).map((e) => {
        const served = e && b.versions.find((v) => v.fingerprint === e.servedFingerprint);
        return { bindingId: b.id, label: b.label, ...(e && { endpoint: `${e.host}:${e.port}`, serverName: e.sni }), certificate: { id: b.certificateId, name: b.certificateName }, system: { id: p.id, name: c.name }, consumerId: c.id,
          seen: !e?.checkedAt || !e.servedFingerprint ? 'never' : !served ? 'other' : served === b.versions[0] ? 'right' : 'old', currentVersion: b.versions[0]?.number || 0, servedVersion: served?.number || 0,
          servedNotAfter: e?.servedNotAfter || null, checkedAt: e?.checkedAt || null, attemptedAt: e?.checkedAt || null, chainResult: e?.chainResult || '', nameMatch: e?.nameMatch, installed: 'unknown', installedVersion: 0, installedAt: null };
      })));
      const failed = p.status !== 'ok' || deployments.some((d) => d.state === 'needs_attention' && uses.some((c) => c.id === d.consumerId));
      const seen = ['other', 'old', 'never', 'right'].find((word) => places.some((x) => x.seen === word));
      const status = failed && places.length ? ['red', 'failed'] : !places.length ? ['grey', 'unused'] : seen === 'right' ? ['green', 'ok'] : seen === 'never' ? ['grey', 'not_seen'] : ['amber', 'not_right'];
      const place = ['red', 'amber'].includes(status[0]) && places.find((x) => ['old', 'other'].includes(x.seen));
      const first = places.filter((x) => x.servedNotAfter).sort((a, b) => a.servedNotAfter.localeCompare(b.servedNotAfter))[0];
      return { id: p.id, name: uses[0]?.name || p.name, type: adapters.find((a) => a.type === p.adapter).display_name, via: 'direct', ...(p.host && { address: `${p.host}:${p.port}` }), environment: p.environment, paused: false,
        status: { level: status[0], code: status[1] }, ...(seen && { seen }), ...(place && { place }), certificates: new Set(places.map((x) => x.certificate.id)).size, servedNotAfter: first?.servedNotAfter || null, lastCheckedAt: first?.checkedAt || null,
        consumers: uses.map(({ id, name }) => ({ id, name })), connectionId: p.id, places, incidents: [] };
    };

    const placesOf = (id) => connectionProfiles.flatMap((p) => systemOf(p).places).filter((x) => x.certificate.id === id);

    function item(rows, id) {
      const row = rows.find((entry) => entry.id === id);
      if (!row) throw new V.api.ApiError('There is no matching record in the sample data.', { status: 404, sample: true });
      return row;
    }

    // Answers a searched, filtered or sorted list as the server does, over the few sample rows.
    const asked = (name, query) => {
      const rows = lists[name][name === 'audit' ? 'entries' : 'jobs'];
      const field = { created: 'createdAt', updated: 'updatedAt', next: 'nextRunAt', subject: 'subjectId', time: 'seq', result: 'outcome', object: 'objectName' };
      const by = query.sort.replace('-', '');
      const words = (query.q || '').toLowerCase().split(/\s+/).filter(Boolean);
      const found = rows.filter((row) => words.every((word) => JSON.stringify(row).toLowerCase().includes(word)) &&
        (!query.state || row.state === query.state) && (!query.kind || row.kind === query.kind) &&
        (!query.result || V.history.resultKey(row) === query.result) && (!query.since || (row.createdAt || row.at) >= query.since))
        .sort((a, b) => String(a[field[by] || by] ?? '').localeCompare(String(b[field[by] || by] ?? ''), 'en', { numeric: true }));
      if (query.sort.startsWith('-')) found.reverse();
      return { ...lists[name], [name === 'audit' ? 'entries' : 'jobs']: found, total: found.length, all: rows.length, next: '' };
    };

    const handler = (name, params, query) => {
      if (name === 'discoverySightings') {
        const { q = '', match, finding, expiresBy } = query || {};
        const found = sightings.filter((x) => (!match || ['outside', x.match.status].includes(match)) && !finding && (!expiresBy || x.notAfter <= expiresBy)
          && q.toLowerCase().split(/\s+/).every((part) => [x.host, x.place, ...x.names, x.issuer, x.serial].some((v) => v.toLowerCase().includes(part))));
        const sort = query?.sort || '-seen', field = { name: 'names', seen: 'lastSeen', expires: 'notAfter', first: 'firstSeen' }[sort.replace(/^-/, '')] || sort.replace(/^-/, '');
        found.sort((a, b) => String(a[field]).localeCompare(String(b[field])) * (sort.startsWith('-') ? -1 : 1));
        return { items: found, more: false, total: found.length, all: sightings.length, next: '' };
      }
      if (query?.sort) return asked(name, query);
      switch (name) {
        case 'certificatesOf': return params.category === 'devices' ? { certificates: [], devices, counts } : { certificates: services, counts };
        case 'discoverySighting': return item(sightings, params.id);
        case 'issuingCa': return item([deviceCA], params.id);
        case 'caPolicy': {
          const ca = item([deviceCA], params.id);
          const { ekuTemplate, keyUsages, allowedNamePatterns, leafValidityDays, crlValidityDays, expiryNoticeDays } = ca.policy;
          return { revision: 1, history: [], policy: { ekuTemplate, keyUsages, allowedNamePatterns, leafValidityDays, crlValidityDays, expiryNoticeDays },
            limits: { serverAuth: { allowed: true }, clientAuth: { allowed: true }, days: 3000, endsAt: ca.notAfter, endsFirst: { name: ca.name, own: true }, names: [] } };
        }
        case 'caChangePlan': {
          const { id, name, environment, kind, generations: [g] } = item([deviceCA], params.id);
          const generationId = id + '-g1';
          return { id, name, environment, asOf: at(0), incomplete: false, services: [],
            generations: [{ id: generationId, profileId: id, name, kind, generation: g.generation, active: true, incomplete: false,
              crlNextUpdate: g.crlNextUpdate, chain: [{ subject: 'CN=' + name, fingerprint: fp('device-ca'), notBefore: at(-650 * day), notAfter: g.notAfter }] }],
            certificates: devices.map((c) => ({ id: c.id, name: c.name, profileId: id, paused: false, archived: false,
              versions: versions[c.id].map(({ id, number, fingerprint, notBefore, notAfter }) => ({ id, number, generationId, fingerprint, notBefore, notAfter, revoked: false })) })) };
        }
        case 'scepChallenges': return { challenges: [] };
        case 'scepProfile': return item(profiles, params.id);
        case 'scepRequests': {
          const profile = item(profiles, params.id);
          const c = certificates.find((row) => row.scepProfileId === profile.id);
          return { attempts: [], requests: [{ id: 'req_' + c.id, transactionId: fp(c.id), renewal: false, names: c.names,
            identity: { dnsNames: c.names }, subject: [], keyType: c.keyPolicy, keySha256: fp('key-' + c.id), state: 'issued',
            certificateId: c.id, versionId: versions[c.id][0].id, revoked: false, notAfter: c.notAfter,
            createdAt: c.createdAt, updatedAt: c.issuedAt }] };
        }
        case 'session': return session;
        case 'search': case 'searchMore': {
          const words = params.q.toLowerCase().split(/\s+/).filter(Boolean);
          const hex = params.q.toLowerCase().replace(/[\s:-]/g, ''), serial = hex.replace(/^0+/, '');
          const matchVersion = (id) => {
            if (!/^[a-f0-9]{8,64}$/.test(hex)) return;
            for (const { id: versionId, number, fingerprint, serial: issuedSerial } of versions[id]) {
              const matched = fingerprint.startsWith(hex) ? 'fingerprint'
                : serial.length >= 8 && issuedSerial.replace(/^0+/, '').startsWith(serial) ? 'serial' : '';
              if (matched) return { id: versionId, number, matched };
            }
          };
          const kinds = { certificate: certificates.map((c) => ({ id: c.id, name: c.name, detail: c.names[0], environment: c.environment, version: matchVersion(c.id) })),
            consumer: consumers.map((c) => ({ id: c.id, name: c.name, detail: c.adapter, environment: c.environment })),
            connection: connectionProfiles.map((p) => ({ id: p.id, name: p.name, detail: p.adapter, environment: p.environment })) };
          const groups = Object.entries(kinds).map(([kind, all]) => {
            const results = all.filter((r) => r.version || words.every((word) => [r.name, r.detail, r.environment].join(' ').toLowerCase().includes(word)));
            return { kind, total: results.length, results };
          }).filter((group) => group.total && (!params.kind || params.kind === group.kind));
          return { searched: Object.keys(kinds), groups };
        }
        case 'reportCertificates': {
          const bindings = consumers.flatMap((c) => consumerDetail(c.id).bindings);
          return { counts, certificates: certificateRows.map((c) => ({ ...c,
            bindingIds: bindings.filter((b) => b.certificateId === c.id).map((b) => b.id) })) };
        }
        case 'certificate': return { ...certificateDetail(params.id), places: placesOf(params.id) };
        case 'certificateWithDestinations': {
          const destinations = consumers.map((c) => consumerDetail(c.id)).filter((d) => {
            d.bindings = d.bindings.filter((b) => b.certificateId === params.id);
            return d.bindings.length;
          });
          return { ...certificateDetail(params.id), destinations, places: placesOf(params.id) };
        }
        case 'consumer': return consumerDetail(params.id);
        case 'systems': return { systems: connectionProfiles.map((p) => { const { places, incidents, ...row } = systemOf(p); return incidents[0] ? { ...row, incident: incidents[0] } : row; }) };
        case 'system': return systemOf(item(connectionProfiles, consumers.find((c) => c.id === params.id)?.connectionProfileId || params.id));
        case 'deployment': {
          const d = item(deployments, params.id);
          return { ...d, observations: [], actions: { rollback: { allowed: changes && d.state === 'needs_attention' }, checkUpload: { allowed: false }, retire: { allowed: false }, stop: { allowed: false } } };
        }
        case 'job': {
          const job = item(jobs, params.id);
          return { ...job, steps: job.kind === 'deploy' ? steps(job.state === 'succeeded' ? 'ok' : 'failed') : [] };
        }
        case 'approvalPreview': return noNeed(params?.action || '');
        case 'connectionPins': {
          const p = connectionProfiles.find((x) => x.id === params.id);
          return { pins: p ? p.pins : [], trustedRoots: false, trustedCertificates: [], approval: noNeed('pin_change') };
        }
        case 'dnsPlan': {
          const c = item(certificates, params.id), dns = item(dnsProfiles, c.dnsProfiles[0].id);
          return { cnamesChecked: false, problem: '', caaCheckedAt: at(-hour), caa: c.names.map((name) => ({ name, status: 'cannot_check', message: 'CAA requires a live DNS lookup.' })), domains: c.names.map((n) => ({ domain: n, names: [n], method: 'dns-01', challenge: '_acme-challenge.' + n.replace('*.', ''), record: '_acme-challenge.' + n.replace('*.', ''), viaCname: false, wildcardCname: '', profileId: dns.id, profile: dns.name, profileStatus: dns.status, zone: dns.zones[0], check: 'delay', delaySeconds: 60 })) };
        }
        case 'auditVerify': return { ok: true, rows: entries.length, brokenAt: 0, head: fp('head'), headSeq: entries.length };
        default:
          if (lists[name]) return lists[name];
          throw new V.api.ApiError('Sample data has no answer for this.', { sample: true });
      }
    };
    return { session, handler };
  };
})();
