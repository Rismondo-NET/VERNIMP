// The only module that talks to the server. Paths and shapes are those of api/openapi.yaml.
//
// Rules kept here so no view can break them:
//  - a secret is only ever a request body field; it is never put in a URL, a header, a log line,
//    an error message or browser storage;
//  - an answer that never came is "unreachable", an answer that is not JSON is a server fault,
//    and the server's own refusal text is passed on as given;
//  - HTTP 401 on a signed-in call tells the shell that the session ended, HTTP 429 carries the wait.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});

  const ENDPOINTS = Object.freeze({
    health: ['GET', '/api/v1/health'],
    bootstrap: ['POST', '/api/v1/bootstrap'],
    recoverAdmin: ['POST', '/api/v1/session/recover'],
    session: ['GET', '/api/v1/session'],
    signIn: ['POST', '/api/v1/session'],
    switchTenant: ['POST', '/api/v1/session/switch'],
    tenants: ['GET', '/api/v1/tenants'],
    createTenant: ['POST', '/api/v1/tenants/create'],
    renameTenant: ['POST', '/api/v1/tenants/rename'],
    setTenantState: ['POST', '/api/v1/tenants/state'],
    setTenantRetention: ['POST', '/api/v1/tenants/retention'],
    tenantContents: ['GET', '/api/v1/tenants/{id}/contents'],
    deleteTenant: ['POST', '/api/v1/tenants/delete'],
    setTenantDeletionWait: ['POST', '/api/v1/tenants/deletion-wait'],
    reviewTenantNetworks: ['POST', '/api/v1/tenants/networks/review'],
    setTenantNetworks: ['POST', '/api/v1/tenants/networks'],
    tenantConversion: ['GET', '/api/v1/tenant-conversion'],
    startTenantConversion: ['POST', '/api/v1/tenant-conversion'],
    signOutOthers: ['POST', '/api/v1/tenant-conversion/sign-out-others'],
    signOut: ['DELETE', '/api/v1/session'],
    setupGuide: ['GET', '/api/v1/setup-guide'],
    saveSetupGuide: ['PUT', '/api/v1/setup-guide'],
    finishSetupGuide: ['POST', '/api/v1/setup-guide/finish'],
    users: ['GET', '/api/v1/users'],
    accessPolicy: ['GET', '/api/v1/settings/access-policy'],
    confirmAgain: ['GET', '/api/v1/settings/confirm-again'],
    setConfirmAgain: ['PUT', '/api/v1/settings/confirm-again'],
    changeAccessPolicy: ['PUT', '/api/v1/settings/access-policy'],
    changePassword: ['POST', '/api/v1/session/password'],
    resetPassword: ['POST', '/api/v1/users/{id}/reset-password'],
    changeRole: ['POST', '/api/v1/users/{id}/role'],
    retireUser: ['POST', '/api/v1/users/{id}/retire'],
    deleteUser: ['POST', '/api/v1/users/{id}/delete'],
    teams: ['GET', '/api/v1/teams'],
    teamAccess: ['GET', '/api/v1/team-access'],
    portalOptions: ['GET', '/api/v1/requests/options'],
    portalRequests: ['GET', '/api/v1/requests'],
    portalRequest: ['GET', '/api/v1/requests/{id}'],
    submitPortalRequest: ['POST', '/api/v1/requests'],
    approvePortalRequest: ['POST', '/api/v1/requests/{id}/approve'],
    rejectPortalRequest: ['POST', '/api/v1/requests/{id}/reject'],
    createTeam: ['POST', '/api/v1/teams'],
    saveTeam: ['PUT', '/api/v1/teams/{id}'],
    setCertificateOwnerTeam: ['PUT', '/api/v1/certificates/{id}/owner-team'],
    setConsumerOwnerTeam: ['PUT', '/api/v1/consumers/{id}/owner-team'],
    setConnectionTeams: ['PUT', '/api/v1/connection-profiles/{id}/available-teams'],
    createUser: ['POST', '/api/v1/users'],
    userApprovals: ['GET', '/api/v1/users/{id}/approvals'],
    disableUser: ['POST', '/api/v1/users/{id}/disable'],
    enableUser: ['POST', '/api/v1/users/{id}/enable'],
    authOptions: ['GET', '/api/v1/auth/options?problem={problem}&directory={directory}'],
    reauthAdministration: ['POST', '/api/v1/auth/reauth'],
    consoleAddress: ['GET', '/api/v1/settings/console-address'],
    deviceAddresses: ['GET', '/api/v1/settings/device-addresses'],
    checkDeviceAddress: ['POST', '/api/v1/settings/device-addresses/check'],
    reviewDeviceAddresses: ['POST', '/api/v1/settings/device-addresses/review'],
    reauthDeviceAddresses: ['POST', '/api/v1/settings/device-addresses/reauth'],
    changeDeviceAddresses: ['PUT', '/api/v1/settings/device-addresses'],
    consoleNames: ['GET', '/api/v1/console/names'],
    setConsoleAddress: ['PUT', '/api/v1/settings/console-address'],
    mcpSettings: ['GET', '/api/v1/settings/mcp'],
    setMCPSettings: ['PUT', '/api/v1/settings/mcp'],
    reauthMCPSettings: ['POST', '/api/v1/settings/mcp/reauth'],
    mcpTokens: ['GET', '/api/v1/mcp/tokens'],
    createMCPToken: ['POST', '/api/v1/mcp/tokens'],
    reauthMCPToken: ['POST', '/api/v1/mcp/tokens/reauth'],
    setMCPTokenScopes: ['PUT', '/api/v1/mcp/tokens/{id}/scopes'],
    reauthMCPTokenScopes: ['POST', '/api/v1/mcp/tokens/{id}/scopes/reauth'],
    revokeMCPToken: ['DELETE', '/api/v1/mcp/tokens/{id}'],
    deleteMCPToken: ['POST', '/api/v1/mcp/tokens/{id}/delete'],
    reauthApproval: ['POST', '/api/v1/approvals/reauth'],
    signInFlow: ['GET', '/api/v1/auth/flows/{id}'],
    signInConfig: ['GET', '/api/v1/auth/entra/config'],
    ldapConfig: ['GET', '/api/v1/auth/ldap/config'],
    saveLDAPConfig: ['PUT', '/api/v1/auth/ldap/config'],
    testLDAPSignIn: ['POST', '/api/v1/auth/ldap/test'],
    activateLDAPSignIn: ['POST', '/api/v1/auth/ldap/activate'],
    deactivateLDAPSignIn: ['POST', '/api/v1/auth/ldap/deactivate'],
    removeLDAPSignIn: ['POST', '/api/v1/auth/ldap/remove'],
    tenantLDAPConfig: ['GET', '/api/v1/auth/ldap/tenant/config'],
    saveTenantLDAPConfig: ['PUT', '/api/v1/auth/ldap/tenant/config'],
    testTenantLDAPSignIn: ['POST', '/api/v1/auth/ldap/tenant/test'],
    activateTenantLDAPSignIn: ['POST', '/api/v1/auth/ldap/tenant/activate'],
    deactivateTenantLDAPSignIn: ['POST', '/api/v1/auth/ldap/tenant/deactivate'],
    removeTenantLDAPSignIn: ['POST', '/api/v1/auth/ldap/tenant/remove'],
    saveSignInConfig: ['PUT', '/api/v1/auth/entra/config'],
    prepareSignInCertificate: ['POST', '/api/v1/auth/entra/credential/prepare'],
    discardSignInCertificate: ['DELETE', '/api/v1/auth/entra/credential/prepared'],
    testSignIn: ['POST', '/api/v1/auth/entra/credential/test'],
    activateSignIn: ['POST', '/api/v1/auth/entra/credential/activate'],
    deactivateSignIn: ['POST', '/api/v1/auth/entra/deactivate'],
    caProfiles: ['GET', '/api/v1/ca-profiles'],
    updateCaProfile: ['PUT', '/api/v1/ca-profiles/{id}'],
    testCaProfile: ['POST', '/api/v1/ca-profiles/{id}/test'],
    deleteCaProfile: ['DELETE', '/api/v1/ca-profiles/{id}'],
    retireCaProfile: ['POST', '/api/v1/ca-profiles/{id}/retire'],
    caProfileRetirement: ['GET', '/api/v1/ca-profiles/{id}/retirement'],
    issuanceSettings: ['GET', '/api/v1/settings/issuance'],
    saveIssuanceSettings: ['PUT', '/api/v1/settings/issuance'],
    certificateTemplates: ['GET', '/api/v1/ca-profiles/{id}/templates'],
    createCertificateTemplate: ['POST', '/api/v1/ca-profiles/{id}/templates'],
    updateCertificateTemplate: ['PUT', '/api/v1/ca-profiles/{id}/templates/{templateId}'],
    deleteCertificateTemplate: ['DELETE', '/api/v1/ca-profiles/{id}/templates/{templateId}'],
    assignCertificateTemplates: ['POST', '/api/v1/ca-profiles/{id}/template-assignments'],
    createAdcsProfile: ['POST', '/api/v1/ca-profiles/adcs'],
    updateAdcsProfile: ['PUT', '/api/v1/ca-profiles/{id}/adcs'],
    adcsRevocationList: ['GET', '/api/v1/ca-profiles/{id}/adcs/revocation-list'],
    setAdcsRevocationList: ['PUT', '/api/v1/ca-profiles/{id}/adcs/revocation-list'],
    uploadAdcsRevocationList: ['POST', '/api/v1/ca-profiles/{id}/adcs/revocation-list/file'],
    recoverAdcsRequest: ['POST', '/api/v1/jobs/{id}/adcs-recovery'],
    createCaProfile: ['POST', '/api/v1/ca-profiles'],
    caCatalogue: ['GET', '/api/v1/ca-catalogue'],
    setCaEab: ['PUT', '/api/v1/ca-profiles/{id}/eab'],
    rootTrust: ['GET', '/api/v1/ca-profiles/{id}/trust'],
    changeRootTrust: ['POST', '/api/v1/ca-profiles/{id}/trust'],
    caReissue: ['GET', '/api/v1/ca-profiles/{id}/reissue'],
    startCAReissue: ['POST', '/api/v1/ca-profiles/{id}/reissue'],
    reviewCAReissue: ['POST', '/api/v1/ca-profiles/{id}/reissue/review'],
    reauthCAReissue: ['POST', '/api/v1/ca-profiles/{id}/reissue/reauth'],
    setCAReissueState: ['POST', '/api/v1/ca-reissues/{id}/state'],
    caReissues: ['GET', '/api/v1/ca-reissues'],
    startReplacement: ['POST', '/api/v1/ca-reissues'],
    reviewReplacement: ['POST', '/api/v1/ca-reissues/review'],
    reauthReplacement: ['POST', '/api/v1/ca-reissues/reauth'],
    replacement: ['GET', '/api/v1/ca-reissues/{id}'],
    resetCaProfile: ['POST', '/api/v1/ca-profiles/{id}/reset'],
    createIssuingRoot: ['POST', '/api/v1/issuing-cas'],
    createIssuingSubordinate: ['POST', '/api/v1/issuing-cas/subordinate'],
    issuingCa: ['GET', '/api/v1/issuing-cas/{id}'],
    caChangePlan: ['GET', '/api/v1/issuing-cas/{id}/change-plan'],
    enableCATemplateLogon: ['POST', '/api/v1/issuing-cas/{id}/template-logon'],
    activateIssuingRoot: ['POST', '/api/v1/issuing-cas/{id}/activate'],
    prepareIssuingRoot: ['POST', '/api/v1/issuing-cas/{id}/prepare-activation'],
    retryIssuingCrl: ['POST', '/api/v1/issuing-cas/{id}/retry-crl'],
    testIssuingAddresses: ['POST', '/api/v1/issuing-cas/{id}/test-addresses'],
    uploadIssuingCertificate: ['PUT', '/api/v1/issuing-cas/{id}/signed-certificate'],
    caPolicy: ['GET', '/api/v1/issuing-cas/{id}/policy'],
    reviewCAPolicy: ['POST', '/api/v1/issuing-cas/{id}/policy/review'],
    changeCAPolicy: ['PUT', '/api/v1/issuing-cas/{id}/policy'],
    issuingDraft: ['GET', '/api/v1/issuing-cas/{id}/draft'],
    discardIssuingDraft: ['DELETE', '/api/v1/issuing-cas/{id}/draft'],
    renewIssuingCa: ['POST', '/api/v1/issuing-cas/{id}/renewal'],
    issuingRevocations: ['GET', '/api/v1/issuing-cas/{id}/revocations'],
    revokeACMEVersion: ['POST', '/api/v1/certificates/{id}/versions/{versionId}/revoke-acme'],
    reportLeakedKey: ['POST', '/api/v1/certificates/{id}/versions/{versionId}/leaked-key'],
    withdrawLeakedKey: ['DELETE', '/api/v1/certificates/{id}/leaked-key'],
    revokeIssuingVersion: ['POST', '/api/v1/issuing-cas/{id}/revocations'],
    acmeProfiles: ['GET', '/api/v1/acme-profiles'],
    previewCertManager: ['POST', '/api/v1/acme-profiles/{id}/cert-manager'],
    createACMEProfile: ['POST', '/api/v1/acme-profiles'],
    activateACMEProfile: ['POST', '/api/v1/acme-profiles/{id}/activate'],
    acmeKeys: ['GET', '/api/v1/acme-profiles/{id}/eab'],
    createACMEKey: ['POST', '/api/v1/acme-profiles/{id}/eab'],
    revokeACMEKey: ['DELETE', '/api/v1/acme-profiles/{id}/eab/{key}'],
    acmeAccounts: ['GET', '/api/v1/acme-profiles/{id}/accounts'],
    renewACMEGrant: ['POST', '/api/v1/acme-profiles/{id}/accounts/{account}/renew-grant'],
    deactivateACMEAccount: ['POST', '/api/v1/acme-profiles/{id}/accounts/{account}/deactivate'],
    acmeOrders: ['GET', '/api/v1/acme-profiles/{id}/orders'],
    scepProfiles: ['GET', '/api/v1/scep-profiles'],
    scepProfile: ['GET', '/api/v1/scep-profiles/{id}'],
    createSCEPProfile: ['POST', '/api/v1/scep-profiles'],
    updateSCEPProfile: ['PUT', '/api/v1/scep-profiles/{id}'],
    deleteSCEPProfile: ['DELETE', '/api/v1/scep-profiles/{id}'],
    grantSCEPProfile: ['POST', '/api/v1/scep-profiles/{id}/grant'],
    revokeSCEPGrant: ['DELETE', '/api/v1/scep-profiles/{id}/grant'],
    rotateSCEPChallenge: ['POST', '/api/v1/scep-profiles/{id}/challenge'],
    replaceSCEPIntuneCertificate: ['POST', '/api/v1/scep-profiles/{id}/intune-certificate'],
    getSCEPIntuneScript: ['GET', '/api/v1/scep-profiles/{id}/intune-script'],
    connectSCEPIntune: ['PUT', '/api/v1/scep-profiles/{id}/intune-connection'],
    checkSCEPIntune: ['POST', '/api/v1/scep-profiles/{id}/intune-check'],
    readSCEPIntuneProfiles: ['POST', '/api/v1/scep-profiles/{id}/intune-profiles'],
    newSCEPIntuneMark: ['POST', '/api/v1/scep-profiles/{id}/intune-mark'],
    confirmSCEPIntuneAssignments: ['POST', '/api/v1/scep-profiles/{id}/intune-assignments'],
    scepChallenges: ['GET', '/api/v1/scep-profiles/{id}/challenges'],
    createSCEPChallenge: ['POST', '/api/v1/scep-profiles/{id}/challenges'],
    revokeSCEPChallenge: ['DELETE', '/api/v1/scep-profiles/{id}/challenges/{challenge}'],
    scepRequests: ['GET', '/api/v1/scep-profiles/{id}/requests'],
    approveSCEPRequest: ['POST', '/api/v1/scep-profiles/{id}/requests/{request}/approve'],
    denySCEPRequest: ['POST', '/api/v1/scep-profiles/{id}/requests/{request}/deny'],
    resumeSCEPProfile: ['POST', '/api/v1/scep-profiles/{id}/resume'],
    setSCEPWithoutLabel: ['PUT', '/api/v1/scep-profiles/{id}/without-label'],
    recordSCEPRevocation: ['POST', '/api/v1/scep-profiles/{id}/requests/{request}/revoked'],
    registrationCertificates: ['GET', '/api/v1/ca-profiles/{id}/registration-certificates'],
    prepareCSR: ['POST', '/api/v1/csr-requests'],
    csrRequest: ['GET', '/api/v1/csr-requests/{id}'],
    signCSR: ['POST', '/api/v1/csr-requests/{id}/sign'],
    dnsProfiles: ['GET', '/api/v1/dns-profiles'],
    setDnsZones: ['PUT', '/api/v1/dns-profiles/{id}/zones'],
    deleteDnsProfile: ['DELETE', '/api/v1/dns-profiles/{id}'],
    retireDnsProfile: ['POST', '/api/v1/dns-profiles/{id}/retire'],
    moveDnsCertificates: ['POST', '/api/v1/dns-profiles/{id}/replacement'],
    dnsProfileRetirement: ['GET', '/api/v1/dns-profiles/{id}/retirement'],
    dnsProviders: ['GET', '/api/v1/dns-providers'],
    testDnsProfile: ['POST', '/api/v1/dns-profiles/{id}/test'],
    acknowledgeDnsTestCleanup: ['POST', '/api/v1/dns-profiles/{id}/test-cleanup'],
    createDnsProfile: ['POST', '/api/v1/dns-profiles'],
    setDnsCredential: ['PUT', '/api/v1/dns-profiles/{id}/credential'],
    connectionProfiles: ['GET', '/api/v1/connection-profiles'],
    connectionPins: ['GET', '/api/v1/connection-profiles/{id}/pins'],
    setConnectionPins: ['PUT', '/api/v1/connection-profiles/{id}/pins'],
    replaceDevice: ['POST', '/api/v1/connection-profiles/{id}/replacement'],
    reviewTrustedRoots: ['POST', '/api/v1/connection-profiles/{id}/trusted-roots/review'],
    setTrustedRoots: ['PUT', '/api/v1/connection-profiles/{id}/trusted-roots'],
    createConnectionProfile: ['POST', '/api/v1/connection-profiles'],
    inspectConnectionCertificate: ['POST', '/api/v1/connection-profiles/inspect-certificate'],
    updateConnectionProfile: ['PATCH', '/api/v1/connection-profiles/{id}'],
    deleteConnectionProfile: ['DELETE', '/api/v1/connection-profiles/{id}'],
    setConnectionCredential: ['PUT', '/api/v1/connection-profiles/{id}/credential'],
    adapters: ['GET', '/api/v1/adapters'],
    certificates: ['GET', '/api/v1/certificates'],
    search: ['GET', '/api/v1/search?q={q}'],
    searchMore: ['GET', '/api/v1/search?q={q}&kind={kind}&limit=50&offset={offset}'],
    certificateInventory: ['GET', '/api/v1/certificates?include=archived'],
    certificatesOf: ['GET', '/api/v1/certificates?category={category}'],
    certificateInventoryOf: ['GET', '/api/v1/certificates?include=archived&category={category}'],
    archiveCertificate: ['PUT', '/api/v1/certificates/{id}/archived'],
    certificateDeletion: ['GET', '/api/v1/certificates/{id}/deletion'],
    reauthCertificateDeletion: ['POST', '/api/v1/certificates/{id}/deletion/reauth'],
    deleteCertificate: ['POST', '/api/v1/certificates/{id}/deletion'],
    reviewCertificateChange: ['POST', '/api/v1/certificates/{id}/change/review'],
    changeCertificate: ['POST', '/api/v1/certificates/{id}/change'],
    reauthCertificateChange: ['POST', '/api/v1/certificates/{id}/change/reauth'],
    reportCertificates: ['GET', '/api/v1/certificates?include=binding_ids&category=services'],
    createCertificate: ['POST', '/api/v1/certificates'],
    certificate: ['GET', '/api/v1/certificates/{id}'],
    certificateWithDestinations: ['GET', '/api/v1/certificates/{id}?include=destinations'],
    createManualCertificate: ['POST', '/api/v1/certificates/manual'],
    manualCertificate: ['GET', '/api/v1/certificates/{id}/manual'],
    generateManualCSR: ['POST', '/api/v1/certificates/{id}/manual/requests'],
    downloadManualCSR: ['GET', '/api/v1/certificates/{id}/manual/requests/{requestId}'],
    uploadManualCertificate: ['POST', '/api/v1/certificates/{id}/manual/requests/{requestId}'],
    cancelManualCSR: ['DELETE', '/api/v1/certificates/{id}/manual/requests/{requestId}'],
    reauthBundle: ['POST', '/api/v1/certificates/{id}/versions/{versionId}/bundle/reauth'],
    downloadBundle: ['POST', '/api/v1/certificates/{id}/versions/{versionId}/bundle'],
    dnsPlan: ['GET', '/api/v1/certificates/{id}/dns-plan'],
    refreshCAA: ['POST', '/api/v1/certificates/{id}/dns-plan/caa'],
    previewDnsPlan: ['POST', '/api/v1/dns-plan'],
    backupStatus: ['GET', '/api/v1/backup-status'],
    createBackup: ['POST', '/api/v1/backups'],
    monitoringStatus: ['GET', '/api/v1/settings/monitoring'],
    setHeartbeat: ['PUT', '/api/v1/settings/heartbeat'],
    setMetricsSettings: ['PUT', '/api/v1/settings/metrics'],
    rotateMetricsToken: ['POST', '/api/v1/settings/metrics-token'],
    revokeMetricsToken: ['DELETE', '/api/v1/settings/metrics-token'],
    acknowledgeRestore: ['POST', '/api/v1/restore/acknowledge'],
    hosts: ['GET', '/api/v1/hosts'],
    discoverySources: ['GET', '/api/v1/discovery/sources'],
    setDiscoveryNetworks: ['PUT', '/api/v1/discovery/networks'],
    discoveryManaged: ['GET', '/api/v1/discovery/managed'],
    discoverySummary: ['GET', '/api/v1/discovery/summary'],
    discoverySightings: ['GET', '/api/v1/discovery/sightings'],
    discoverySighting: ['GET', '/api/v1/discovery/sightings/{id}'],
    monitorEndpoints: ['GET', '/api/v1/discovery/monitored-endpoints'],
    monitorEndpoint: ['GET', '/api/v1/discovery/monitored-endpoints/{id}?before={before}'],
    createMonitorEndpoint: ['POST', '/api/v1/discovery/monitored-endpoints'],
    removeMonitorEndpoint: ['DELETE', '/api/v1/discovery/monitored-endpoints/{id}'],
    updateMonitorEndpoint: ['PUT', '/api/v1/discovery/monitored-endpoints/{id}'],
    probeMonitorEndpoint: ['POST', '/api/v1/discovery/monitored-endpoints/{id}/probe'],
    claimMonitorEndpoint: ['POST', '/api/v1/discovery/sightings/{id}/monitor'],
    monitorPolicy: ['GET', '/api/v1/discovery/monitor-policy'],
    saveMonitorPolicy: ['PUT', '/api/v1/discovery/monitor-policy'],
    discoverySSHHosts: ['GET', '/api/v1/discovery/ssh-hosts'],
    createSSHHost: ['POST', '/api/v1/discovery/ssh-hosts'],
    updateSSHHost: ['PUT', '/api/v1/discovery/ssh-hosts/{id}'],
    deleteSSHHost: ['DELETE', '/api/v1/discovery/ssh-hosts/{id}'],
    replaceSSHKey: ['POST', '/api/v1/discovery/ssh-hosts/{id}/replace-key'],
    runSSHHost: ['POST', '/api/v1/discovery/ssh-hosts/{id}/run'],
    discoveryScanJobs: ['GET', '/api/v1/discovery/scan-jobs'],
    createDiscoveryScan: ['POST', '/api/v1/discovery/scan-jobs'],
    updateDiscoveryScan: ['PUT', '/api/v1/discovery/scan-jobs/{id}'],
    deleteDiscoveryScan: ['DELETE', '/api/v1/discovery/scan-jobs/{id}'],
    runDiscoveryScan: ['POST', '/api/v1/discovery/scan-jobs/{id}/run'],
    discoveryScanRun: ['GET', '/api/v1/discovery/scan-runs/{id}'],
    discoveryCTWatches: ['GET', '/api/v1/discovery/ct-watches'],
    createDiscoveryCTWatch: ['POST', '/api/v1/discovery/ct-watches'],
    updateDiscoveryCTWatch: ['PUT', '/api/v1/discovery/ct-watches/{id}'],
    deleteDiscoveryCTWatch: ['DELETE', '/api/v1/discovery/ct-watches/{id}'],
    pollDiscoveryCT: ['POST', '/api/v1/discovery/ct-watches/{id}/poll'],
    ctIssuances: ['GET', '/api/v1/discovery/ct-watches/{id}/issuances'],
    acknowledgeCT: ['PUT', '/api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement'],
    undoCTAcknowledgement: ['DELETE', '/api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement'],
    createDiscoveryCTSource: ['POST', '/api/v1/discovery/ct-sources'],
    updateDiscoveryCTSource: ['PUT', '/api/v1/discovery/ct-sources/{id}'],
    discoveryPolicy: ['GET', '/api/v1/discovery/policy'],
    setDiscoveryPolicy: ['PUT', '/api/v1/discovery/policy'],
    claimDiscovery: ['POST', '/api/v1/discovery/sightings/{id}/claim'],
    removeDiscoveryDraft: ['DELETE', '/api/v1/discovery/sightings/{id}/claim/draft'],
    importDiscoveryKey: ['POST', '/api/v1/discovery/sightings/{id}/import-key'],
    host: ['GET', '/api/v1/hosts/{id}'],
    hostCertificateReview: ['GET', '/api/v1/hosts/{id}?include=certificate_matches'],
    hostServiceSteps: ['GET', '/api/v1/hosts/{id}?include=service_steps'],
    hostInventory: ['GET', '/api/v1/hosts/{id}/inventory'],
    inspectHost: ['POST', '/api/v1/hosts/{id}/inspect'],
    adcsDirectory: ['GET', '/api/v1/hosts/{id}/adcs-directory'],
    readAdcsDirectory: ['POST', '/api/v1/hosts/{id}/adcs-directory'],
    hostCertificateElsewhereOptions: ['GET', '/api/v1/hosts/{id}/certificates-elsewhere'],
    certificatesElsewhere: ['GET', '/api/v1/certificates-elsewhere'],
    setCertificatesElsewhere: ['PUT', '/api/v1/certificates-elsewhere'],
    renameHost: ['PUT', '/api/v1/hosts/{id}/display-name'],
    setHostRoles: ['POST', '/api/v1/hosts/{id}/windows-roles'],
    setHostMode: ['POST', '/api/v1/hosts/{id}/mode'],
    setHostAgentUpdatePolicy: ['POST', '/api/v1/hosts/{id}/agent-update-policy'],
    updateHostAgent: ['POST', '/api/v1/hosts/{id}/agent-update'],
    createLinuxPFXPassword: ['POST', '/api/v1/hosts/{id}/pkcs12-passwords'],
    setAutomaticAgentUpdates: ['POST', '/api/v1/hosts/automatic-agent-updates'],
    productionAgentUpdates: ['GET', '/api/v1/settings/production-agent-updates'],
    releaseProductionAgentSlot: ['POST', '/api/v1/settings/production-agent-updates/release-slot'],
    setProductionAgentUpdates: ['POST', '/api/v1/settings/production-agent-updates'],
    clearProductionAgentUpdateHalt: ['POST', '/api/v1/settings/production-agent-updates/clear-halt'],
    reinstateHost: ['POST', '/api/v1/hosts/{id}/reinstate'],
    updates: ['GET', '/api/v1/updates'],
    heldExpiryWarnings: ['GET', '/api/v1/updates/expiry-warnings'],
    setUpdatePolicy: ['PUT', '/api/v1/updates/policy'],
    updatesCheck: ['POST', '/api/v1/updates/check'],
    updatesPrepare: ['POST', '/api/v1/updates/prepare'],
    updatesCancel: ['POST', '/api/v1/updates/cancel'],
    updatesInstall: ['POST', '/api/v1/updates/install'],
    reauthInstall: ['POST', '/api/v1/updates/install/reauth'],
    createEnrolment: ['POST', '/api/v1/hosts/enrolments'],
    hostEnrollmentCodes: ['GET', '/api/v1/hosts/enrollment-codes'],
    createHostEnrollmentCode: ['POST', '/api/v1/hosts/enrollment-codes'],
    revokeHostEnrollmentCode: ['DELETE', '/api/v1/hosts/enrollment-codes/{id}'],
    deleteHostEnrollmentCode: ['DELETE', '/api/v1/hosts/enrollment-codes/{id}/record'],
    confirmHost: ['POST', '/api/v1/hosts/{id}/confirm'],
    rejectHost: ['POST', '/api/v1/hosts/{id}/reject'],
    revokeHost: ['POST', '/api/v1/hosts/{id}/revoke'],
    deleteHost: ['POST', '/api/v1/hosts/{id}/delete'],
    systemSetups: ['GET', '/api/v1/system-setups'],
    createSystemSetup: ['POST', '/api/v1/system-setups'],
    checkSystemSetup: ['POST', '/api/v1/system-setups/check'],
    systemSetup: ['GET', '/api/v1/system-setups/{id}'],
    updateSystemSetup: ['PUT', '/api/v1/system-setups/{id}'],
    removeSystemSetup: ['DELETE', '/api/v1/system-setups/{id}'],
    continueSystemSetup: ['POST', '/api/v1/system-setups/{id}/continue'],
    connectionInventory: ['POST', '/api/v1/connection-profiles/{id}/inventory'],
    connectionCertificate: ['GET', '/api/v1/connection-profiles/{id}/credential-certificate'],
    prepareConnectionCertificate: ['POST', '/api/v1/connection-profiles/{id}/credential-certificate/prepare'],
    preparedConnectionCertificate: ['GET', '/api/v1/connection-profiles/{id}/credential-certificate/prepared'],
    discardConnectionCertificate: ['DELETE', '/api/v1/connection-profiles/{id}/credential-certificate/prepared'],
    activateConnectionCertificate: ['POST', '/api/v1/connection-profiles/{id}/credential-certificate/activate'],
    testConnection: ['POST', '/api/v1/connection-profiles/{id}/test-connection'],
    notificationKinds: ['GET', '/api/v1/notification-channel-kinds'],
    notificationChannels: ['GET', '/api/v1/notification-channels'],
    createNotificationChannel: ['POST', '/api/v1/notification-channels'],
    updateNotificationChannel: ['PUT', '/api/v1/notification-channels/{id}'],
    deleteNotificationChannel: ['DELETE', '/api/v1/notification-channels/{id}'],
    testNotificationChannel: ['POST', '/api/v1/notification-channels/{id}/test'],
    notificationRules: ['GET', '/api/v1/notification-rules'],
    createNotificationRule: ['POST', '/api/v1/notification-rules'],
    updateNotificationRule: ['PUT', '/api/v1/notification-rules/{id}'],
    overviewMail: ['GET', '/api/v1/overview-mail'],
    sendOverviewMail: ['POST', '/api/v1/overview-mail/send'],
    customerReports: ['GET', '/api/v1/customer-reports'],
    createCustomerReport: ['POST', '/api/v1/customer-reports'],
    updateCustomerReport: ['PUT', '/api/v1/customer-reports/{id}'],
    deleteCustomerReport: ['DELETE', '/api/v1/customer-reports/{id}'],
    customerReport: ['GET', '/api/v1/customer-reports/{id}/report'],
    saveCustomerReportNote: ['POST', '/api/v1/customer-reports/{id}/note'],
    sendCustomerReport: ['POST', '/api/v1/customer-reports/{id}/send'],
    saveReportRetention: ['PUT', '/api/v1/customer-reports/retention'],
    saveReportProvider: ['PUT', '/api/v1/customer-reports/provider'],
    deleteNotificationRule: ['DELETE', '/api/v1/notification-rules/{id}'],
    notificationOutbox: ['GET', '/api/v1/notification-outbox'],
    issue: ['POST', '/api/v1/certificates/{id}/issue'],
    forceRenew: ['POST', '/api/v1/certificates/{id}/force-renew'],
    renameCertificate: ['PUT', '/api/v1/certificates/{id}/name'],
    reauthCertificateRename: ['POST', '/api/v1/certificates/{id}/name/reauth'],
    setRenewalTiming: ['PUT', '/api/v1/certificates/{id}/renewal-timing'],
    pauseCertificate: ['PUT', '/api/v1/certificates/{id}/paused'],
    incidents: ['GET', '/api/v1/incidents'],
    repair: ['GET', '/api/v1/repairs'],
    continueRepair: ['POST', '/api/v1/repairs'],
    systems: ['GET', '/api/v1/systems'],
    system: ['GET', '/api/v1/systems/{id}'],
    consumers: ['GET', '/api/v1/consumers'],
    removeConsumer: ['DELETE', '/api/v1/consumers/{id}'],
    archiveConsumer: ['POST', '/api/v1/consumers/{id}/archive'],
    renameConsumer: ['PUT', '/api/v1/consumers/{id}/name'],
    previewDeliveryWindow: ['GET', '/api/v1/consumers/{id}/delivery-window?days={days}&startUtc={startUtc}&endUtc={endUtc}&timeZone={timeZone}'],
    previewPlaceWindow: ['GET', '/api/v1/consumers/{id}/delivery-window?days={days}&startUtc={startUtc}&endUtc={endUtc}&timeZone={timeZone}&place={place}'],
    setDeliveryWindow: ['PUT', '/api/v1/consumers/{id}/delivery-window'],
    secretStores: ['GET', '/api/v1/secret-stores'],
    createSecretStore: ['POST', '/api/v1/secret-stores'],
    changeSecretStore: ['PUT', '/api/v1/secret-stores/{id}'],
    reauthSecretStore: ['POST', '/api/v1/secret-stores/{id}/reauth'],
    deleteSecretStore: ['DELETE', '/api/v1/secret-stores/{id}'],
    testSecretStore: ['POST', '/api/v1/secret-stores/{id}/test'],
    blackouts: ['GET', '/api/v1/blackouts'],
    previewBlackout: ['POST', '/api/v1/blackouts/preview'],
    createBlackout: ['POST', '/api/v1/blackouts'],
    changeBlackout: ['PUT', '/api/v1/blackouts/{id}'],
    deleteBlackout: ['DELETE', '/api/v1/blackouts/{id}?revision={revision}'],
    moveConsumer: ['POST', '/api/v1/consumers/{id}/move'],
    deviceRequestOptions: ['POST', '/api/v1/device-requests/options'],
    deviceRequests: ['GET', '/api/v1/device-requests'],
    submitDeviceRequest: ['POST', '/api/v1/device-requests'],
    decideDeviceRequest: ['POST', '/api/v1/device-requests/{id}/decision'],
    createConsumer: ['POST', '/api/v1/consumers'],
    consumer: ['GET', '/api/v1/consumers/{id}'],
    probeBinding: ['POST', '/api/v1/consumers/{id}/bindings/{bindingId}/probe'],
    setBindingEndpoints: ['PUT', '/api/v1/consumers/{id}/bindings/{bindingId}/endpoints'],
    // The first setup of one binding (ui-contract.md): a read-only check on the host, its result, a
    // read-only review of the start, and the start itself with a fresh confirmation.
    bindingPreflight: ['POST', '/api/v1/consumers/{id}/bindings/{bindingId}/preflights'],
    bindingPreflightResult: ['GET', '/api/v1/consumers/{id}/bindings/{bindingId}/preflights/{jobId}'],
    bindingInitializationPreview: ['POST', '/api/v1/consumers/{id}/bindings/{bindingId}/initialization/preview'],
    bindingInitialization: ['POST', '/api/v1/consumers/{id}/bindings/{bindingId}/initialization'],
    reauthBindingInitialization: ['POST', '/api/v1/consumers/{id}/bindings/{bindingId}/initialization/reauth'],
    removeBinding: ['DELETE', '/api/v1/consumers/{id}/bindings/{bindingId}'],
    previewBindingSwitch: ['POST', '/api/v1/consumers/{id}/bindings/{bindingId}/switch-preview'],
    switchBinding: ['PUT', '/api/v1/consumers/{id}/bindings/{bindingId}/certificate'],
    createBinding: ['POST', '/api/v1/consumers/{id}/bindings'],
    preview: ['POST', '/api/v1/consumers/{id}/preview'],
    importOnly: ['POST', '/api/v1/consumers/{id}/import'],
    rollback: ['POST', '/api/v1/consumers/{id}/rollback'],
    deploy: ['POST', '/api/v1/consumers/{id}/deploy'],
    redeploy: ['POST', '/api/v1/consumers/{id}/redeploy'],
    pauseConsumer: ['PUT', '/api/v1/consumers/{id}/paused'],
    approvals: ['GET', '/api/v1/approvals'],
    createApproval: ['POST', '/api/v1/approvals'],
    approvalPreview: ['POST', '/api/v1/approvals/preview'],
    revokeApproval: ['POST', '/api/v1/approvals/{id}/revoke'],
    confirmStandingApproval: ['POST', '/api/v1/approvals/{id}/confirm'],
    reauthStandingApproval: ['POST', '/api/v1/approvals/{id}/confirm/reauth'],
    cleanup: ['GET', '/api/v1/cleanup'],
    setCleanup: ['PUT', '/api/v1/cleanup'],
    reviewCleanup: ['POST', '/api/v1/cleanup/review'],
    reauthCleanup: ['POST', '/api/v1/cleanup/reauth'],
    eraseExpiredKeys: ['POST', '/api/v1/certificates/{id}/expired-keys/erase'],
    retention: ['GET', '/api/v1/retention'],
    setRetention: ['PUT', '/api/v1/retention'],
    policy: ['GET', '/api/v1/policy'],
    setPolicy: ['PUT', '/api/v1/policy'],
    renewalDefault: ['GET', '/api/v1/policy/renewal-default'],
    setRenewalDefault: ['PUT', '/api/v1/policy/renewal-default'],
    deployments: ['GET', '/api/v1/deployments'],
    deployment: ['GET', '/api/v1/deployments/{id}'],
    retryDeployment: ['POST', '/api/v1/deployments/{id}/retry'],
    rollbackDeployment: ['POST', '/api/v1/deployments/{id}/rollback'],
    retireDeployment: ['POST', '/api/v1/deployments/{id}/retire'],
    stopDeployment: ['POST', '/api/v1/deployments/{id}/stop'],
    resolveUpload: ['POST', '/api/v1/deployments/{id}/upload-resolution'],
    jobs: ['GET', '/api/v1/jobs'],
    finishedJobs: ['GET', '/api/v1/jobs?finished=automatic&since={since}'],
    job: ['GET', '/api/v1/jobs/{id}'],
    retryJob: ['POST', '/api/v1/jobs/{id}/retry'],
    reviewOrderClosure: ['POST', '/api/v1/jobs/{id}/close/review'],
    closeOrder: ['POST', '/api/v1/jobs/{id}/close'],
    runJobNow: ['POST', '/api/v1/jobs/{id}/run-now'],
    alerts: ['GET', '/api/v1/alerts'],
    clearAlerts: ['POST', '/api/v1/alerts/clear'],
    resumeDeviceEnrollment: ['POST', '/api/v1/alerts/{id}/resume-enrollment'],
    installationAlerts: ['GET', '/api/v1/installation/alerts'],
    serverSettings: ['GET', '/api/v1/server-settings'],
    reviewServerSettings: ['POST', '/api/v1/server-settings/review'],
    saveServerSettings: ['PUT', '/api/v1/server-settings'],
    confirmServerSettings: ['POST', '/api/v1/server-settings/confirm'],
    revertServerSettings: ['POST', '/api/v1/server-settings/revert'],
    installationConfirmAgain: ['GET', '/api/v1/installation/confirm-again'],
    setInstallationConfirmAgain: ['PUT', '/api/v1/installation/confirm-again'],
    installationBackup: ['GET', '/api/v1/installation/backup'],
    setInstallationBackup: ['PUT', '/api/v1/installation/backup'],
    createInstallationBackup: ['POST', '/api/v1/installation/backups'],
    releaseInstallation: ['POST', '/api/v1/installation/restore/acknowledge'],
    sharedNames: ['GET', '/api/v1/installation/shared-names'],
    decideSharedName: ['PUT', '/api/v1/installation/shared-names'],
    decideConsolePlace: ['PUT', '/api/v1/installation/console-places/{id}'],
    installationChannelKinds: ['GET', '/api/v1/installation/notification-channel-kinds'],
    installationChannels: ['GET', '/api/v1/installation/notification-channels'],
    createInstallationChannel: ['POST', '/api/v1/installation/notification-channels'],
    updateInstallationChannel: ['PUT', '/api/v1/installation/notification-channels/{id}'],
    deleteInstallationChannel: ['DELETE', '/api/v1/installation/notification-channels/{id}'],
    testInstallationChannel: ['POST', '/api/v1/installation/notification-channels/{id}/test'],
    installationMessages: ['GET', '/api/v1/installation/notification-outbox'],
    audit: ['GET', '/api/v1/audit'],
    auditVerify: ['GET', '/api/v1/audit/verify'],
  });
  // Calls that are allowed to answer 401 without meaning "your session ended".
  // Calls that act on the whole installation. The server refuses them to every session of a tenant, so they are not
  // sent there. internal/httpapi/console_tenant_test.go compares this list with the routes the server opens.
  const PLATFORM_ONLY = new Set(['bootstrap', 'consoleAddress', 'consoleNames', 'setConsoleAddress',
    'signInConfig', 'saveSignInConfig', 'prepareSignInCertificate', 'discardSignInCertificate', 'testSignIn', 'activateSignIn', 'deactivateSignIn',
    'createBackup', 'setMetricsSettings', 'rotateMetricsToken', 'revokeMetricsToken',
    'updates', 'heldExpiryWarnings', 'setUpdatePolicy', 'updatesCheck', 'updatesPrepare', 'updatesCancel', 'updatesInstall', 'reauthInstall',
    'tenantConversion', 'startTenantConversion', 'signOutOthers']);
  // Only platform administrators may send these, in whichever tenant they are.
  const PLATFORM_ADMIN = new Set(['tenants', 'renameTenant', 'createTenant', 'setTenantState', 'setTenantRetention', 'reviewTenantNetworks', 'setTenantNetworks',
    'tenantContents', 'deleteTenant', 'setTenantDeletionWait',
    'installationConfirmAgain', 'setInstallationConfirmAgain',
    'installationAlerts', 'installationBackup', 'setInstallationBackup', 'createInstallationBackup', 'releaseInstallation', 'sharedNames', 'decideSharedName', 'decideConsolePlace', 'installationChannelKinds', 'installationChannels',
    'createInstallationChannel', 'updateInstallationChannel', 'deleteInstallationChannel', 'testInstallationChannel', 'installationMessages']);
  // The settings of the server: with tenants for platform administrators, otherwise for administrators.
  const SERVER_CALLS = new Set(['serverSettings', 'reviewServerSettings', 'saveServerSettings', 'confirmServerSettings', 'revertServerSettings']);
  const ANONYMOUS = new Set(['health', 'bootstrap', 'recoverAdmin', 'signIn', 'session', 'authOptions', 'submitDeviceRequest', 'deviceRequestOptions']);
  // Calls whose success answer is a DER certificate, not JSON.
  const BINARY = new Set(['connectionCertificate', 'preparedConnectionCertificate']);

  // Split-mode exports are reads only. Never dispatch an action name or URL from the DOM.
  const files = new Map([
    ['inventoryCSV', ['/api/v1/reports/certificates?format=csv', 'text/csv', 'vernimp-certificates.csv']],
    ['inventoryJSON', ['/api/v1/reports/certificates?format=json', 'application/json', 'vernimp-certificates.json']],
    ['complianceCSV', ['/api/v1/reports/certificates?view=compliance&format=csv', 'text/csv', 'vernimp-compliance.csv']],
    ['compliancePrint', ['/api/v1/reports/certificates?view=compliance&format=html', 'text/html']],
    ['expiryICS', ['/api/v1/reports/expiry.ics', 'text/calendar', 'vernimp-expiry.ics']],
    ['historyCSV', ['/api/v1/reports/certificates?view=history&format=csv', 'text/csv', 'vernimp-live-checks.csv']],
    ['historyPrint', ['/api/v1/reports/certificates?view=history&format=html', 'text/html']],
    ['auditCSV', ['/api/v1/reports/audit?format=csv', 'text/csv', 'vernimp-audit.csv']],
    ['auditJSONL', ['/api/v1/reports/audit?format=jsonl', 'application/x-ndjson', 'vernimp-audit.jsonl']],
    // The server names these files, after the customer and period or after itself.
    ['customerReportPDF', ['/api/v1/customer-reports/{id}/document?format=pdf', 'application/pdf', 'certificate-report.pdf', /filename="?([a-z0-9][a-z0-9.-]{0,150})"?$/]],
    ['customerReportCSV', ['/api/v1/customer-reports/{id}/document?format=csv', 'text/csv', 'certificate-report.csv', /filename="?([a-z0-9][a-z0-9.-]{0,150})"?$/]],
    ['requestChain', ['/api/v1/requests/{id}/certificate-chain', 'application/x-pem-file', 'certificate-chain.pem']],
    ['csrPEM', ['/api/v1/csr-requests/{id}/certificate/pem', 'application/x-pem-file', 'certificate.pem']],
    ['csrDER', ['/api/v1/csr-requests/{id}/certificate/der', 'application/pkix-cert', 'certificate.der']],
    ['caCSR', ['/api/v1/issuing-cas/{id}/csr', 'application/x-pem-file', 'vernimp-ca.csr.pem']],
    ['caCRT', ['/api/v1/issuing-cas/{id}/publications/{generation}.crt', 'application/pkix-cert', 'vernimp-ca.crt']],
    ['caCRL', ['/api/v1/issuing-cas/{id}/publications/{generation}.crl', 'application/pkix-crl', 'vernimp-ca.crl']],
    ['publicCredential', [ENDPOINTS.connectionCertificate[1], 'application/pkix-cert', 'vernimp-connection.cer']],
    ['nextCredential', [ENDPOINTS.preparedConnectionCertificate[1], 'application/pkix-cert', 'vernimp-connection-prepared.cer']],
    ['agentZip', ['/api/v1/agent-packages/{platform}', 'application/zip', 'vernimp-agent-{platform}.zip']],
    ['agentRoot', ['/api/v1/agent-packages/{platform}?format=root', 'application/x-pem-file', 'vernimp-agent-root.pem']],
    ['agentInstaller', ['/api/v1/agent-packages/{platform}?format=exe', 'application/octet-stream', 'vernimp-agent-{platform}.exe']],
    ['agentConfigured', ['/api/v1/agent-packages/{platform}?format=configured&workerName={workerName}', 'application/zip', 'vernimp-agent-{platform}-setup.zip']],
    ['agentSetup', ['/api/v1/agent-packages/{platform}?format=setup&workerName={workerName}', 'application/octet-stream', 'VERNIMP-Setup-Manual.exe', /filename="?(VERNIMP-Setup_[\w.-]{1,250}\.exe)"?$/]],
  ]);

  async function readFileResponse(response, file, delivered) {
    const [, type, filename, named] = file;
    const invalid = () => new ApiError('The server did not return the requested file.', { status: response.status });
    if (response.status !== 200 || response.headers.get('Content-Type')?.split(';')[0] !== type || !response.body ||
        (filename && !/^attachment;/i.test(response.headers.get('Content-Disposition') || ''))) throw invalid();
    const reader = response.body.getReader();
    const parts = [];
    let size = 0;
    try {
      for (;;) {
        const { value, done } = delivered(await reader.read());
        if (done) break;
        size += value.byteLength;
        // An agent package holds the executable, up to 32 MiB, and its scripts.
        if (size > (/^vernimp-agent-|^VERNIMP-Setup/.test(filename) ? 64 : filename ? 32 : 4) * 1024 * 1024) throw invalid();
        parts.push(value);
      }
    } finally {
      reader.cancel().catch(() => {});
    }
    if (!size) throw invalid();
    const blob = new Blob(parts, { type });
    const given = named?.exec(response.headers.get('Content-Disposition'))?.[1];
    return filename ? { filename: given || filename, blob } : { report: delivered(await blob.text()) };
  }
  // While the root updater holds the platform, the server answers every call except health, the update
  // status and the stored expiry warnings with this plain-text 503 (internal/app/updates.go).
  const HOLD_TEXT = /platform update in progress/i;
  const HOLD_WORDS = 'VERNIMP has paused renewals, deliveries and agent requests during the platform update. Check the current status when the update ends.';
  const CSRF_HEADER = 'X-CSRF-Token';
  const TIMEOUT_MS = 15000;

  let csrfToken = '';
  let sample = null; // a function (name, params, body) -> data, set only by explicit sample mode
  const listeners = { unauthorized: [], tenantChanged: [] };
  function tenantChanged() {
    const error = new ApiError('The active tenant changed. Reload this tab.', { status: 409 });
    error.code = 'tenant_changed';
    listeners.tenantChanged.forEach((f) => f(error));
    return error;
  }

  class ApiError extends Error {
    /**
     * @param {string} message The server's own text, or the console's when no answer came.
     * @param {{status?: number, unreachable?: boolean, retryAfter?: number, sample?: boolean, cause?: object, updateHold?: boolean, tenantClosed?: boolean}} [detail]
     *   cause: the structured cause of a refused fixed-host call (FixedConnectionFailure).
     *   updateHold: the server answered 503 "platform update in progress": the whole console API is held.
     *   tenantClosed: the service did not open this tenant's database and did nothing.
     */
    constructor(message, { status = 0, unreachable = false, retryAfter = 0, sample: isSample = false, cause = null, updateHold = false, tenantClosed = false } = {}) {
      super(message);
      this.status = status;
      this.unreachable = unreachable;
      this.retryAfter = retryAfter;
      this.sample = isSample;
      this.cause = cause;
      this.updateHold = updateHold;
      this.tenantClosed = tenantClosed;
    }

    // A success status with an unreadable or unexpected reply cannot confirm a write.
    get outcomeUnknown() {
      return this.unreachable || (this.status >= 200 && this.status < 300) || (this.status >= 500 && !this.updateHold && !this.tenantClosed);
    }
  }

  /** An idempotency key (1 to 128 of A-Z a-z 0-9 . - _). crypto.randomUUID is missing outside secure contexts. */
  const newKey = () =>
    Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');

  // One key for each distinct request body of one form or dialog, kept across a retry and replaced when
  // the values change. The body is never kept: only a salted hash of it, so a password or a token typed
  // into the request stays out of the page's state.
  const salt = newKey();
  function digest(text) {
    // Two independent 53-bit hashes: a collision between two bodies of one form is not a practical risk.
    const run = (seed) => {
      let h1 = 0xdeadbeef ^ seed;
      let h2 = 0x41c6ce57 ^ seed;
      for (let i = 0; i < text.length; i++) {
        const ch = text.charCodeAt(i);
        h1 = Math.imul(h1 ^ ch, 2654435761);
        h2 = Math.imul(h2 ^ ch, 1597334677);
      }
      h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
      h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
      return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16).padStart(14, '0');
    };
    return run(0) + run(1);
  }
  /** keyFor(body) gives the same Idempotency-Key for the same body and a new one for another body. */
  function keyed() {
    const keys = new Map();
    const hashOf = (body, scope) => digest(`${salt}
${scope}
${JSON.stringify(body)}`);
    const keyFor = (body, scope = '') => {
      const hash = hashOf(body, scope);
      if (!keys.has(hash)) keys.set(hash, newKey());
      return keys.get(hash);
    };
    /** Once a request is answered for good, the same values sent again are a new request. */
    keyFor.forget = (body, scope = '') => keys.delete(hashOf(body, scope));
    return keyFor;
  }

  function retryAfterSeconds(header) {
    const n = Number.parseInt(header || '', 10);
    return Number.isFinite(n) && n > 0 ? n : 0;
  }

  /**
   * @param {keyof typeof ENDPOINTS | 'tenantFile'} name
   * @param {{params?: Record<string, string>, body?: unknown, idempotencyKey?: string, signal?: AbortSignal}} [options]
   */
  async function call(name, { params = {}, query, body, idempotencyKey, signal } = {}) {
    // The static public demo has no server: only its fixture answers, and only a read.
    if (globalThis.document?.documentElement?.dataset?.publicDemo === 'true' && !(sample && ENDPOINTS[name]?.[0] === 'GET'))
      throw new ApiError('The public demo is read-only: nothing was sent and nothing changed.', { sample: true });
    const chosen = name === 'tenantFile' && files.get(params.kind);
    const customerReport = chosen && /^customerReport/.test(params.kind);
    const file = chosen && [chosen[0], chosen[1], chosen[2]?.replace('{platform}', params.platform), chosen[3]];
    if (name === 'tenantFile' && (!file || sample || !(V.app?.session?.activeTenantId || (V.app?.session && customerReport)) || V.app.expired || body !== undefined ||
        (file[0].includes('{platform}') && !/^(windows|linux)-(amd64|arm64)$/.test(params.platform || '')) ||
        (file[0].includes('{workerName}') && !/^[a-z0-9.-]{1,253}$/i.test(params.workerName || '')) ||
        (file[0].includes('{id}') && !/^[a-z0-9_-]+$/i.test(params.id || '')) ||
        (file[0].includes('{generation}') && !/^[1-9]\d*$/.test(params.generation || ''))))
      throw new ApiError('This download is not available.', { status: 400 });
    const [method, template] = file ? ['GET', file[0]] : ENDPOINTS[name];
    if (V.app?.session?.tenantDirectoryReadOnly === true && !V.app.expired) {
      if (!['session', 'signOut', 'switchTenant', 'certificates', 'certificatesOf'].includes(name) &&
          !(name === 'certificate' && /^[a-z0-9_-]+$/i.test(params.id || '')) &&
          !(name === 'tenants' && V.app.session.platformAdmin === true))
        throw new ApiError('This page is not available.', { status: 403 });
    } else if ((PLATFORM_ADMIN.has(name) || SERVER_CALLS.has(name) && V.ui.inTenant()) && !V.ui.canManageTenants())
      throw new ApiError('This page is not available.', { status: 403 });
    if (V.app?.session?.activeTenantId && PLATFORM_ONLY.has(name))
      throw new ApiError('This applies to the whole installation and is managed on the server.', { status: 403 });
    if (['tenantConversion', 'startTenantConversion', 'signOutOthers'].includes(name) && !V.ui.canConvertTenants())
      throw new ApiError('This page is not available.', { status: 403 });
    if (name === 'startTenantConversion' && (body?.acknowledged !== true || typeof body.name !== 'string' ||
        (V.app.session.user.source === 'entra' ? typeof body.reauthId !== 'string' || 'password' in body
          : typeof body.password !== 'string' || 'reauthId' in body)))
      throw new ApiError('Check the tenant name and confirmation.', { status: 400 });
    if (name === 'setTenantState' && (!body?.id || body.id === V.app.session.activeTenantId ||
        !['active>suspended', 'suspending>active', 'suspended>active', 'deleting>suspended'].includes(`${body.previousState}>${body.state}`)))
      throw new ApiError('Choose another tenant and review its status.', { status: 400 });
    if (sample) {
      if (method !== 'GET')
        throw new ApiError('Sample data: nothing was sent and nothing changed.', { sample: true });
      return sample(name, params, query);
    }
    // Assert the page that initiated the request, never a form value or the destination.
    const shown = V.app?.session;
    const tenant = shown?.activeTenantId;
    const stopped = () => new ApiError('This page is no longer active. Reload the console.', { status: 409 });
    if (V.app?.tenantClosed) throw stopped();
    const delivered = (answer) => {
      if (name !== 'switchTenant' && (V.app?.tenantClosed || (tenant && shown !== V.app?.session))) throw stopped();
      return answer;
    };
    if (name === 'switchTenant' && (!tenant || body?.tenantId === tenant || !shown.tenantIds?.includes(body?.tenantId)))
      throw new ApiError('Choose another available tenant.', { status: 400 });
    let url = template.replace(/\{(\w+)\}/g, (_, key) => encodeURIComponent(params[key]));
    if (customerReport && params.period) {
      if (!/^\d{4}-(\d{2}|Q[1-4])$/.test(params.period)) throw new ApiError('Check the period.', { status: 400 });
      url += '&period=' + params.period;
    }
    if (file && /^(history|audit|customerReport)/.test(params.kind)) {
      for (const key of ['from', 'to']) {
        if (!params[key]) continue;
        if (!/^\d{4}-\d{2}-\d{2}$/.test(params[key])) throw new ApiError('Check the date range.', { status: 400 });
        url += '&' + key + '=' + encodeURIComponent(params[key]);
      }
    }
    // Search, filters, order and page of a list. Values are always encoded.
    if (query) url += (url.includes('?') ? '&' : '?') + new URLSearchParams(query);
    if (name === 'session' && params.linkHint) url += '?linkHint=' + encodeURIComponent(params.linkHint);
    if (location.protocol === 'file:')
      throw new ApiError('The console was opened from disk, so there is no server to ask.', { unreachable: true });

    const download = name === 'downloadBundle' || name === 'downloadManualCSR';
    const headers = { Accept: file || download ? '*/*' : 'application/json' };
    if (csrfToken) headers[CSRF_HEADER] = csrfToken;
    if (tenant && (!ANONYMOUS.has(name) || (name === 'session' && !V.app.expired)))
      headers['X-VERNIMP-Tenant'] = tenant;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;

    const timeout = AbortSignal.timeout((file && params.platform) || name === 'uploadAdcsRevocationList' ? 300000 : ['createBackup', 'createInstallationBackup', 'startTenantConversion', 'sendCustomerReport', 'readSCEPIntuneProfiles', 'checkSCEPIntune', 'newSCEPIntuneMark', 'confirmSCEPIntuneAssignments'].includes(name) ? 60000 : TIMEOUT_MS);
    let response;
    let text = '';
    try {
      response = await fetch(url, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        signal: signal && AbortSignal.any ? AbortSignal.any([signal, timeout]) : timeout,
      });
      if (file && response.ok) return delivered(await readFileResponse(response, file, delivered));
      if (BINARY.has(name) && response.ok && response.headers.get('Content-Type')?.split(';')[0] === 'application/pkix-cert')
        return delivered(await response.arrayBuffer());
      if (download && response.ok) {
        const contentType = response.headers.get('Content-Type')?.split(';')[0];
        if (contentType === 'multipart/form-data' && name === 'downloadBundle') {
          const parts = await response.formData();
          const bundle = parts.get('bundle');
          const password = parts.get('password');
          if (bundle instanceof File && typeof password === 'string') return delivered({ bundle, filename: bundle.name, password });
        } else if (['application/x-pem-file', 'application/x-pkcs12', 'application/pkix-cert'].includes(contentType)) {
          const filename = /filename="([a-z0-9._-]+)"/i.exec(response.headers.get('Content-Disposition') || '')?.[1];
          if (filename) return delivered({ bundle: await response.blob(), filename });
        }
      }
      text = delivered(await response.text());
    } catch (error) {
      if (error instanceof ApiError) throw error;
      // No complete answer. For a write this means the outcome is unknown.
      throw new ApiError('The VERNIMP server did not answer.', { unreachable: true });
    }
    let data = null;
    if (response.status === 503 && HOLD_TEXT.test(text))
      throw new ApiError(HOLD_WORDS, { status: 503, updateHold: true, retryAfter: retryAfterSeconds(response.headers.get('Retry-After')) });
    if (response.ok && response.status !== 204 &&
        ['deleteCertificateTemplate', 'setBindingEndpoints', 'acknowledgeCT', 'undoCTAcknowledgement', 'clearAlerts', 'resumeDeviceEnrollment', 'signOutOthers'].includes(name))
      throw new ApiError('The server did not confirm the change. Reload the item to check its state.', { status: response.status });
    if (response.ok && name === 'setTenantRetention' && response.status !== 200)
      throw new ApiError('Backup retention change not confirmed.', { status: response.status });
    if (response.ok && name === 'setTenantNetworks' && response.status !== 200)
      throw new ApiError('Network change not confirmed.', { status: response.status });
    if (response.ok && name === 'setTenantState' && response.status !== 200)
      throw new ApiError('Tenant status change not confirmed.', { status: response.status });
    if (response.ok && name === 'createTenant' && response.status !== 201)
      throw new ApiError('Tenant creation not confirmed.', { status: response.status });
    if (response.ok && name === 'startTenantConversion' && response.status !== 202)
      throw new ApiError('The conversion was not confirmed.', { status: response.status });
    if (response.ok && response.status !== 200 && (name === 'stopDeployment' || name === 'retireDeployment'))
      throw new ApiError('The server did not confirm the delivery and job.', { status: response.status });
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        // An answer that is not JSON still came from a server (a proxy, an error page).
        throw new ApiError(`The server answered ${response.status} with something other than JSON.`, {
          status: response.status,
        });
      }
    }
    if (!response.ok) {
      if (response.status === 409 && data?.code === 'tenant_changed') throw tenantChanged();
      const error = new ApiError(
        (name === 'preview' && typeof data?.cause?.summary === 'string' && data.cause.summary)
          || (typeof data?.error === 'string' && data.error) || `The server answered ${response.status}.`,
        { status: response.status, retryAfter: retryAfterSeconds(response.headers.get('Retry-After')), cause: data?.cause && typeof data.cause === 'object' ? data.cause : null,
          tenantClosed: response.status === 503 && data?.code === 'tenant_closed' },
      );
      // Only VERNIMP itself can say that something is not there, not a proxy in front of it.
      if (response.status === 404 && typeof data?.error === 'string') error.missing = true;
      if (response.status === 409 && ['networks_changed', 'scep_profile_changed', 'settings_changed'].includes(data?.code)) error.code = data.code;
      if (response.status === 400 && data?.code === 'confirmation_needed') error.code = data.code;
      if (response.status === 400 && (SERVER_CALLS.has(name) || ['reviewCAPolicy', 'changeCAPolicy'].includes(name)) && typeof data?.field === 'string') error.field = data.field;
      if (name === 'uploadAdcsRevocationList') {
        if (response.status === 400 && ['full', 'delta'].includes(data?.file)) error.field = data.file;
        if (response.status === 409 && Array.isArray(data?.lower)) {
          error.lowerLists = data.lower;
          error.review = data.review;
        }
      }
      if (response.status === 409 && name === 'startTenantConversion' && Array.isArray(data?.blockers))
        error.conversionBlockers = data.blockers;
      if (response.status === 409 && (name === 'saveSetupGuide' || name === 'finishSetupGuide'))
        error.setupGuideCurrent = data?.current;
      if (response.status === 401 && !ANONYMOUS.has(name)) listeners.unauthorized.forEach((f) => f(error));
      throw error;
    }
    // A login in another tab replaces the browser cookie. Never bring its
    // confirmation choice or CSRF token into a shell for the previous login.
    if (name === 'session' && shown && !V.app.expired && tenant !== data?.activeTenantId)
      throw tenantChanged();
    if (name === 'session' && shown && !V.app.expired &&
        (shown.csrfToken !== data?.csrfToken || shown.user?.id !== data?.user?.id ||
          shown.user?.role !== data?.user?.role || shown.user?.source !== data?.user?.source ||
          shown.platformAdmin !== data?.platformAdmin ||
          (shown.tenantDirectoryReadOnly === true) !== (data?.tenantDirectoryReadOnly === true)))
      throw new ApiError('Your sign-in changed. Reload this tab and review the action again.', { status: 409 });
    // A switch retires this document. Only the next document may use the replacement token.
    if (name !== 'switchTenant' && typeof data?.csrfToken === 'string') csrfToken = data.csrfToken;
    // The server answered a repeat of a create with what it answered the first time. It is a success,
    // and callers that would say "added" a second time can tell: result.replayed.
    if (data && typeof data === 'object' && response.headers.get('Idempotent-Replay') === 'true')
      Object.defineProperty(data, 'replayed', { value: true });
    if (name === 'setDnsCredential') return response.headers.get('Credential-Revision');
    return data;
  }

  V.api = {
    call,
    newKey,
    keyed,
    ApiError,
    ENDPOINTS,
    /** Sample mode only ever answers reads, from the console's sample set. */
    useSample(handler) {
      sample = handler;
    },
    isSample: () => sample !== null,
    on(event, fn) {
      listeners[event].push(fn);
    },
    forgetSession() {
      csrfToken = '';
    },
  };
})();
