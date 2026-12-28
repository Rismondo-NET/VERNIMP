package httpapi

// reviewedRouteScopes is the reviewed classification of every route, listener
// path and MCP tool, one per line and sorted. No test writes it: a change of
// classification is a decision, made by editing this list by hand. See
// route_scope.go. A trailing +platform or +tenant marks a route that also
// touches the other side (crossings).
const reviewedRouteScopes = `
* / public none
* /.well-known/acme-challenge/ public none
* /api/ public none
* /pki/ public none
DELETE /api/v1/acme-profiles/{id}/eab/{key} tenant session
DELETE /api/v1/auth/entra/credential/prepared platform none
DELETE /api/v1/blackouts/{id} tenant session
DELETE /api/v1/ca-profiles/{id} tenant session
DELETE /api/v1/ca-profiles/{id}/templates/{templateId} tenant session
DELETE /api/v1/certificates/{id}/leaked-key tenant session
DELETE /api/v1/certificates/{id}/manual/requests/{requestId} tenant session
DELETE /api/v1/connection-profiles/{id} tenant session
DELETE /api/v1/connection-profiles/{id}/credential-certificate/prepared tenant session
DELETE /api/v1/consumers/{id} tenant session
DELETE /api/v1/consumers/{id}/bindings/{bindingId} tenant session
DELETE /api/v1/customer-reports/{id} tenant session
DELETE /api/v1/discovery/ct-watches/{id} tenant session
DELETE /api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement tenant session
DELETE /api/v1/discovery/monitored-endpoints/{id} tenant session
DELETE /api/v1/discovery/scan-jobs/{id} tenant session
DELETE /api/v1/discovery/sightings/{id}/claim/draft tenant session
DELETE /api/v1/discovery/ssh-hosts/{id} tenant session
DELETE /api/v1/dns-profiles/{id} tenant session
DELETE /api/v1/hosts/enrollment-codes/{id} tenant session
DELETE /api/v1/hosts/enrollment-codes/{id}/record tenant session
DELETE /api/v1/installation/notification-channels/{id} platform none
DELETE /api/v1/issuing-cas/{id}/draft tenant session
DELETE /api/v1/mcp/tokens/{id} tenant session
DELETE /api/v1/notification-channels/{id} tenant session
DELETE /api/v1/notification-rules/{id} tenant session
DELETE /api/v1/scep-profiles/{id} tenant session +platform
DELETE /api/v1/scep-profiles/{id}/challenges/{challenge} tenant session
DELETE /api/v1/scep-profiles/{id}/grant tenant session
DELETE /api/v1/secret-stores/{id} tenant session
DELETE /api/v1/session platform none
DELETE /api/v1/settings/metrics-token tenant session
DELETE /api/v1/system-setups/{id} tenant session
GET / public none
GET /.well-known/est/{profile}/cacerts tenant est-profile +platform
GET /.well-known/est/{profile}/csrattrs tenant est-profile +platform
GET /acme/{profile}/directory tenant acme-profile +platform
GET /acme/{profile}/new-nonce tenant acme-profile +platform
GET /api/v1/acme-profiles tenant session
GET /api/v1/acme-profiles/{id}/accounts tenant session
GET /api/v1/acme-profiles/{id}/eab tenant session
GET /api/v1/acme-profiles/{id}/orders tenant session
GET /api/v1/adapters tenant session
GET /api/v1/agent-packages/{platform} platform none
GET /api/v1/alerts tenant session
GET /api/v1/approvals tenant session
GET /api/v1/audit tenant session
GET /api/v1/audit/verify tenant session
GET /api/v1/auth/entra/config platform none
GET /api/v1/auth/entra/credential platform none
GET /api/v1/auth/entra/credential/prepared platform none
GET /api/v1/auth/entra/start platform none
GET /api/v1/auth/flows/{id} platform none
GET /api/v1/auth/ldap/config platform none
GET /api/v1/auth/ldap/tenant/config platform none
GET /api/v1/auth/options platform none
GET /api/v1/backup-status tenant session +platform
GET /api/v1/blackouts tenant session
GET /api/v1/ca-catalogue tenant session
GET /api/v1/ca-profiles tenant session
GET /api/v1/ca-profiles/{id}/adcs/revocation-list tenant session
GET /api/v1/ca-profiles/{id}/registration-certificates tenant session
GET /api/v1/ca-profiles/{id}/reissue tenant session
GET /api/v1/ca-profiles/{id}/retirement tenant session
GET /api/v1/ca-profiles/{id}/templates tenant session
GET /api/v1/ca-profiles/{id}/templates/{templateId} tenant session
GET /api/v1/ca-profiles/{id}/trust tenant session
GET /api/v1/ca-reissues tenant session
GET /api/v1/ca-reissues/{id} tenant session
GET /api/v1/certificates tenant session
GET /api/v1/certificates-elsewhere tenant session
GET /api/v1/certificates/{id} tenant session
GET /api/v1/certificates/{id}/deletion tenant session
GET /api/v1/certificates/{id}/dns-plan tenant session
GET /api/v1/certificates/{id}/manual tenant session
GET /api/v1/certificates/{id}/manual/requests/{requestId} tenant session
GET /api/v1/cleanup tenant session
GET /api/v1/connection-profiles tenant session
GET /api/v1/connection-profiles/{id}/credential-certificate tenant session
GET /api/v1/connection-profiles/{id}/credential-certificate/prepared tenant session
GET /api/v1/connection-profiles/{id}/pins tenant session
GET /api/v1/console/names platform none +tenant
GET /api/v1/consumers tenant session
GET /api/v1/consumers/{id} tenant session
GET /api/v1/consumers/{id}/bindings/{bindingId}/preflights/{jobId} tenant session
GET /api/v1/consumers/{id}/delivery-window tenant session
GET /api/v1/csr-requests/{id} tenant session
GET /api/v1/csr-requests/{id}/certificate/{format} tenant session
GET /api/v1/customer-reports tenant session
GET /api/v1/customer-reports/{id}/document tenant session
GET /api/v1/customer-reports/{id}/report tenant session
GET /api/v1/deployments tenant session
GET /api/v1/deployments/{id} tenant session
GET /api/v1/device-requests tenant session
GET /api/v1/discovery/ct-watches tenant session
GET /api/v1/discovery/ct-watches/{id}/issuances tenant session
GET /api/v1/discovery/managed tenant session
GET /api/v1/discovery/monitor-policy tenant session
GET /api/v1/discovery/monitored-endpoints tenant session
GET /api/v1/discovery/monitored-endpoints/{id} tenant session
GET /api/v1/discovery/policy tenant session
GET /api/v1/discovery/scan-jobs tenant session
GET /api/v1/discovery/scan-runs/{id} tenant session
GET /api/v1/discovery/sightings tenant session
GET /api/v1/discovery/sightings/{id} tenant session
GET /api/v1/discovery/sources tenant session
GET /api/v1/discovery/ssh-hosts tenant session
GET /api/v1/discovery/summary tenant session
GET /api/v1/dns-profiles tenant session
GET /api/v1/dns-profiles/{id}/retirement tenant session
GET /api/v1/dns-providers tenant session
GET /api/v1/health platform none +tenant
GET /api/v1/hosts tenant session
GET /api/v1/hosts/enrollment-codes tenant session
GET /api/v1/hosts/{id} tenant session
GET /api/v1/hosts/{id}/adcs-directory tenant session
GET /api/v1/hosts/{id}/certificates-elsewhere tenant session
GET /api/v1/hosts/{id}/inventory tenant session
GET /api/v1/incidents tenant session
GET /api/v1/installation/alerts platform none
GET /api/v1/installation/backup platform none
GET /api/v1/installation/confirm-again platform none
GET /api/v1/installation/notification-channel-kinds platform none
GET /api/v1/installation/notification-channels platform none
GET /api/v1/installation/notification-outbox platform none
GET /api/v1/installation/shared-names platform none
GET /api/v1/internal-ca platform none
GET /api/v1/issuing-cas/{id} tenant session
GET /api/v1/issuing-cas/{id}/change-plan tenant session
GET /api/v1/issuing-cas/{id}/csr tenant session
GET /api/v1/issuing-cas/{id}/draft tenant session
GET /api/v1/issuing-cas/{id}/policy tenant session
GET /api/v1/issuing-cas/{id}/publications/{file} tenant session
GET /api/v1/issuing-cas/{id}/revocations tenant session
GET /api/v1/jobs tenant session
GET /api/v1/jobs/{id} tenant session
GET /api/v1/mcp/tokens tenant session
GET /api/v1/notification-channel-kinds tenant session
GET /api/v1/notification-channels tenant session
GET /api/v1/notification-channels/{id} tenant session
GET /api/v1/notification-outbox tenant session
GET /api/v1/notification-rules tenant session
GET /api/v1/notification-rules/{id} tenant session
GET /api/v1/overview-mail tenant session
GET /api/v1/policy tenant session
GET /api/v1/policy/renewal-default tenant session
GET /api/v1/repairs tenant session
GET /api/v1/reports/audit tenant session
GET /api/v1/reports/certificates tenant session
GET /api/v1/reports/expiry.ics tenant session
GET /api/v1/requests tenant session
GET /api/v1/requests/options tenant session
GET /api/v1/requests/{id} tenant session
GET /api/v1/requests/{id}/certificate-chain tenant session
GET /api/v1/retention tenant session
GET /api/v1/scep-profiles tenant session +platform
GET /api/v1/scep-profiles/{id} tenant session
GET /api/v1/scep-profiles/{id}/challenges tenant session
GET /api/v1/scep-profiles/{id}/intune-script tenant session
GET /api/v1/scep-profiles/{id}/requests tenant session
GET /api/v1/search tenant session
GET /api/v1/secret-stores tenant session
GET /api/v1/server-settings platform none
GET /api/v1/session platform none
GET /api/v1/settings/access-policy tenant session
GET /api/v1/settings/confirm-again tenant session +platform
GET /api/v1/settings/console-address platform none +tenant
GET /api/v1/settings/device-addresses tenant session
GET /api/v1/settings/issuance tenant session
GET /api/v1/settings/mcp tenant session
GET /api/v1/settings/monitoring tenant session
GET /api/v1/settings/production-agent-updates tenant session
GET /api/v1/setup-guide tenant session +platform
GET /api/v1/system-setups tenant session
GET /api/v1/system-setups/{id} tenant session
GET /api/v1/systems tenant session
GET /api/v1/systems/{id} tenant session
GET /api/v1/team-access tenant session
GET /api/v1/teams tenant session
GET /api/v1/tenant-conversion platform none
GET /api/v1/tenants platform none +tenant
GET /api/v1/tenants/saml platform none
GET /api/v1/tenants/{id}/contents platform none +tenant
GET /api/v1/updates platform none +tenant
GET /api/v1/updates/expiry-warnings tenant session +platform
GET /api/v1/users platform none
GET /api/v1/users/{id}/approvals tenant session +platform
GET /brand/ public none
GET /cause-labels.js public none
GET /legal/ public none
GET /mcp tenant mcp-token
GET /metrics platform none +tenant
GET /pki/ca_{id}-g{generation}.crl tenant issuing-ca +platform
GET /pki/ca_{id}-g{generation}.crt tenant issuing-ca +platform
GET /scep/{profile} tenant scep-profile +platform
GET /worker/v1/agent-proof/{version} tenant agent-certificate +platform
GET /worker/v1/agent/{version} tenant agent-certificate +platform
GET /worker/v1/setup/{root} tenant agent-root
HEAD /acme/{profile}/new-nonce tenant acme-profile +platform
HEAD /pki/ca_{id}-g{generation}.crl tenant issuing-ca +platform
HEAD /pki/ca_{id}-g{generation}.crt tenant issuing-ca +platform
MCP tool=add_host tenant mcp-token -> POST /api/v1/hosts/enrolments
MCP tool=deliver tenant mcp-token -> POST /api/v1/consumers/{id}/deploy, POST /api/v1/consumers/{id}/redeploy
MCP tool=get_certificate tenant mcp-token -> GET /api/v1/certificates/{id}
MCP tool=get_consumer tenant mcp-token -> GET /api/v1/consumers/{id}
MCP tool=get_job tenant mcp-token -> GET /api/v1/jobs/{id}
MCP tool=list_alerts tenant mcp-token -> GET /api/v1/alerts
MCP tool=list_certificates tenant mcp-token -> GET /api/v1/certificates
MCP tool=list_consumers tenant mcp-token -> GET /api/v1/consumers
MCP tool=list_hosts tenant mcp-token -> GET /api/v1/hosts
MCP tool=list_jobs tenant mcp-token -> GET /api/v1/jobs
MCP tool=renew_certificate tenant mcp-token -> POST /api/v1/certificates/{id}/force-renew
MCP tool=retry_job tenant mcp-token -> POST /api/v1/jobs/{id}/retry
PATCH /api/v1/connection-profiles/{id} tenant session
POST /.well-known/est/{profile}/simpleenroll tenant est-profile +platform
POST /.well-known/est/{profile}/simplereenroll tenant est-profile +platform
POST /acme/{profile}/account/{id} tenant acme-profile +platform
POST /acme/{profile}/authz/{id} tenant acme-profile +platform
POST /acme/{profile}/certificate/{id} tenant acme-profile +platform
POST /acme/{profile}/challenge/{id} tenant acme-profile +platform
POST /acme/{profile}/finalize/{id} tenant acme-profile +platform
POST /acme/{profile}/key-change tenant acme-profile +platform
POST /acme/{profile}/new-account tenant acme-profile +platform
POST /acme/{profile}/new-order tenant acme-profile +platform
POST /acme/{profile}/order/{id} tenant acme-profile +platform
POST /acme/{profile}/orders/{id} tenant acme-profile +platform
POST /acme/{profile}/revoke-cert tenant acme-profile +platform
POST /api/v1/acme-profiles tenant session
POST /api/v1/acme-profiles/{id}/accounts/{account}/deactivate tenant session
POST /api/v1/acme-profiles/{id}/accounts/{account}/renew-grant tenant session
POST /api/v1/acme-profiles/{id}/activate tenant session
POST /api/v1/acme-profiles/{id}/cert-manager tenant session
POST /api/v1/acme-profiles/{id}/eab tenant session
POST /api/v1/alerts/clear tenant session
POST /api/v1/alerts/{id}/resume-enrollment tenant session
POST /api/v1/approvals tenant session +platform
POST /api/v1/approvals/preview tenant session
POST /api/v1/approvals/reauth tenant session +platform
POST /api/v1/approvals/{id}/confirm tenant session +platform
POST /api/v1/approvals/{id}/confirm/reauth tenant session +platform
POST /api/v1/approvals/{id}/revoke tenant session
POST /api/v1/auth/entra/callback platform none +tenant
POST /api/v1/auth/entra/credential/activate platform none +tenant
POST /api/v1/auth/entra/credential/prepare platform none +tenant
POST /api/v1/auth/entra/credential/test platform none
POST /api/v1/auth/entra/deactivate platform none +tenant
POST /api/v1/auth/ldap/activate platform none +tenant
POST /api/v1/auth/ldap/deactivate platform none +tenant
POST /api/v1/auth/ldap/remove platform none +tenant
POST /api/v1/auth/ldap/tenant/activate platform none +tenant
POST /api/v1/auth/ldap/tenant/deactivate platform none +tenant
POST /api/v1/auth/ldap/tenant/remove platform none +tenant
POST /api/v1/auth/ldap/tenant/test platform none
POST /api/v1/auth/ldap/test platform none
POST /api/v1/auth/reauth platform none +tenant
POST /api/v1/backups platform none +tenant
POST /api/v1/blackouts tenant session
POST /api/v1/blackouts/preview tenant session
POST /api/v1/bootstrap platform none
POST /api/v1/ca-profiles tenant session
POST /api/v1/ca-profiles/adcs tenant session
POST /api/v1/ca-profiles/{id}/adcs/revocation-list/file tenant session
POST /api/v1/ca-profiles/{id}/reissue tenant session
POST /api/v1/ca-profiles/{id}/reissue/reauth tenant session
POST /api/v1/ca-profiles/{id}/reissue/review tenant session
POST /api/v1/ca-profiles/{id}/reset tenant session
POST /api/v1/ca-profiles/{id}/retire tenant session
POST /api/v1/ca-profiles/{id}/template-assignments tenant session
POST /api/v1/ca-profiles/{id}/templates tenant session
POST /api/v1/ca-profiles/{id}/test tenant session
POST /api/v1/ca-profiles/{id}/trust tenant session
POST /api/v1/ca-reissues tenant session
POST /api/v1/ca-reissues/reauth tenant session
POST /api/v1/ca-reissues/review tenant session
POST /api/v1/ca-reissues/{id}/state tenant session
POST /api/v1/certificates tenant session
POST /api/v1/certificates/manual tenant session
POST /api/v1/certificates/{id}/change tenant session +platform
POST /api/v1/certificates/{id}/change/reauth tenant session +platform
POST /api/v1/certificates/{id}/change/review tenant session
POST /api/v1/certificates/{id}/deletion tenant session +platform
POST /api/v1/certificates/{id}/deletion/reauth tenant session +platform
POST /api/v1/certificates/{id}/dns-plan/caa tenant session
POST /api/v1/certificates/{id}/expired-keys/erase tenant session
POST /api/v1/certificates/{id}/force-renew tenant session
POST /api/v1/certificates/{id}/issue tenant session
POST /api/v1/certificates/{id}/manual/requests tenant session
POST /api/v1/certificates/{id}/manual/requests/{requestId} tenant session
POST /api/v1/certificates/{id}/name/reauth tenant session +platform
POST /api/v1/certificates/{id}/versions/{versionId}/bundle tenant session +platform
POST /api/v1/certificates/{id}/versions/{versionId}/bundle/reauth tenant session +platform
POST /api/v1/certificates/{id}/versions/{versionId}/leaked-key tenant session
POST /api/v1/certificates/{id}/versions/{versionId}/revoke-acme tenant session
POST /api/v1/cleanup/reauth tenant session +platform
POST /api/v1/cleanup/review tenant session
POST /api/v1/connection-profiles tenant session
POST /api/v1/connection-profiles/inspect-certificate tenant session
POST /api/v1/connection-profiles/{id}/credential-certificate/activate tenant session
POST /api/v1/connection-profiles/{id}/credential-certificate/prepare tenant session
POST /api/v1/connection-profiles/{id}/inventory tenant session
POST /api/v1/connection-profiles/{id}/replacement tenant session
POST /api/v1/connection-profiles/{id}/test-connection tenant session
POST /api/v1/connection-profiles/{id}/trusted-roots/review tenant session
POST /api/v1/consumers tenant session
POST /api/v1/consumers/{id}/archive tenant session
POST /api/v1/consumers/{id}/bindings tenant session
POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization tenant session +platform
POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/preview tenant session
POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/reauth tenant session +platform
POST /api/v1/consumers/{id}/bindings/{bindingId}/preflights tenant session
POST /api/v1/consumers/{id}/bindings/{bindingId}/probe tenant session
POST /api/v1/consumers/{id}/bindings/{bindingId}/switch-preview tenant session
POST /api/v1/consumers/{id}/deploy tenant session
POST /api/v1/consumers/{id}/import tenant session
POST /api/v1/consumers/{id}/move tenant session
POST /api/v1/consumers/{id}/preview tenant session
POST /api/v1/consumers/{id}/redeploy tenant session
POST /api/v1/consumers/{id}/rollback tenant session
POST /api/v1/csr-requests tenant session
POST /api/v1/csr-requests/{id}/sign tenant session
POST /api/v1/customer-reports tenant session
POST /api/v1/customer-reports/{id}/note tenant session
POST /api/v1/customer-reports/{id}/send tenant session
POST /api/v1/deployments/{id}/retire tenant session
POST /api/v1/deployments/{id}/retry tenant session
POST /api/v1/deployments/{id}/rollback tenant session
POST /api/v1/deployments/{id}/stop tenant session
POST /api/v1/deployments/{id}/upload-resolution tenant session
POST /api/v1/device-requests tenant device-code
POST /api/v1/device-requests/options tenant device-code
POST /api/v1/device-requests/{id}/decision tenant session
POST /api/v1/discovery/ct-sources tenant session
POST /api/v1/discovery/ct-watches tenant session
POST /api/v1/discovery/ct-watches/{id}/poll tenant session
POST /api/v1/discovery/monitored-endpoints tenant session
POST /api/v1/discovery/monitored-endpoints/{id}/probe tenant session
POST /api/v1/discovery/scan-jobs tenant session
POST /api/v1/discovery/scan-jobs/{id}/run tenant session
POST /api/v1/discovery/sightings/{id}/claim tenant session
POST /api/v1/discovery/sightings/{id}/import-key tenant session
POST /api/v1/discovery/sightings/{id}/monitor tenant session
POST /api/v1/discovery/ssh-hosts tenant session
POST /api/v1/discovery/ssh-hosts/{id}/replace-key tenant session
POST /api/v1/discovery/ssh-hosts/{id}/run tenant session
POST /api/v1/dns-plan tenant session
POST /api/v1/dns-profiles tenant session
POST /api/v1/dns-profiles/{id}/replacement tenant session
POST /api/v1/dns-profiles/{id}/retire tenant session
POST /api/v1/dns-profiles/{id}/test tenant session
POST /api/v1/dns-profiles/{id}/test-cleanup tenant session
POST /api/v1/hosts/automatic-agent-updates tenant session
POST /api/v1/hosts/enrollment-codes tenant session +platform
POST /api/v1/hosts/enrolments tenant session +platform
POST /api/v1/hosts/{id}/adcs-directory tenant session
POST /api/v1/hosts/{id}/agent-update tenant session
POST /api/v1/hosts/{id}/agent-update-policy tenant session
POST /api/v1/hosts/{id}/confirm tenant session +platform
POST /api/v1/hosts/{id}/delete tenant session
POST /api/v1/hosts/{id}/inspect tenant session
POST /api/v1/hosts/{id}/mode tenant session
POST /api/v1/hosts/{id}/pkcs12-passwords tenant session
POST /api/v1/hosts/{id}/reinstate tenant session
POST /api/v1/hosts/{id}/reject tenant session
POST /api/v1/hosts/{id}/revoke tenant session
POST /api/v1/hosts/{id}/windows-roles tenant session
POST /api/v1/installation/alerts/clear platform none
POST /api/v1/installation/backups platform none
POST /api/v1/installation/notification-channels platform none
POST /api/v1/installation/notification-channels/{id}/test platform none
POST /api/v1/installation/restore/acknowledge platform none
POST /api/v1/issuing-cas tenant session
POST /api/v1/issuing-cas/subordinate tenant session
POST /api/v1/issuing-cas/{id}/activate tenant session
POST /api/v1/issuing-cas/{id}/policy/review tenant session
POST /api/v1/issuing-cas/{id}/prepare-activation tenant session
POST /api/v1/issuing-cas/{id}/renewal tenant session
POST /api/v1/issuing-cas/{id}/retry-crl tenant session
POST /api/v1/issuing-cas/{id}/revocations tenant session
POST /api/v1/issuing-cas/{id}/template-logon tenant session
POST /api/v1/issuing-cas/{id}/test-addresses tenant session
POST /api/v1/jobs/{id}/adcs-recovery tenant session
POST /api/v1/jobs/{id}/close tenant session
POST /api/v1/jobs/{id}/close/review tenant session
POST /api/v1/jobs/{id}/retry tenant session
POST /api/v1/jobs/{id}/run-now tenant session
POST /api/v1/mcp/tokens tenant session +platform
POST /api/v1/mcp/tokens/reauth tenant session +platform
POST /api/v1/mcp/tokens/{id}/delete tenant session
POST /api/v1/mcp/tokens/{id}/scopes/reauth tenant session +platform
POST /api/v1/notification-channels tenant session
POST /api/v1/notification-channels/{id}/test tenant session
POST /api/v1/notification-rules tenant session
POST /api/v1/overview-mail/send tenant session
POST /api/v1/repairs tenant session
POST /api/v1/requests tenant session
POST /api/v1/requests/{id}/approve tenant session +platform
POST /api/v1/requests/{id}/reject tenant session
POST /api/v1/restore/acknowledge tenant session
POST /api/v1/scep-profiles tenant session +platform
POST /api/v1/scep-profiles/{id}/challenge tenant session
POST /api/v1/scep-profiles/{id}/challenges tenant session
POST /api/v1/scep-profiles/{id}/grant tenant session
POST /api/v1/scep-profiles/{id}/intune-assignments tenant session
POST /api/v1/scep-profiles/{id}/intune-certificate tenant session
POST /api/v1/scep-profiles/{id}/intune-check tenant session
POST /api/v1/scep-profiles/{id}/intune-mark tenant session
POST /api/v1/scep-profiles/{id}/intune-profiles tenant session
POST /api/v1/scep-profiles/{id}/requests/{request}/approve tenant session
POST /api/v1/scep-profiles/{id}/requests/{request}/deny tenant session
POST /api/v1/scep-profiles/{id}/requests/{request}/revoked tenant session
POST /api/v1/scep-profiles/{id}/resume tenant session
POST /api/v1/secret-stores tenant session
POST /api/v1/secret-stores/{id}/reauth tenant session +platform
POST /api/v1/secret-stores/{id}/test tenant session
POST /api/v1/server-settings/confirm platform none
POST /api/v1/server-settings/revert platform none
POST /api/v1/server-settings/review platform none
POST /api/v1/session platform none +tenant
POST /api/v1/session/password platform none +tenant
POST /api/v1/session/recover platform none +tenant
POST /api/v1/session/switch platform none
POST /api/v1/settings/device-addresses/check tenant session
POST /api/v1/settings/device-addresses/reauth tenant session +platform
POST /api/v1/settings/device-addresses/review tenant session
POST /api/v1/settings/mcp/reauth tenant session +platform
POST /api/v1/settings/metrics-token tenant session
POST /api/v1/settings/production-agent-updates tenant session
POST /api/v1/settings/production-agent-updates/clear-halt tenant session
POST /api/v1/settings/production-agent-updates/release-slot tenant session
POST /api/v1/setup-guide/finish tenant session +platform
POST /api/v1/system-setups tenant session
POST /api/v1/system-setups/check tenant session
POST /api/v1/system-setups/{id}/continue tenant session
POST /api/v1/teams tenant session
POST /api/v1/tenant-conversion platform none
POST /api/v1/tenant-conversion/sign-out-others platform none
POST /api/v1/tenants/create platform none
POST /api/v1/tenants/delete platform none
POST /api/v1/tenants/deletion-wait platform none
POST /api/v1/tenants/networks platform none
POST /api/v1/tenants/networks/review platform none
POST /api/v1/tenants/rename platform none
POST /api/v1/tenants/restore platform none +tenant
POST /api/v1/tenants/retention platform none
POST /api/v1/tenants/saml platform none
POST /api/v1/tenants/state platform none +tenant
POST /api/v1/updates/cancel platform none +tenant
POST /api/v1/updates/check platform none +tenant
POST /api/v1/updates/install platform none +tenant
POST /api/v1/updates/install/reauth platform none +tenant
POST /api/v1/updates/prepare platform none
POST /api/v1/users platform none +tenant
POST /api/v1/users/{id}/delete platform none +tenant
POST /api/v1/users/{id}/disable platform none +tenant
POST /api/v1/users/{id}/enable platform none +tenant
POST /api/v1/users/{id}/reset-password platform none +tenant
POST /api/v1/users/{id}/retire platform none +tenant
POST /api/v1/users/{id}/role platform none +tenant
POST /mcp tenant mcp-token +platform
POST /scep/{profile} tenant scep-profile +platform
POST /worker/v1/artifact tenant agent-certificate +platform
POST /worker/v1/certificate-requests tenant agent-certificate +platform
POST /worker/v1/claim tenant enrollment-receipt
POST /worker/v1/enrol tenant enrollment-code
POST /worker/v1/poll tenant agent-certificate +platform
POST /worker/v1/renew tenant agent-certificate +platform
POST /worker/v1/report tenant agent-certificate +platform
PUT /api/v1/auth/entra/config platform none +tenant
PUT /api/v1/auth/ldap/config platform none +tenant
PUT /api/v1/auth/ldap/tenant/config platform none +tenant
PUT /api/v1/blackouts/{id} tenant session
PUT /api/v1/ca-profiles/{id} tenant session
PUT /api/v1/ca-profiles/{id}/adcs tenant session
PUT /api/v1/ca-profiles/{id}/adcs/revocation-list tenant session
PUT /api/v1/ca-profiles/{id}/eab tenant session
PUT /api/v1/ca-profiles/{id}/templates/{templateId} tenant session
PUT /api/v1/certificates-elsewhere tenant session
PUT /api/v1/certificates/{id}/archived tenant session
PUT /api/v1/certificates/{id}/name tenant session +platform
PUT /api/v1/certificates/{id}/owner-team tenant session
PUT /api/v1/certificates/{id}/paused tenant session
PUT /api/v1/certificates/{id}/renewal-timing tenant session
PUT /api/v1/cleanup tenant session +platform
PUT /api/v1/connection-profiles/{id}/available-teams tenant session
PUT /api/v1/connection-profiles/{id}/credential tenant session
PUT /api/v1/connection-profiles/{id}/pins tenant session
PUT /api/v1/connection-profiles/{id}/trusted-roots tenant session
PUT /api/v1/consumers/{id}/bindings/{bindingId}/certificate tenant session
PUT /api/v1/consumers/{id}/bindings/{bindingId}/endpoints tenant session
PUT /api/v1/consumers/{id}/delivery-window tenant session
PUT /api/v1/consumers/{id}/name tenant session
PUT /api/v1/consumers/{id}/owner-team tenant session
PUT /api/v1/consumers/{id}/paused tenant session
PUT /api/v1/customer-reports/provider tenant session
PUT /api/v1/customer-reports/retention tenant session
PUT /api/v1/customer-reports/{id} tenant session
PUT /api/v1/discovery/ct-sources/{id} tenant session
PUT /api/v1/discovery/ct-watches/{id} tenant session
PUT /api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement tenant session
PUT /api/v1/discovery/monitor-policy tenant session
PUT /api/v1/discovery/monitored-endpoints/{id} tenant session
PUT /api/v1/discovery/networks tenant session
PUT /api/v1/discovery/policy tenant session
PUT /api/v1/discovery/scan-jobs/{id} tenant session
PUT /api/v1/discovery/ssh-hosts/{id} tenant session
PUT /api/v1/dns-profiles/{id}/credential tenant session
PUT /api/v1/dns-profiles/{id}/zones tenant session
PUT /api/v1/hosts/{id}/display-name tenant session
PUT /api/v1/installation/backup platform none
PUT /api/v1/installation/confirm-again platform none
PUT /api/v1/installation/console-places/{bindingId} platform none
PUT /api/v1/installation/notification-channels/{id} platform none
PUT /api/v1/installation/shared-names platform none
PUT /api/v1/issuing-cas/{id}/policy tenant session
PUT /api/v1/issuing-cas/{id}/signed-certificate tenant session
PUT /api/v1/mcp/tokens/{id}/scopes tenant session +platform
PUT /api/v1/notification-channels/{id} tenant session
PUT /api/v1/notification-rules/{id} tenant session
PUT /api/v1/policy tenant session
PUT /api/v1/policy/renewal-default tenant session
PUT /api/v1/retention tenant session
PUT /api/v1/scep-profiles/{id} tenant session
PUT /api/v1/scep-profiles/{id}/intune-connection tenant session
PUT /api/v1/scep-profiles/{id}/without-label tenant session
PUT /api/v1/secret-stores/{id} tenant session +platform
PUT /api/v1/server-settings platform none
PUT /api/v1/settings/access-policy tenant session +platform
PUT /api/v1/settings/confirm-again tenant session +platform
PUT /api/v1/settings/console-address platform none +tenant
PUT /api/v1/settings/device-addresses tenant session +platform
PUT /api/v1/settings/heartbeat tenant session
PUT /api/v1/settings/issuance tenant session
PUT /api/v1/settings/mcp tenant session +platform
PUT /api/v1/settings/metrics tenant session
PUT /api/v1/setup-guide tenant session +platform
PUT /api/v1/system-setups/{id} tenant session
PUT /api/v1/teams/{id} tenant session
PUT /api/v1/updates/policy platform none +tenant
`
