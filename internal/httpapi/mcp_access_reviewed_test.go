package httpapi

// mcpAccessGroup decides, for a set of API routes, whether a tool for programs
// (MCP) may ever stand on them. An entry offers nothing: mcpTools lists the
// tools and must agree. A new route needs an entry here (mcp_access_test.go).
type mcpAccessGroup struct {
	area string // what the scope of a token names; empty for never
	kind string
	why  string // for never only
	// routes holds one "METHOD /path" per line.
	routes string
}

const (
	// mcpRead answers from the server's own records. It reaches no other
	// system and writes at most the history entry of an export.
	mcpRead = "read"
	// mcpPreview looks something up in DNS, or says what an action would do.
	// It stores nothing and signs in nowhere.
	mcpPreview = "preview"
	// mcpChange stores, orders or sends, or contacts another system. That holds
	// for a check too: what a CA or a system answers can store a clock sample,
	// reject a credential, open an alert or pause a computer.
	mcpChange = "change"
	mcpNever  = "never"
)

var mcpAccess = []mcpAccessGroup{
	{area: "certificates", kind: mcpRead, routes: `
GET /api/v1/certificates
GET /api/v1/certificates-elsewhere
GET /api/v1/certificates/{id}
GET /api/v1/certificates/{id}/deletion
GET /api/v1/certificates/{id}/manual
GET /api/v1/csr-requests/{id}
GET /api/v1/search
`},
	{area: "certificates", kind: mcpPreview, routes: `
GET /api/v1/certificates/{id}/dns-plan
POST /api/v1/dns-plan
`},
	{area: "certificates", kind: mcpChange, routes: `
DELETE /api/v1/certificates/{id}/manual/requests/{requestId}
POST /api/v1/certificates
POST /api/v1/certificates/manual
POST /api/v1/certificates/{id}/dns-plan/caa
POST /api/v1/certificates/{id}/force-renew
POST /api/v1/certificates/{id}/issue
POST /api/v1/certificates/{id}/manual/requests
POST /api/v1/certificates/{id}/manual/requests/{requestId}
POST /api/v1/csr-requests
POST /api/v1/csr-requests/{id}/sign
PUT /api/v1/certificates-elsewhere
PUT /api/v1/certificates/{id}/archived
PUT /api/v1/certificates/{id}/paused
PUT /api/v1/certificates/{id}/renewal-timing
`},
	{area: "delivery", kind: mcpRead, routes: `
GET /api/v1/blackouts
GET /api/v1/deployments
GET /api/v1/deployments/{id}
GET /api/v1/consumers/{id}/bindings/{bindingId}/preflights/{jobId}
`},
	{area: "delivery", kind: mcpPreview, routes: `
GET /api/v1/consumers/{id}/delivery-window
POST /api/v1/blackouts/preview
POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/preview
POST /api/v1/consumers/{id}/bindings/{bindingId}/switch-preview
`},
	{area: "delivery", kind: mcpChange, routes: `
DELETE /api/v1/blackouts/{id}
POST /api/v1/blackouts
POST /api/v1/consumers/{id}/bindings/{bindingId}/preflights
POST /api/v1/consumers/{id}/bindings/{bindingId}/probe
POST /api/v1/consumers/{id}/deploy
POST /api/v1/consumers/{id}/import
POST /api/v1/consumers/{id}/preview
POST /api/v1/consumers/{id}/redeploy
POST /api/v1/consumers/{id}/rollback
POST /api/v1/deployments/{id}/retire
POST /api/v1/deployments/{id}/retry
POST /api/v1/deployments/{id}/rollback
POST /api/v1/deployments/{id}/stop
PUT /api/v1/blackouts/{id}
PUT /api/v1/consumers/{id}/bindings/{bindingId}/certificate
PUT /api/v1/consumers/{id}/delivery-window
`},
	{area: "systems", kind: mcpRead, routes: `
GET /api/v1/adapters
GET /api/v1/connection-profiles
GET /api/v1/connection-profiles/{id}/pins
GET /api/v1/consumers
GET /api/v1/consumers/{id}
GET /api/v1/hosts
GET /api/v1/hosts/enrollment-codes
GET /api/v1/hosts/{id}
GET /api/v1/hosts/{id}/adcs-directory
GET /api/v1/hosts/{id}/certificates-elsewhere
GET /api/v1/hosts/{id}/inventory
GET /api/v1/system-setups
GET /api/v1/systems
GET /api/v1/systems/{id}
`},
	{area: "systems", kind: mcpPreview, routes: `
GET /api/v1/system-setups/{id}
POST /api/v1/connection-profiles/{id}/trusted-roots/review
`},
	{area: "systems", kind: mcpChange, routes: `
DELETE /api/v1/connection-profiles/{id}
DELETE /api/v1/connection-profiles/{id}/credential-certificate/prepared
DELETE /api/v1/consumers/{id}
DELETE /api/v1/consumers/{id}/bindings/{bindingId}
DELETE /api/v1/hosts/enrollment-codes/{id}
DELETE /api/v1/hosts/enrollment-codes/{id}/record
DELETE /api/v1/system-setups/{id}
PATCH /api/v1/connection-profiles/{id}
POST /api/v1/connection-profiles/inspect-certificate
POST /api/v1/connection-profiles/{id}/credential-certificate/activate
POST /api/v1/connection-profiles/{id}/credential-certificate/prepare
POST /api/v1/connection-profiles/{id}/inventory
POST /api/v1/connection-profiles/{id}/replacement
POST /api/v1/connection-profiles/{id}/test-connection
POST /api/v1/consumers
POST /api/v1/consumers/{id}/archive
POST /api/v1/consumers/{id}/bindings
POST /api/v1/consumers/{id}/move
POST /api/v1/hosts/automatic-agent-updates
POST /api/v1/hosts/enrolments
POST /api/v1/hosts/{id}/adcs-directory
POST /api/v1/hosts/{id}/agent-update
POST /api/v1/hosts/{id}/agent-update-policy
POST /api/v1/hosts/{id}/delete
POST /api/v1/hosts/{id}/inspect
POST /api/v1/hosts/{id}/mode
POST /api/v1/hosts/{id}/revoke
POST /api/v1/hosts/{id}/windows-roles
POST /api/v1/settings/production-agent-updates
POST /api/v1/settings/production-agent-updates/clear-halt
POST /api/v1/settings/production-agent-updates/release-slot
POST /api/v1/system-setups
POST /api/v1/system-setups/check
POST /api/v1/system-setups/{id}/continue
PUT /api/v1/consumers/{id}/bindings/{bindingId}/endpoints
PUT /api/v1/consumers/{id}/name
PUT /api/v1/consumers/{id}/paused
PUT /api/v1/hosts/{id}/display-name
PUT /api/v1/system-setups/{id}
`},
	{area: "issuers", kind: mcpRead, routes: `
GET /api/v1/ca-catalogue
GET /api/v1/ca-profiles
GET /api/v1/ca-profiles/{id}/adcs/revocation-list
GET /api/v1/ca-profiles/{id}/registration-certificates
GET /api/v1/ca-profiles/{id}/reissue
GET /api/v1/ca-profiles/{id}/retirement
GET /api/v1/ca-profiles/{id}/templates
GET /api/v1/ca-profiles/{id}/templates/{templateId}
GET /api/v1/ca-profiles/{id}/trust
GET /api/v1/ca-reissues
GET /api/v1/ca-reissues/{id}
GET /api/v1/dns-profiles
GET /api/v1/dns-providers
GET /api/v1/issuing-cas/{id}
GET /api/v1/issuing-cas/{id}/change-plan
GET /api/v1/issuing-cas/{id}/draft
GET /api/v1/issuing-cas/{id}/policy
GET /api/v1/issuing-cas/{id}/revocations
`},
	{area: "issuers", kind: mcpPreview, routes: `
GET /api/v1/dns-profiles/{id}/retirement
`},
	{area: "issuers", kind: mcpChange, routes: `
DELETE /api/v1/ca-profiles/{id}
DELETE /api/v1/ca-profiles/{id}/templates/{templateId}
DELETE /api/v1/dns-profiles/{id}
POST /api/v1/ca-profiles/adcs
POST /api/v1/ca-profiles/{id}/reset
POST /api/v1/ca-profiles/{id}/retire
POST /api/v1/ca-profiles/{id}/template-assignments
POST /api/v1/ca-profiles/{id}/templates
POST /api/v1/ca-profiles/{id}/test
POST /api/v1/dns-profiles/{id}/replacement
POST /api/v1/dns-profiles/{id}/retire
POST /api/v1/dns-profiles/{id}/test
POST /api/v1/dns-profiles/{id}/test-cleanup
POST /api/v1/issuing-cas/{id}/retry-crl
POST /api/v1/issuing-cas/{id}/test-addresses
PUT /api/v1/ca-profiles/{id}
PUT /api/v1/ca-profiles/{id}/adcs
PUT /api/v1/ca-profiles/{id}/adcs/revocation-list
PUT /api/v1/ca-profiles/{id}/templates/{templateId}
PUT /api/v1/dns-profiles/{id}/zones
`},
	{area: "enrollment", kind: mcpRead, routes: `
GET /api/v1/acme-profiles
GET /api/v1/acme-profiles/{id}/accounts
GET /api/v1/acme-profiles/{id}/eab
GET /api/v1/acme-profiles/{id}/orders
GET /api/v1/scep-profiles
GET /api/v1/scep-profiles/{id}
GET /api/v1/scep-profiles/{id}/challenges
GET /api/v1/scep-profiles/{id}/requests
`},
	{area: "enrollment", kind: mcpPreview, routes: `
POST /api/v1/acme-profiles/{id}/cert-manager
`},
	{area: "enrollment", kind: mcpChange, routes: `
DELETE /api/v1/acme-profiles/{id}/eab/{key}
DELETE /api/v1/scep-profiles/{id}
DELETE /api/v1/scep-profiles/{id}/challenges/{challenge}
DELETE /api/v1/scep-profiles/{id}/grant
POST /api/v1/acme-profiles
POST /api/v1/acme-profiles/{id}/accounts/{account}/deactivate
POST /api/v1/scep-profiles/{id}/intune-assignments
POST /api/v1/scep-profiles/{id}/intune-certificate
POST /api/v1/scep-profiles/{id}/intune-check
POST /api/v1/scep-profiles/{id}/intune-mark
POST /api/v1/scep-profiles/{id}/intune-profiles
PUT /api/v1/scep-profiles/{id}/intune-connection
`},
	{area: "approvals", kind: mcpRead, routes: `
GET /api/v1/approvals
GET /api/v1/device-requests
GET /api/v1/requests
GET /api/v1/requests/options
GET /api/v1/requests/{id}
GET /api/v1/users/{id}/approvals
`},
	{area: "approvals", kind: mcpChange, routes: `
POST /api/v1/approvals/preview
POST /api/v1/approvals/{id}/revoke
POST /api/v1/requests
`},
	{area: "work", kind: mcpRead, routes: `
GET /api/v1/alerts
GET /api/v1/incidents
GET /api/v1/jobs
GET /api/v1/jobs/{id}
GET /api/v1/repairs
`},
	{area: "work", kind: mcpChange, routes: `
POST /api/v1/alerts/clear
POST /api/v1/jobs/{id}/adcs-recovery
POST /api/v1/jobs/{id}/close
POST /api/v1/jobs/{id}/close/review
POST /api/v1/jobs/{id}/retry
POST /api/v1/jobs/{id}/run-now
POST /api/v1/repairs
`},
	{area: "discovery", kind: mcpRead, routes: `
GET /api/v1/discovery/ct-watches
GET /api/v1/discovery/ct-watches/{id}/issuances
GET /api/v1/discovery/managed
GET /api/v1/discovery/monitor-policy
GET /api/v1/discovery/monitored-endpoints
GET /api/v1/discovery/monitored-endpoints/{id}
GET /api/v1/discovery/policy
GET /api/v1/discovery/ssh-hosts
GET /api/v1/discovery/scan-jobs
GET /api/v1/discovery/scan-runs/{id}
GET /api/v1/discovery/sightings
GET /api/v1/discovery/sightings/{id}
GET /api/v1/discovery/sources
GET /api/v1/discovery/summary
`},
	{area: "discovery", kind: mcpChange, routes: `
DELETE /api/v1/discovery/ct-watches/{id}
DELETE /api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement
DELETE /api/v1/discovery/monitored-endpoints/{id}
DELETE /api/v1/discovery/ssh-hosts/{id}
DELETE /api/v1/discovery/scan-jobs/{id}
DELETE /api/v1/discovery/sightings/{id}/claim/draft
POST /api/v1/discovery/ct-watches
POST /api/v1/discovery/ct-watches/{id}/poll
POST /api/v1/discovery/monitored-endpoints
POST /api/v1/discovery/monitored-endpoints/{id}/probe
POST /api/v1/discovery/ssh-hosts
POST /api/v1/discovery/ssh-hosts/{id}/replace-key
POST /api/v1/discovery/ssh-hosts/{id}/run
POST /api/v1/discovery/scan-jobs
POST /api/v1/discovery/scan-jobs/{id}/run
POST /api/v1/discovery/sightings/{id}/claim
POST /api/v1/discovery/sightings/{id}/monitor
PUT /api/v1/discovery/ct-watches/{id}
PUT /api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement
PUT /api/v1/discovery/monitor-policy
PUT /api/v1/discovery/monitored-endpoints/{id}
PUT /api/v1/discovery/networks
PUT /api/v1/discovery/policy
PUT /api/v1/discovery/ssh-hosts/{id}
PUT /api/v1/discovery/scan-jobs/{id}
`},
	{area: "reports", kind: mcpRead, routes: `
GET /api/v1/audit
GET /api/v1/audit/verify
GET /api/v1/customer-reports
GET /api/v1/customer-reports/{id}/report
GET /api/v1/overview-mail
GET /api/v1/reports/certificates
`},
	{area: "reports", kind: mcpChange, routes: `
DELETE /api/v1/customer-reports/{id}
POST /api/v1/customer-reports
POST /api/v1/customer-reports/{id}/note
POST /api/v1/customer-reports/{id}/send
POST /api/v1/overview-mail/send
PUT /api/v1/customer-reports/provider
PUT /api/v1/customer-reports/retention
PUT /api/v1/customer-reports/{id}
`},
	{area: "server", kind: mcpRead, routes: `
GET /api/v1/backup-status
GET /api/v1/cleanup
GET /api/v1/mcp/tokens
GET /api/v1/notification-channel-kinds
GET /api/v1/notification-channels
GET /api/v1/notification-channels/{id}
GET /api/v1/notification-outbox
GET /api/v1/notification-rules
GET /api/v1/notification-rules/{id}
GET /api/v1/policy
GET /api/v1/retention
GET /api/v1/secret-stores
GET /api/v1/settings/access-policy
GET /api/v1/settings/confirm-again
GET /api/v1/settings/issuance
GET /api/v1/settings/mcp
GET /api/v1/settings/monitoring
GET /api/v1/settings/production-agent-updates
GET /api/v1/setup-guide
GET /api/v1/team-access
GET /api/v1/teams
GET /api/v1/updates/expiry-warnings
`},
	{area: "server", kind: mcpPreview, routes: `
GET /api/v1/policy/renewal-default
GET /api/v1/settings/device-addresses
`},
	{area: "server", kind: mcpChange, routes: `
DELETE /api/v1/notification-channels/{id}
DELETE /api/v1/notification-rules/{id}
DELETE /api/v1/secret-stores/{id}
DELETE /api/v1/settings/metrics-token
POST /api/v1/notification-channels/{id}/test
POST /api/v1/notification-rules
POST /api/v1/secret-stores/{id}/test
POST /api/v1/setup-guide/finish
PUT /api/v1/notification-rules/{id}
PUT /api/v1/policy
PUT /api/v1/policy/renewal-default
PUT /api/v1/retention
PUT /api/v1/settings/issuance
PUT /api/v1/settings/metrics
PUT /api/v1/setup-guide
`},
	{kind: mcpNever, why: "A person decides this in the console: it approves something, asks for a confirmation, prepares one, or gives the server a file.", routes: `
POST /api/v1/acme-profiles/{id}/accounts/{account}/renew-grant
POST /api/v1/acme-profiles/{id}/activate
POST /api/v1/alerts/{id}/resume-enrollment
POST /api/v1/approvals
POST /api/v1/approvals/reauth
POST /api/v1/approvals/{id}/confirm
POST /api/v1/approvals/{id}/confirm/reauth
POST /api/v1/ca-profiles/{id}/adcs/revocation-list/file
POST /api/v1/ca-profiles/{id}/reissue
POST /api/v1/ca-profiles/{id}/reissue/reauth
POST /api/v1/ca-profiles/{id}/reissue/review
POST /api/v1/ca-reissues
POST /api/v1/ca-reissues/reauth
POST /api/v1/ca-reissues/review
POST /api/v1/ca-reissues/{id}/state
POST /api/v1/certificates/{id}/change
POST /api/v1/certificates/{id}/change/reauth
POST /api/v1/certificates/{id}/change/review
POST /api/v1/certificates/{id}/deletion
POST /api/v1/certificates/{id}/deletion/reauth
POST /api/v1/certificates/{id}/name/reauth
POST /api/v1/cleanup/reauth
POST /api/v1/cleanup/review
POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization
POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/reauth
POST /api/v1/deployments/{id}/upload-resolution
POST /api/v1/device-requests/{id}/decision
POST /api/v1/hosts/{id}/confirm
POST /api/v1/hosts/{id}/reinstate
POST /api/v1/hosts/{id}/reject
POST /api/v1/requests/{id}/approve
POST /api/v1/requests/{id}/reject
POST /api/v1/restore/acknowledge
POST /api/v1/scep-profiles/{id}/grant
POST /api/v1/scep-profiles/{id}/requests/{request}/approve
POST /api/v1/scep-profiles/{id}/requests/{request}/deny
POST /api/v1/scep-profiles/{id}/requests/{request}/revoked
POST /api/v1/scep-profiles/{id}/resume
POST /api/v1/settings/device-addresses/check
POST /api/v1/settings/device-addresses/reauth
POST /api/v1/settings/device-addresses/review
PUT /api/v1/certificates/{id}/name
PUT /api/v1/cleanup
PUT /api/v1/scep-profiles/{id}/without-label
PUT /api/v1/settings/confirm-again
PUT /api/v1/settings/device-addresses
`},
	{kind: mcpNever, why: "The request or the answer holds a password, key, token or code. What a program reads or writes ends up in its transcript.", routes: `
POST /api/v1/acme-profiles/{id}/eab
POST /api/v1/ca-profiles
POST /api/v1/certificates/{id}/versions/{versionId}/bundle
POST /api/v1/certificates/{id}/versions/{versionId}/bundle/reauth
POST /api/v1/connection-profiles
POST /api/v1/discovery/ct-sources
POST /api/v1/discovery/sightings/{id}/import-key
POST /api/v1/dns-profiles
POST /api/v1/hosts/enrollment-codes
POST /api/v1/hosts/{id}/pkcs12-passwords
POST /api/v1/notification-channels
POST /api/v1/scep-profiles
POST /api/v1/scep-profiles/{id}/challenge
POST /api/v1/scep-profiles/{id}/challenges
POST /api/v1/secret-stores
POST /api/v1/secret-stores/{id}/reauth
POST /api/v1/settings/metrics-token
PUT /api/v1/ca-profiles/{id}/eab
PUT /api/v1/connection-profiles/{id}/credential
PUT /api/v1/discovery/ct-sources/{id}
PUT /api/v1/dns-profiles/{id}/credential
PUT /api/v1/notification-channels/{id}
PUT /api/v1/scep-profiles/{id}
PUT /api/v1/secret-stores/{id}
PUT /api/v1/settings/heartbeat
`},
	{kind: mcpNever, why: "It changes who may see or do what. A token must not widen itself or anybody else.", routes: `
DELETE /api/v1/mcp/tokens/{id}
POST /api/v1/mcp/tokens
POST /api/v1/mcp/tokens/reauth
POST /api/v1/mcp/tokens/{id}/delete
PUT /api/v1/mcp/tokens/{id}/scopes
POST /api/v1/mcp/tokens/{id}/scopes/reauth
POST /api/v1/settings/mcp/reauth
POST /api/v1/teams
PUT /api/v1/certificates/{id}/owner-team
PUT /api/v1/connection-profiles/{id}/available-teams
PUT /api/v1/consumers/{id}/owner-team
PUT /api/v1/settings/access-policy
PUT /api/v1/settings/mcp
PUT /api/v1/teams/{id}
`},
	{kind: mcpNever, why: "It sets up a CA, changes what computers trust, or destroys a key or certificate for good.", routes: `
DELETE /api/v1/certificates/{id}/leaked-key
DELETE /api/v1/issuing-cas/{id}/draft
POST /api/v1/ca-profiles/{id}/trust
POST /api/v1/certificates/{id}/expired-keys/erase
POST /api/v1/certificates/{id}/versions/{versionId}/leaked-key
POST /api/v1/certificates/{id}/versions/{versionId}/revoke-acme
POST /api/v1/issuing-cas
POST /api/v1/issuing-cas/subordinate
POST /api/v1/issuing-cas/{id}/activate
POST /api/v1/issuing-cas/{id}/policy/review
POST /api/v1/issuing-cas/{id}/prepare-activation
POST /api/v1/issuing-cas/{id}/renewal
POST /api/v1/issuing-cas/{id}/revocations
POST /api/v1/issuing-cas/{id}/template-logon
PUT /api/v1/connection-profiles/{id}/pins
PUT /api/v1/connection-profiles/{id}/trusted-roots
PUT /api/v1/issuing-cas/{id}/policy
PUT /api/v1/issuing-cas/{id}/signed-certificate
`},
	{kind: mcpNever, why: "It answers with a file or a script for a person to save. The facts in it are in the read routes.", routes: `
GET /api/v1/certificates/{id}/manual/requests/{requestId}
GET /api/v1/connection-profiles/{id}/credential-certificate
GET /api/v1/connection-profiles/{id}/credential-certificate/prepared
GET /api/v1/csr-requests/{id}/certificate/{format}
GET /api/v1/customer-reports/{id}/document
GET /api/v1/issuing-cas/{id}/csr
GET /api/v1/issuing-cas/{id}/publications/{file}
GET /api/v1/reports/audit
GET /api/v1/reports/expiry.ics
GET /api/v1/requests/{id}/certificate-chain
GET /api/v1/scep-profiles/{id}/intune-script
`},
	{kind: mcpNever, why: "A person asks from the tray of their computer, with a code instead of an account.", routes: `
POST /api/v1/device-requests
POST /api/v1/device-requests/options
`},
	{kind: mcpNever, why: "It belongs to the whole installation or to signing in. A token belongs to one tenant.", routes: `
DELETE /api/v1/auth/entra/credential/prepared
DELETE /api/v1/installation/notification-channels/{id}
DELETE /api/v1/session
GET /api/v1/agent-packages/{platform}
GET /api/v1/auth/entra/config
GET /api/v1/auth/entra/credential
GET /api/v1/auth/entra/credential/prepared
GET /api/v1/auth/entra/start
GET /api/v1/auth/flows/{id}
GET /api/v1/auth/ldap/config
GET /api/v1/auth/ldap/tenant/config
GET /api/v1/auth/options
GET /api/v1/console/names
GET /api/v1/health
GET /api/v1/installation/alerts
GET /api/v1/installation/backup
GET /api/v1/installation/confirm-again
GET /api/v1/installation/notification-channel-kinds
GET /api/v1/installation/notification-channels
GET /api/v1/installation/notification-outbox
GET /api/v1/installation/shared-names
GET /api/v1/internal-ca
GET /api/v1/server-settings
GET /api/v1/session
GET /api/v1/settings/console-address
GET /api/v1/tenant-conversion
GET /api/v1/tenants
GET /api/v1/tenants/saml
GET /api/v1/tenants/{id}/contents
GET /api/v1/updates
GET /api/v1/users
POST /api/v1/auth/entra/callback
POST /api/v1/auth/entra/credential/activate
POST /api/v1/auth/entra/credential/prepare
POST /api/v1/auth/entra/credential/test
POST /api/v1/auth/entra/deactivate
POST /api/v1/auth/ldap/activate
POST /api/v1/auth/ldap/deactivate
POST /api/v1/auth/ldap/remove
POST /api/v1/auth/ldap/tenant/activate
POST /api/v1/auth/ldap/tenant/deactivate
POST /api/v1/auth/ldap/tenant/remove
POST /api/v1/auth/ldap/tenant/test
POST /api/v1/auth/ldap/test
POST /api/v1/auth/reauth
POST /api/v1/backups
POST /api/v1/bootstrap
POST /api/v1/installation/alerts/clear
POST /api/v1/installation/backups
POST /api/v1/installation/notification-channels
POST /api/v1/installation/notification-channels/{id}/test
POST /api/v1/installation/restore/acknowledge
POST /api/v1/server-settings/confirm
POST /api/v1/server-settings/revert
POST /api/v1/server-settings/review
POST /api/v1/session
POST /api/v1/session/password
POST /api/v1/session/recover
POST /api/v1/session/switch
POST /api/v1/tenant-conversion
POST /api/v1/tenant-conversion/sign-out-others
POST /api/v1/tenants/create
POST /api/v1/tenants/delete
POST /api/v1/tenants/deletion-wait
POST /api/v1/tenants/networks
POST /api/v1/tenants/networks/review
POST /api/v1/tenants/rename
POST /api/v1/tenants/restore
POST /api/v1/tenants/retention
POST /api/v1/tenants/saml
POST /api/v1/tenants/state
POST /api/v1/updates/cancel
POST /api/v1/updates/check
POST /api/v1/updates/install
POST /api/v1/updates/install/reauth
POST /api/v1/updates/prepare
POST /api/v1/users
POST /api/v1/users/{id}/delete
POST /api/v1/users/{id}/disable
POST /api/v1/users/{id}/enable
POST /api/v1/users/{id}/reset-password
POST /api/v1/users/{id}/retire
POST /api/v1/users/{id}/role
PUT /api/v1/auth/entra/config
PUT /api/v1/auth/ldap/config
PUT /api/v1/auth/ldap/tenant/config
PUT /api/v1/installation/backup
PUT /api/v1/installation/confirm-again
PUT /api/v1/installation/console-places/{bindingId}
PUT /api/v1/installation/notification-channels/{id}
PUT /api/v1/installation/shared-names
PUT /api/v1/server-settings
PUT /api/v1/settings/console-address
PUT /api/v1/updates/policy
`},
}
