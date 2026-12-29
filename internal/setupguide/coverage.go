package setupguide

import (
	"fmt"
	"slices"
	"strings"
)

type coverageGroup struct {
	step, mode, evidence, reason string
	items                        string
}

// Offered settings name the editor ID, action or direct link in the indicated
// step. Exclusions explain where the setting belongs outside setup.
var coverage = []coverageGroup{
	{step: "excluded", reason: "Switching a service requires an existing binding and an issued replacement. Review the pairing and its delivery in Systems after setup.", items: `
api:POST /api/v1/consumers/{id}/bindings/{bindingId}/switch-preview
api:PUT /api/v1/consumers/{id}/bindings/{bindingId}/certificate
`},
	{step: "excluded", reason: "Maintenance windows depend on a specific consumer's operating schedule, and the window of one place on its service. Set them in Systems after creating the destination: the system's under Settings, a place's own in the menu of that place.", items: `
api:GET /api/v1/consumers/{id}/delivery-window
api:PUT /api/v1/consumers/{id}/delivery-window
setting:PUT /api/v1/consumers/{id}/delivery-window#current
setting:PUT /api/v1/consumers/{id}/delivery-window#days
setting:PUT /api/v1/consumers/{id}/delivery-window#startUtc
setting:PUT /api/v1/consumers/{id}/delivery-window#endUtc
setting:PUT /api/v1/consumers/{id}/delivery-window#timeZone
setting:PUT /api/v1/consumers/{id}/delivery-window#place
`},
	{step: "excluded", reason: "A secret store is optional and has its own page, Settings > Secret stores. The forms for a DNS provider and a connection offer it next to the credential, also during setup.", items: `
api:GET /api/v1/secret-stores
api:POST /api/v1/secret-stores
api:PUT /api/v1/secret-stores/{id}
api:DELETE /api/v1/secret-stores/{id}
api:POST /api/v1/secret-stores/{id}/test
api:POST /api/v1/secret-stores/{id}/reauth
setting:PUT /api/v1/secret-stores/{id}#revision
setting:PUT /api/v1/secret-stores/{id}#name
setting:PUT /api/v1/secret-stores/{id}#address
setting:PUT /api/v1/secret-stores/{id}#trustedRootsPem
setting:PUT /api/v1/secret-stores/{id}#namespace
setting:PUT /api/v1/secret-stores/{id}#roleId
setting:PUT /api/v1/secret-stores/{id}#secretId
`},
	{step: "excluded", reason: "A blackout period is a planned exception for systems that already receive certificates. Set it in Settings > Blackout periods when a change freeze is planned.", items: `
api:GET /api/v1/blackouts
api:POST /api/v1/blackouts
api:POST /api/v1/blackouts/preview
api:PUT /api/v1/blackouts/{id}
api:DELETE /api/v1/blackouts/{id}
setting:PUT /api/v1/blackouts/{id}#revision
setting:PUT /api/v1/blackouts/{id}#name
setting:PUT /api/v1/blackouts/{id}#reason
setting:PUT /api/v1/blackouts/{id}#starts
setting:PUT /api/v1/blackouts/{id}#ends
setting:PUT /api/v1/blackouts/{id}#timeZone
setting:PUT /api/v1/blackouts/{id}#allSystems
setting:PUT /api/v1/blackouts/{id}#consumerIds
`},
	{step: "signin", mode: "linked", evidence: "['Open Users', '#settings/users']", items: `
api:GET /api/v1/users
api:GET /api/v1/settings/access-policy
api:PUT /api/v1/settings/access-policy
setting:PUT /api/v1/settings/access-policy#feature
setting:PUT /api/v1/settings/access-policy#enabled
`},
	{step: "excluded", reason: "Windows tray suggestions start on, and the linked Users page turns them off. An exception for one computer requires an enrolled host that has reported its platform. Set it under Agents after enrollment.", items: `
setting:PUT /api/v1/settings/access-policy#hostId
setting:PUT /api/v1/settings/access-policy#choice
`},
	{step: "excluded", reason: "A sign-in confirms approvals for one hour, which suits a first setup. Settings > Sign-in changes it.", items: `
api:GET /api/v1/settings/confirm-again
api:PUT /api/v1/settings/confirm-again
setting:PUT /api/v1/settings/confirm-again#value
api:GET /api/v1/installation/confirm-again
api:PUT /api/v1/installation/confirm-again
`},
	{step: "excluded", reason: "Windows tray groups are configured in Settings > Users after the Windows hosts have enrolled and checked in.", items: `
setting:PUT /api/v1/settings/access-policy#group
setting:PUT /api/v1/settings/access-policy#move
`},
	{step: "excluded", reason: "The access editor supplies the revision to reject a stale choice.", items: `
setting:PUT /api/v1/settings/access-policy#revision
`},
	{step: "excluded", reason: "First-administrator bootstrap finishes before the guide is available.", items: `
api:POST /api/v1/bootstrap
`},
	{step: "platform", mode: "linked", evidence: "['Open Backup', '#settings/backup']", items: `
api:GET /api/v1/backup-status
api:POST /api/v1/backups
`},
	{step: "excluded", reason: "These settings exist only after the conversion to tenants, for platform administrators. Settings > Installation alerts and Settings > Backup have their editors.", items: `
api:GET /api/v1/installation/alerts
api:POST /api/v1/installation/alerts/clear
api:GET /api/v1/installation/backup
api:PUT /api/v1/installation/backup
api:POST /api/v1/installation/backups
api:POST /api/v1/installation/restore/acknowledge
api:GET /api/v1/installation/shared-names
api:PUT /api/v1/installation/shared-names
api:PUT /api/v1/installation/console-places/{bindingId}
api:GET /api/v1/installation/notification-channel-kinds
api:GET /api/v1/installation/notification-channels
api:POST /api/v1/installation/notification-channels
api:PUT /api/v1/installation/notification-channels/{id}
api:DELETE /api/v1/installation/notification-channels/{id}
api:POST /api/v1/installation/notification-channels/{id}/test
api:GET /api/v1/installation/notification-outbox
`},
	{step: "excluded", reason: "The guide displays readiness observations. Console trust material, external backup jobs and the server health checks have no setup editor.", items: `
api:GET /api/v1/console/names
api:GET /api/v1/health
api:GET /api/v1/internal-ca
`},
	{step: "notifications", mode: "linked", evidence: "['Configure monitoring', '#settings/monitoring']", items: `
api:GET /api/v1/settings/monitoring
api:PUT /api/v1/settings/heartbeat
setting:PUT /api/v1/settings/heartbeat#enabled
setting:PUT /api/v1/settings/heartbeat#intervalMinutes
setting:PUT /api/v1/settings/heartbeat#failureSuffix
setting:PUT /api/v1/settings/heartbeat#url
api:PUT /api/v1/settings/metrics
setting:PUT /api/v1/settings/metrics#includeCertificateNames
api:POST /api/v1/settings/metrics-token
api:DELETE /api/v1/settings/metrics-token
`},
	{step: "signin", mode: "embedded", evidence: "id=\"signin-form-host\"", items: `
api:GET /api/v1/auth/entra/config
api:PUT /api/v1/auth/entra/config
setting:PUT /api/v1/auth/entra/config#clientId
setting:PUT /api/v1/auth/entra/config#directorySessionMinutes
setting:PUT /api/v1/auth/entra/config#loginLabel
setting:PUT /api/v1/auth/entra/config#localSignIn
setting:PUT /api/v1/auth/entra/config#protocol
setting:PUT /api/v1/auth/entra/config#roleSources
setting:PUT /api/v1/auth/entra/config#samlEntityId
setting:PUT /api/v1/auth/entra/config#samlSigningCertificate
setting:PUT /api/v1/auth/entra/config#tenantId
`},
	{step: "sources", mode: "linked", evidence: "['Console address', '#settings/address']", items: `
api:GET /api/v1/settings/console-address
api:PUT /api/v1/settings/console-address
setting:PUT /api/v1/settings/console-address#revision
setting:PUT /api/v1/settings/console-address#selectedUrl
`},
	{step: "signin", mode: "embedded", evidence: "'signin-prepare'", items: `
api:GET /api/v1/auth/entra/credential
api:POST /api/v1/auth/entra/credential/prepare
`},
	{step: "signin", mode: "embedded", evidence: "'signin-discard'", items: `
api:DELETE /api/v1/auth/entra/credential/prepared
api:GET /api/v1/auth/entra/credential/prepared
`},
	{step: "signin", mode: "embedded", evidence: "'signin-test'", items: `
api:POST /api/v1/auth/entra/credential/test
`},
	{step: "signin", mode: "embedded", evidence: "'signin-activate'", items: `
api:POST /api/v1/auth/entra/credential/activate
`},
	{step: "signin", mode: "embedded", evidence: "'signin-deactivate'", items: `
api:POST /api/v1/auth/entra/deactivate
`},
	{step: "signin", mode: "embedded", evidence: "id=\"${kind.id}-form-host\"", items: `
api:GET /api/v1/auth/ldap/config
api:PUT /api/v1/auth/ldap/config
api:GET /api/v1/auth/ldap/tenant/config
api:PUT /api/v1/auth/ldap/tenant/config
setting:PUT /api/v1/auth/ldap/config#directory
setting:PUT /api/v1/auth/ldap/tenant/config#directory
setting:PUT /api/v1/auth/ldap/config#directorySessionMinutes
setting:PUT /api/v1/auth/ldap/tenant/config#directorySessionMinutes
setting:PUT /api/v1/auth/ldap/config#serviceBindDn
setting:PUT /api/v1/auth/ldap/tenant/config#serviceBindDn
setting:PUT /api/v1/auth/ldap/config#serviceBindPassword
setting:PUT /api/v1/auth/ldap/tenant/config#serviceBindPassword
setting:PUT /api/v1/auth/ldap/config#version
setting:PUT /api/v1/auth/ldap/tenant/config#version
`},
	{step: "signin", mode: "embedded", evidence: "id=\"${kind.id}-test-host\"", items: `
api:POST /api/v1/auth/ldap/test
api:POST /api/v1/auth/ldap/tenant/test
`},
	{step: "signin", mode: "embedded", evidence: "'ldap-activate'", items: `
api:POST /api/v1/auth/ldap/activate
api:POST /api/v1/auth/ldap/tenant/activate
`},
	{step: "signin", mode: "embedded", evidence: "'ldap-deactivate'", items: `
api:POST /api/v1/auth/ldap/deactivate
api:POST /api/v1/auth/ldap/tenant/deactivate
`},
	{step: "signin", mode: "embedded", evidence: "'ldap-remove'", items: `
api:POST /api/v1/auth/ldap/remove
api:POST /api/v1/auth/ldap/tenant/remove
`},
	{step: "policies", mode: "linked", evidence: "['Open Teams', '#settings/teams']", items: `
api:GET /api/v1/teams
api:POST /api/v1/teams
api:PUT /api/v1/teams/{id}
api:PUT /api/v1/certificates/{id}/owner-team
api:PUT /api/v1/consumers/{id}/owner-team
api:PUT /api/v1/connection-profiles/{id}/available-teams
setting:POST /api/v1/teams#name
setting:POST /api/v1/teams#allowedNamePatterns
setting:POST /api/v1/teams#memberSources
setting:POST /api/v1/teams#caProfileIds
setting:POST /api/v1/teams#dnsProfileIds
setting:POST /api/v1/teams#connectionProfileIds
setting:PUT /api/v1/teams/{id}#name
setting:PUT /api/v1/teams/{id}#allowedNamePatterns
setting:PUT /api/v1/teams/{id}#memberSources
setting:PUT /api/v1/teams/{id}#caProfileIds
setting:PUT /api/v1/teams/{id}#dnsProfileIds
setting:PUT /api/v1/teams/{id}#connectionProfileIds
setting:PUT /api/v1/certificates/{id}/owner-team#teamId
setting:PUT /api/v1/consumers/{id}/owner-team#teamId
setting:PUT /api/v1/connection-profiles/{id}/available-teams#teamIds
`},
	{step: "sources", mode: "embedded", evidence: "action: 'test-ca'", items: `
api:POST /api/v1/ca-profiles/{id}/test
`},
	{step: "sources", mode: "linked", evidence: "['Edit ACME profiles', '#settings/ca']", items: `
api:PUT /api/v1/ca-profiles/{id}
`},
	{step: "sources", mode: "embedded", evidence: "editor('ca', 'Add an ACME CA')", items: `
api:GET /api/v1/ca-catalogue
api:GET /api/v1/ca-profiles
api:POST /api/v1/ca-profiles
ca-source:acme
ca:appviewx
ca:aws-acm
ca:caddy
ca:certum
ca:cyberark
ca:digicert
ca:digicert-tlm
ca:ejbca
ca:globalsign-atlas-emea
ca:harica-flexible
ca:keyfactor-acme
ca:openbao-pki
ca:redhat-idm
ca:securitls
ca:step-ca
ca:swisssign-horizon
ca:vault-pki
ca:google
ca:google-staging
ca:letsencrypt
ca:letsencrypt-staging
ca:other
ca:sectigo
ca:sslcom-ecc
ca:sslcom-rsa
ca:zerossl
`},
	{step: "sources", mode: "embedded", evidence: "editor('issuing-ca', 'Create a VERNIMP CA')", items: `
api:POST /api/v1/issuing-cas
api:POST /api/v1/issuing-cas/subordinate
ca-source:vernimp
`},
	{step: "sources", mode: "embedded", evidence: "editor('adcs', 'Add Microsoft AD CS')", items: `
api:POST /api/v1/ca-profiles/adcs
ca-source:adcs-agent
setting:POST /api/v1/ca-profiles/adcs#allowClientAuth
setting:POST /api/v1/ca-profiles/adcs#allowedNames
setting:POST /api/v1/ca-profiles/adcs#allowedSuffixes
setting:POST /api/v1/ca-profiles/adcs#caConfig
setting:POST /api/v1/ca-profiles/adcs#environment
setting:POST /api/v1/ca-profiles/adcs#hostId
setting:POST /api/v1/ca-profiles/adcs#hostIds
setting:POST /api/v1/ca-profiles/adcs#issuerRootsPem
setting:POST /api/v1/ca-profiles/adcs#name
setting:POST /api/v1/ca-profiles/adcs#renewalDays
setting:POST /api/v1/ca-profiles/adcs#template
`},
	{step: "excluded", reason: "The server reads the lists of a Windows CA by itself, once it has issued a certificate. The addresses, an own address and an upload are under Certificate authorities.", items: `
api:GET /api/v1/ca-profiles/{id}/adcs/revocation-list
api:PUT /api/v1/ca-profiles/{id}/adcs/revocation-list
api:POST /api/v1/ca-profiles/{id}/adcs/revocation-list/file
setting:PUT /api/v1/ca-profiles/{id}/adcs/revocation-list#address
setting:PUT /api/v1/ca-profiles/{id}/adcs/revocation-list#enabled
setting:PUT /api/v1/ca-profiles/{id}/adcs/revocation-list#key
setting:PUT /api/v1/ca-profiles/{id}/adcs/revocation-list#readNow
setting:PUT /api/v1/ca-profiles/{id}/adcs/revocation-list#acceptLower
setting:PUT /api/v1/ca-profiles/{id}/adcs/revocation-list#review
`},
	{step: "excluded", reason: "Edit AD CS profiles from Certificate authorities after initial setup.", items: `
api:PUT /api/v1/ca-profiles/{id}/adcs
setting:PUT /api/v1/ca-profiles/{id}/adcs#allowClientAuth
setting:PUT /api/v1/ca-profiles/{id}/adcs#allowedNames
setting:PUT /api/v1/ca-profiles/{id}/adcs#allowedSuffixes
setting:PUT /api/v1/ca-profiles/{id}/adcs#caConfig
setting:PUT /api/v1/ca-profiles/{id}/adcs#environment
setting:PUT /api/v1/ca-profiles/{id}/adcs#hostId
setting:PUT /api/v1/ca-profiles/{id}/adcs#hostIds
setting:PUT /api/v1/ca-profiles/{id}/adcs#issuerRootsPem
setting:PUT /api/v1/ca-profiles/{id}/adcs#name
setting:PUT /api/v1/ca-profiles/{id}/adcs#renewalDays
setting:PUT /api/v1/ca-profiles/{id}/adcs#template
`},
	{step: "sources", mode: "embedded", evidence: "action: 'setup-issuing-ca'", items: `
api:GET /api/v1/issuing-cas/{id}
api:GET /api/v1/issuing-cas/{id}/csr
api:POST /api/v1/issuing-cas/{id}/activate
api:POST /api/v1/issuing-cas/{id}/prepare-activation
api:PUT /api/v1/issuing-cas/{id}/signed-certificate
`},
	{step: "sources", mode: "linked", evidence: "['Manage External Account Binding credentials', '#settings/ca']", items: `
api:PUT /api/v1/ca-profiles/{id}/eab
`},
	{step: "excluded", reason: "Replacing many certificates needs certificates that were already issued. Start it under Certificates or in Settings > Certificate authorities.", items: `
api:GET /api/v1/ca-profiles/{id}/reissue
api:POST /api/v1/ca-profiles/{id}/reissue
api:POST /api/v1/ca-profiles/{id}/reissue/reauth
api:POST /api/v1/ca-profiles/{id}/reissue/review
`},
	{step: "excluded", reason: "Inbound ACME enrollment uses a configured VERNIMP issuing CA. Set its validation policy and manage enrollment grants in Settings → ACME enrollment after setup.", items: `
api:GET /api/v1/acme-profiles
api:POST /api/v1/acme-profiles
api:POST /api/v1/acme-profiles/{id}/activate
api:POST /api/v1/acme-profiles/{id}/cert-manager
api:GET /api/v1/acme-profiles/{id}/eab
api:POST /api/v1/acme-profiles/{id}/eab
api:DELETE /api/v1/acme-profiles/{id}/eab/{key}
api:GET /api/v1/acme-profiles/{id}/accounts
api:POST /api/v1/acme-profiles/{id}/accounts/{account}/deactivate
api:POST /api/v1/acme-profiles/{id}/accounts/{account}/renew-grant
api:GET /api/v1/acme-profiles/{id}/orders
`},
	{step: "sources", mode: "linked", evidence: "['SCEP and EST profiles', '#settings/scep']", items: `
api:GET /api/v1/scep-profiles
api:POST /api/v1/scep-profiles
`},
	{step: "excluded", reason: "Whether an EST profile also answers at the address without a label is for devices that cannot enter a path, and only one profile can. Choose it on the page of that profile after setup.", items: `
api:PUT /api/v1/scep-profiles/{id}/without-label
setting:PUT /api/v1/scep-profiles/{id}/without-label#on
setting:PUT /api/v1/scep-profiles/{id}/without-label#current
`},
	{step: "excluded", reason: "Challenges, enrollment secrets, approvals, the connection to Intune and the production grant belong to one SCEP or EST profile and its devices. Manage them on the page of the profile after setup.", items: `
api:GET /api/v1/scep-profiles/{id}
api:PUT /api/v1/scep-profiles/{id}
api:DELETE /api/v1/scep-profiles/{id}
api:POST /api/v1/scep-profiles/{id}/grant
api:DELETE /api/v1/scep-profiles/{id}/grant
api:POST /api/v1/scep-profiles/{id}/challenge
api:POST /api/v1/scep-profiles/{id}/intune-certificate
api:GET /api/v1/scep-profiles/{id}/intune-script
api:PUT /api/v1/scep-profiles/{id}/intune-connection
api:POST /api/v1/scep-profiles/{id}/intune-check
api:POST /api/v1/scep-profiles/{id}/intune-profiles
api:POST /api/v1/scep-profiles/{id}/intune-mark
api:POST /api/v1/scep-profiles/{id}/intune-assignments
api:GET /api/v1/scep-profiles/{id}/challenges
api:POST /api/v1/scep-profiles/{id}/challenges
api:DELETE /api/v1/scep-profiles/{id}/challenges/{challenge}
api:GET /api/v1/scep-profiles/{id}/requests
api:POST /api/v1/scep-profiles/{id}/requests/{request}/approve
api:POST /api/v1/scep-profiles/{id}/requests/{request}/deny
api:POST /api/v1/scep-profiles/{id}/requests/{request}/revoked
api:POST /api/v1/scep-profiles/{id}/resume
api:GET /api/v1/ca-profiles/{id}/registration-certificates
`},
	{step: "excluded", reason: "Manual CSR signing and downloads are operations on individual certificates. Use Sign a CSR in Certificates after configuring the issuing CA.", items: `
api:POST /api/v1/csr-requests
api:POST /api/v1/csr-requests/{id}/sign
api:GET /api/v1/csr-requests/{id}
api:GET /api/v1/csr-requests/{id}/certificate/{format}
`},
	{step: "dns", mode: "embedded", evidence: "editor('dns', 'Add a DNS provider')", items: `
api:GET /api/v1/dns-profiles
api:GET /api/v1/dns-providers
api:POST /api/v1/dns-profiles
dns:acme-dns
dns:akamai-edge-dns
dns:alibaba-cloud-dns
dns:azure-dns
dns:bunny
dns:challtestsrv
dns:cloudflare
dns:cloudns
dns:desec
dns:digitalocean
dns:dns-webhook
dns:dnsimple
dns:dnsmadeeasy
dns:dnspod
dns:domeneshop
dns:easydns
dns:gandi
dns:godaddy
dns:google-cloud-dns
dns:hetzner
dns:hostinger
dns:http-01
dns:infoblox
dns:infomaniak
dns:inwx
dns:ionos
dns:linode
dns:name-com
dns:netcup
dns:ns1-connect
dns:oracle-cloud-dns
dns:ovhcloud
dns:porkbun
dns:powerdns
dns:rfc2136
dns:route53
dns:scaleway
dns:simply-com
dns:tls-alpn-01
dns:technitium
dns:transip
dns:vultr
dns:windows-dns
`},
	{step: "dns", mode: "embedded", evidence: "action: 'test-dns'", items: `
api:POST /api/v1/dns-profiles/{id}/test
`},
	{step: "dns", mode: "linked", evidence: "Review cleanup", items: `
api:POST /api/v1/dns-profiles/{id}/test-cleanup
`},
	{step: "dns", mode: "linked", evidence: "['Replace DNS provider credentials', '#settings/dns']", items: `
api:PUT /api/v1/dns-profiles/{id}/credential
`},
	{step: "targets", mode: "embedded", evidence: "'Get the agent'", items: `
adapter:hostagent
api:GET /api/v1/agent-packages/{platform}
api:GET /api/v1/hosts
api:POST /api/v1/hosts/enrolments
`},
	{step: "excluded", reason: "The guide connects one prepared host. Hosts handles adoption requests and reusable fleet codes. The server administrator can disable adoption in the listener configuration.", items: `
api:GET /api/v1/hosts/enrollment-codes
api:POST /api/v1/hosts/enrollment-codes
api:DELETE /api/v1/hosts/enrollment-codes/{id}
api:DELETE /api/v1/hosts/enrollment-codes/{id}/record
`},
	{step: "excluded", reason: "Deleting an unused consumer is inventory maintenance after setup.", items: `
api:DELETE /api/v1/consumers/{id}
api:POST /api/v1/consumers/{id}/archive
`},
	{step: "excluded", reason: "Renaming a consumer changes only its label and is inventory maintenance after setup.", items: `
api:PUT /api/v1/consumers/{id}/name
`},
	// Certificate name replacements fall under the certificate lifecycle
	// exclusion in setupAPISurface. Consumers are classified individually.
	{step: "excluded", reason: "Moving an existing consumer is inventory maintenance after setup.", items: `
api:POST /api/v1/consumers/{id}/move
`},
	{step: "targets", mode: "embedded", evidence: "V.views.secure.render(values.secure, { embedded: true })", items: `
worker-binding:windows_store
worker-binding:iis
worker-binding:rdgw
worker-binding:rdp_listener
worker-binding:ldaps
worker-binding:winrm_https
worker-binding:sstp
worker-binding:rds_role
worker-binding:http_sys_app
worker-binding:sql_server
worker-binding:reporting_services
worker-binding:wmsvc
worker-binding:adfs
worker-binding:wap
worker-binding:nps
worker-binding:exchange
worker-binding:pem_files
worker-binding:pkcs12_file
worker-binding:pkcs12_unit
worker-binding:nginx
worker-binding:apache
worker-binding:haproxy
worker-binding:generic_unit
worker-binding:openclaw_gateway
worker-binding:unchecked_unit
`},
	{step: "targets", mode: "embedded", evidence: "V.connections.form(host", items: `
adapter:aws-acm
adapter:aws-secrets-manager
adapter:azure-key-vault
adapter:entra-appproxy
adapter:f5_bigip
adapter:flytimp
adapter:fortios
adapter:kubernetes
adapter:netscaler
adapter:opnsense
adapter:packetfence
adapter:panos
adapter:proxmox-backup
adapter:proxmox-mail
adapter:proxmox-ve
adapter:redfish
adapter:routeros
adapter:styrimp
adapter:truenas
adapter:truenas-core
adapter:vcenter
adapter:vernimp_console
api:GET /api/v1/adapters
api:GET /api/v1/connection-profiles
api:POST /api/v1/connection-profiles
api:POST /api/v1/connection-profiles/inspect-certificate
api:POST /api/v1/settings/device-addresses/check
setting:POST /api/v1/settings/device-addresses/check#environment
setting:POST /api/v1/settings/device-addresses/check#host
setting:POST /api/v1/settings/device-addresses/check#allowLoopback
`},
	{step: "targets", mode: "linked", evidence: "['Device addresses', '#settings/devices']", items: `
api:GET /api/v1/settings/device-addresses
api:PUT /api/v1/settings/device-addresses
api:POST /api/v1/settings/device-addresses/reauth
api:POST /api/v1/settings/device-addresses/review
setting:POST /api/v1/settings/device-addresses/review#environment
setting:POST /api/v1/settings/device-addresses/review#fromEnvironment
setting:POST /api/v1/settings/device-addresses/review#action
setting:POST /api/v1/settings/device-addresses/review#addresses
setting:PUT /api/v1/settings/device-addresses#revision
setting:PUT /api/v1/settings/device-addresses#environment
setting:PUT /api/v1/settings/device-addresses#fromEnvironment
setting:PUT /api/v1/settings/device-addresses#action
setting:PUT /api/v1/settings/device-addresses#addresses
`},
	{step: "targets", mode: "linked", evidence: "['Manage connections', '#consumers/connections']", items: `
api:PATCH /api/v1/connection-profiles/{id}
api:DELETE /api/v1/connection-profiles/{id}
api:PUT /api/v1/connection-profiles/{id}/credential
`},
	{step: "targets", mode: "embedded", evidence: "V.views.secure.render(values.secure, { embedded: true })", items: `
api:GET /api/v1/system-setups
api:POST /api/v1/system-setups
api:POST /api/v1/system-setups/check
api:GET /api/v1/system-setups/{id}
api:PUT /api/v1/system-setups/{id}
api:DELETE /api/v1/system-setups/{id}
api:POST /api/v1/system-setups/{id}/continue
`},
	{step: "targets", mode: "embedded", evidence: "V.views.secure.render(values.secure, { embedded: true })", items: `
api:GET /api/v1/consumers
api:POST /api/v1/consumers
api:GET /api/v1/consumers/{id}
api:POST /api/v1/consumers/{id}/bindings
`},
	{step: "targets", mode: "embedded", evidence: "action: 'discovery-edit-scan'", items: `
api:GET /api/v1/discovery/scan-jobs
api:POST /api/v1/discovery/scan-jobs
api:PUT /api/v1/discovery/scan-jobs/{id}
`},
	{step: "targets", mode: "embedded", evidence: "action: 'discovery-run-scan'", items: `
api:GET /api/v1/discovery/scan-runs/{id}
api:POST /api/v1/discovery/scan-jobs/{id}/run
`},
	{step: "targets", mode: "linked", evidence: "['Manage connections', '#consumers/connections']", items: `
api:GET /api/v1/connection-profiles/{id}/credential-certificate
api:POST /api/v1/connection-profiles/{id}/test-connection
api:DELETE /api/v1/connection-profiles/{id}/credential-certificate/prepared
api:GET /api/v1/connection-profiles/{id}/credential-certificate/prepared
api:POST /api/v1/connection-profiles/{id}/credential-certificate/activate
api:POST /api/v1/connection-profiles/{id}/credential-certificate/prepare
api:POST /api/v1/connection-profiles/{id}/inventory
api:GET /api/v1/connection-profiles/{id}/pins
api:PUT /api/v1/connection-profiles/{id}/pins
api:POST /api/v1/connection-profiles/{id}/replacement
api:POST /api/v1/connection-profiles/{id}/trusted-roots/review
api:PUT /api/v1/connection-profiles/{id}/trusted-roots
`},
	{step: "targets", mode: "linked", evidence: "['Open Agents', '#agents']", items: `
api:GET /api/v1/hosts/{id}
api:POST /api/v1/hosts/{id}/confirm
api:POST /api/v1/hosts/{id}/mode
api:GET /api/v1/hosts/{id}/certificates-elsewhere
api:PUT /api/v1/hosts/{id}/display-name
api:POST /api/v1/hosts/{id}/windows-roles
api:POST /api/v1/hosts/{id}/pkcs12-passwords
setting:POST /api/v1/hosts/{id}/pkcs12-passwords#password
`},
	{step: "notifications", mode: "embedded", evidence: "editor('channel', 'Add a notification channel')", items: `
api:GET /api/v1/notification-channel-kinds
api:GET /api/v1/notification-channels
api:POST /api/v1/notification-channels
`},
	{step: "notifications", mode: "embedded", evidence: "editor('channel', 'Add a notification channel')", items: `
notification-kind:gotify
notification-kind:ntfy
notification-kind:slack
notification-kind:smtp
notification-kind:syslog
notification-kind:teams
notification-kind:webhook
`},
	{step: "notifications", mode: "embedded", evidence: "'test-notification'", items: `
api:GET /api/v1/notification-outbox
api:POST /api/v1/notification-channels/{id}/test
`},
	{step: "notifications", mode: "embedded", evidence: "'edit-notification'", items: `
api:PUT /api/v1/notification-channels/{id}
`},
	{step: "notifications", mode: "embedded", evidence: "'delete-notification'", items: `
api:DELETE /api/v1/notification-channels/{id}
`},
	{step: "notifications", mode: "embedded", evidence: "'edit-notification-rule'", items: `
api:GET /api/v1/notification-rules
api:POST /api/v1/notification-rules
api:PUT /api/v1/notification-rules/{id}
`},
	{step: "notifications", mode: "linked", evidence: "['Weekly mail', '#reports/weekly']", items: `
api:GET /api/v1/overview-mail
api:POST /api/v1/overview-mail/send
`},
	{step: "notifications", mode: "embedded", evidence: "'delete-notification-rule'", items: `
api:DELETE /api/v1/notification-rules/{id}
`},
	{step: "excluded", reason: "The editors consume the channel and rule collections. Individual reads are available to API clients.", items: `
api:GET /api/v1/notification-channels/{id}
api:GET /api/v1/notification-rules/{id}
`},
	{step: "policies", mode: "linked", evidence: "['Certificate retention on devices', '#consumers/retention']", items: `
api:GET /api/v1/retention
api:PUT /api/v1/retention
setting:PUT /api/v1/retention#graceDays
setting:PUT /api/v1/retention#automatic
`},
	{step: "policies", mode: "embedded", evidence: "editor('retention', 'Edit certificate retention')", items: `
api:GET /api/v1/cleanup
api:PUT /api/v1/cleanup
api:POST /api/v1/cleanup/reauth
api:POST /api/v1/cleanup/review
setting:PUT /api/v1/cleanup#certificates
`},
	{step: "policies", mode: "linked", evidence: "['Cleanup', '#settings/cleanup']", items: `
setting:PUT /api/v1/cleanup#historyDays
`},
	{step: "policies", mode: "linked", evidence: "['Customer report sender', '#settings/reports']", items: `
api:GET /api/v1/customer-reports
api:PUT /api/v1/customer-reports/provider
setting:PUT /api/v1/customer-reports/provider#name
setting:PUT /api/v1/customer-reports/provider#contact
setting:PUT /api/v1/customer-reports/provider#email
setting:PUT /api/v1/customer-reports/provider#phone
setting:PUT /api/v1/customer-reports/provider#website
setting:PUT /api/v1/customer-reports/provider#logo
`},
	{step: "excluded", reason: "The team and ownership editors send the revision they read to detect concurrent edits.", items: `
setting:POST /api/v1/teams#revision
setting:PUT /api/v1/teams/{id}#revision
setting:PUT /api/v1/certificates/{id}/owner-team#revision
setting:PUT /api/v1/consumers/{id}/owner-team#revision
`},
	{step: "excluded", reason: "The sender editor sends the revision it read to detect concurrent edits.", items: `
setting:PUT /api/v1/customer-reports/provider#revision
`},
	{step: "excluded", reason: "Copies exist only after a report was sent. The Reports page shows the period, which has a default, and changes it there.", items: `
api:PUT /api/v1/customer-reports/retention
setting:PUT /api/v1/customer-reports/retention#days
`},
	{step: "excluded", reason: "A customer report needs managed certificates to show anything. The Reports page creates, changes and opens them once certificates exist.", items: `
api:POST /api/v1/customer-reports
api:PUT /api/v1/customer-reports/{id}
api:DELETE /api/v1/customer-reports/{id}
api:GET /api/v1/customer-reports/{id}/report
api:POST /api/v1/customer-reports/{id}/note
api:POST /api/v1/customer-reports/{id}/send
api:GET /api/v1/customer-reports/{id}/document
`},
	{step: "excluded", reason: "Which certificates outside VERNIMP it warns about, and about which services that renew their certificate themselves, is decided on the page of a computer, when a warning is there, or on the page Renewal policy.", items: `
api:GET /api/v1/certificates-elsewhere
api:PUT /api/v1/certificates-elsewhere
`},
	{step: "policies", mode: "embedded", evidence: "editor('policy', 'Edit renewal policy')", items: `
api:GET /api/v1/policy
api:PUT /api/v1/policy
setting:PUT /api/v1/policy#approvalNoticeDays
setting:PUT /api/v1/policy#autoRollback
setting:PUT /api/v1/policy#backupMaxAgeDays
setting:PUT /api/v1/policy#continueHeld
setting:PUT /api/v1/policy#dnsFixedDelaySeconds
setting:PUT /api/v1/policy#expiryAlertDays
setting:PUT /api/v1/policy#redelivery
setting:PUT /api/v1/policy#redeliveryAttempts
setting:PUT /api/v1/policy#inspectDays
setting:PUT /api/v1/policy#renewalAttempts
setting:PUT /api/v1/policy#renewalSpacingMinutes
`},
	{step: "policies", mode: "linked", evidence: "['Default renewal time', '#settings/policy']", items: `
api:GET /api/v1/policy/renewal-default
api:PUT /api/v1/policy/renewal-default
setting:PUT /api/v1/policy#renewalSharePercent
setting:PUT /api/v1/policy/renewal-default#currentSharePercent
setting:PUT /api/v1/policy/renewal-default#sharePercent
`},
	{step: "policies", mode: "linked", evidence: "['MCP access and approval settings', '#settings/mcp']", items: `
api:GET /api/v1/settings/mcp
api:PUT /api/v1/settings/mcp
setting:PUT /api/v1/settings/mcp#directoryVerificationDays
setting:PUT /api/v1/settings/mcp#enabled
setting:PUT /api/v1/settings/mcp#labApprovalRequired
setting:PUT /api/v1/settings/mcp#productionApprovalRequired
`},
	{step: "policies", mode: "linked", evidence: "['Discovery networks and expiry warning', '#discovery/sources']", items: `
api:GET /api/v1/discovery/policy
api:PUT /api/v1/discovery/policy
api:PUT /api/v1/discovery/networks
setting:PUT /api/v1/discovery/networks#networkRevision
setting:PUT /api/v1/discovery/networks#scanAllowlist
setting:PUT /api/v1/discovery/networks#useDefault
setting:PUT /api/v1/discovery/policy#expiringDays
`},
	{step: "policies", mode: "linked", evidence: "['Platform update schedule and repository access', '#settings/updates']", items: `
api:GET /api/v1/settings/production-agent-updates
api:GET /api/v1/updates
api:POST /api/v1/settings/production-agent-updates
api:PUT /api/v1/updates/policy
setting:POST /api/v1/settings/production-agent-updates#default
setting:POST /api/v1/settings/production-agent-updates#parallel_limit
setting:PUT /api/v1/updates/policy#daily
setting:PUT /api/v1/updates/policy#token
`},
	{step: "excluded", reason: "The update editor sends the current policy revision automatically to detect concurrent edits.", items: `
setting:PUT /api/v1/updates/policy#policyRevision
`},
	{step: "policies", mode: "linked", evidence: "['Agents', '#agents']", items: `
api:POST /api/v1/hosts/automatic-agent-updates
`},
	{step: "excluded", reason: "The expiry warnings shown during a platform update are a read of stored data and have no setting.", items: `
api:GET /api/v1/updates/expiry-warnings
`},
	{step: "policies", mode: "linked", evidence: "['Review standing approvals', '#approvals']", items: `
api:GET /api/v1/approvals
api:POST /api/v1/approvals/{id}/revoke
api:POST /api/v1/approvals/{id}/confirm
api:POST /api/v1/approvals/{id}/confirm/reauth
`},
	{step: "excluded", reason: "Approvals and their confirmations belong to individual actions, including a scheduled renewal waiting for approval. The guide links to review and revoke existing grants.", items: `
api:POST /api/v1/approvals
api:POST /api/v1/approvals/preview
api:POST /api/v1/approvals/reauth
`},
	{step: "excluded", reason: "MCP confirmation is part of editing the setting in its existing editor.", items: `
api:POST /api/v1/settings/mcp/reauth
`},
	{step: "excluded", reason: "Account lifecycle is a separate task after first-administrator bootstrap.", items: `
api:GET /api/v1/users/{id}/approvals
api:POST /api/v1/users
api:POST /api/v1/users/{id}/delete
api:POST /api/v1/users/{id}/disable
api:POST /api/v1/users/{id}/enable
api:POST /api/v1/users/{id}/reset-password
api:POST /api/v1/users/{id}/role
api:POST /api/v1/users/{id}/retire
`},
	{step: "excluded", reason: "Sign-in and confirmation protocol endpoints are driven by the existing sign-in flow.", items: `
api:GET /api/v1/auth/entra/start
api:GET /api/v1/auth/flows/{id}
api:GET /api/v1/auth/options
api:POST /api/v1/auth/entra/callback
api:POST /api/v1/auth/reauth
`},
	{step: "excluded", reason: "Inspect an enrolled host under Agents. Linux download and file diagnostics require local root access and have no setup setting.", items: `
api:GET /api/v1/hosts/{id}/inventory
api:POST /api/v1/hosts/{id}/inspect
`},
	{step: "excluded", reason: "The AD CS form reads the CAs and templates while a person fills it in. The read itself sets nothing.", items: `
api:GET /api/v1/hosts/{id}/adcs-directory
api:POST /api/v1/hosts/{id}/adcs-directory
`},
	{step: "excluded", reason: "Maintenance of existing certificates, bindings, hosts and CA state follows its own review or recovery procedure.", items: `
api:DELETE /api/v1/consumers/{id}/bindings/{bindingId}
api:GET /api/v1/issuing-cas/{id}/change-plan
api:GET /api/v1/issuing-cas/{id}/publications/{file}
api:GET /api/v1/issuing-cas/{id}/revocations
api:POST /api/v1/ca-profiles/{id}/reset
api:POST /api/v1/consumers/{id}/bindings/{bindingId}/probe
api:POST /api/v1/consumers/{id}/deploy
api:POST /api/v1/consumers/{id}/import
api:POST /api/v1/consumers/{id}/preview
api:POST /api/v1/consumers/{id}/redeploy
api:POST /api/v1/consumers/{id}/rollback
api:POST /api/v1/hosts/{id}/agent-update
api:POST /api/v1/hosts/{id}/agent-update-policy
api:POST /api/v1/hosts/{id}/reinstate
api:POST /api/v1/hosts/{id}/reject
api:POST /api/v1/hosts/{id}/revoke
api:POST /api/v1/hosts/{id}/delete
api:POST /api/v1/issuing-cas/{id}/renewal
api:POST /api/v1/issuing-cas/{id}/retry-crl
api:POST /api/v1/issuing-cas/{id}/revocations
api:POST /api/v1/issuing-cas/{id}/test-addresses
api:POST /api/v1/settings/production-agent-updates/clear-halt
api:POST /api/v1/settings/production-agent-updates/release-slot
api:PUT /api/v1/consumers/{id}/paused
setting:POST /api/v1/settings/production-agent-updates/clear-halt#sha256
setting:POST /api/v1/settings/production-agent-updates/clear-halt#version
setting:POST /api/v1/settings/production-agent-updates/release-slot#reason
setting:POST /api/v1/settings/production-agent-updates/release-slot#update_id
`},
	{step: "excluded", reason: "Setup creates no service binding. On an existing LDAPS binding a global administrator can check the NTDS selection and private key link even in Inspect only mode. Any manual selection happens on the host. First setup requires separate review, confirmation (Microsoft re-sign-in where applicable), delivery mode and a fresh single-use approval.", items: `
api:GET /api/v1/consumers/{id}/bindings/{bindingId}/preflights/{jobId}
api:POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization
api:POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/preview
api:POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/reauth
api:POST /api/v1/consumers/{id}/bindings/{bindingId}/preflights
`},
	{step: "excluded", reason: "SSH inventory requires a separately provisioned host account and a verified host key after setup.", items: `
api:GET /api/v1/discovery/ssh-hosts
api:POST /api/v1/discovery/ssh-hosts
api:PUT /api/v1/discovery/ssh-hosts/{id}
api:DELETE /api/v1/discovery/ssh-hosts/{id}
api:POST /api/v1/discovery/ssh-hosts/{id}/replace-key
api:POST /api/v1/discovery/ssh-hosts/{id}/run
`},
	{step: "excluded", reason: "Deleting saved schedules, CT monitoring and adopting discovered certificates are administrative tasks after initial setup. CT fallback requires explicit authorization to share each watched domain with a second saved source.", items: `
api:DELETE /api/v1/discovery/ct-watches/{id}
api:DELETE /api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement
api:DELETE /api/v1/discovery/scan-jobs/{id}
api:DELETE /api/v1/discovery/sightings/{id}/claim/draft
api:GET /api/v1/discovery/ct-watches
api:GET /api/v1/discovery/ct-watches/{id}/issuances
api:GET /api/v1/discovery/managed
api:GET /api/v1/discovery/sightings
api:GET /api/v1/discovery/sightings/{id}
api:GET /api/v1/discovery/sources
api:GET /api/v1/discovery/summary
api:POST /api/v1/discovery/ct-sources
api:POST /api/v1/discovery/ct-watches
api:POST /api/v1/discovery/ct-watches/{id}/poll
api:POST /api/v1/discovery/sightings/{id}/claim
api:POST /api/v1/discovery/sightings/{id}/import-key
api:PUT /api/v1/discovery/ct-sources/{id}
api:PUT /api/v1/discovery/ct-watches/{id}
api:PUT /api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement
ct-kind:ct_log
ct-provider:cert_spotter
ct-provider:crtsh
setting:POST /api/v1/discovery/ct-sources#baseUrl
setting:POST /api/v1/discovery/ct-sources#clearToken
setting:POST /api/v1/discovery/ct-sources#name
setting:POST /api/v1/discovery/ct-sources#provider
setting:POST /api/v1/discovery/ct-sources#tlsRootsPem
setting:POST /api/v1/discovery/ct-sources#token
setting:PUT /api/v1/discovery/ct-sources/{id}#baseUrl
setting:PUT /api/v1/discovery/ct-sources/{id}#clearToken
setting:PUT /api/v1/discovery/ct-sources/{id}#name
setting:PUT /api/v1/discovery/ct-sources/{id}#provider
setting:PUT /api/v1/discovery/ct-sources/{id}#tlsRootsPem
setting:PUT /api/v1/discovery/ct-sources/{id}#token
`},
	{step: "excluded", reason: "Operators choose the monitored locations, expiry policy, or individual manual signing workflow after setup. Bundle export needs an existing version and re-authentication.", items: `
api:GET /api/v1/discovery/monitor-policy
api:GET /api/v1/discovery/monitored-endpoints
api:DELETE /api/v1/discovery/monitored-endpoints/{id}
api:GET /api/v1/discovery/monitored-endpoints/{id}
api:POST /api/v1/discovery/monitored-endpoints
api:POST /api/v1/discovery/monitored-endpoints/{id}/probe
api:POST /api/v1/discovery/sightings/{id}/monitor
api:PUT /api/v1/discovery/monitor-policy
api:PUT /api/v1/discovery/monitored-endpoints/{id}
ca-source:manual
setting:PUT /api/v1/discovery/monitor-policy#expiryDays
`},
	{step: "excluded", reason: "CA defaults and built-in templates cover initial setup. Administrators define additional leaf issuance policies from the CA profile after setup.", items: `
api:GET /api/v1/ca-profiles/{id}/templates
api:POST /api/v1/ca-profiles/{id}/templates
api:GET /api/v1/ca-profiles/{id}/templates/{templateId}
api:PUT /api/v1/ca-profiles/{id}/templates/{templateId}
api:POST /api/v1/ca-profiles/{id}/template-assignments
api:POST /api/v1/issuing-cas/{id}/template-logon
setting:POST /api/v1/ca-profiles/{id}/templates#name
setting:POST /api/v1/ca-profiles/{id}/templates#disabled
setting:POST /api/v1/ca-profiles/{id}/templates#allowWildcard
setting:POST /api/v1/ca-profiles/{id}/templates#extendedKeyUsages
setting:POST /api/v1/ca-profiles/{id}/templates#keyUsages
setting:POST /api/v1/ca-profiles/{id}/templates#keyPolicies
setting:POST /api/v1/ca-profiles/{id}/templates#validityDays
setting:POST /api/v1/ca-profiles/{id}/templates#allowedNamePatterns
setting:POST /api/v1/ca-profiles/{id}/templates#subjectFields
setting:POST /api/v1/ca-profiles/{id}/templates#sanTypes
setting:POST /api/v1/ca-profiles/{id}/templates#acmeProfile
setting:POST /api/v1/ca-profiles/{id}/templates#adcsTemplate
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#name
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#disabled
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#allowWildcard
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#extendedKeyUsages
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#keyUsages
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#keyPolicies
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#validityDays
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#allowedNamePatterns
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#subjectFields
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#sanTypes
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#acmeProfile
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#adcsTemplate
`},
	{step: "excluded", reason: "A CA and an adopted computer have to exist first, and every change needs its own approval. The page of the CA offers it.", items: `
api:GET /api/v1/ca-profiles/{id}/trust
api:POST /api/v1/ca-profiles/{id}/trust
`},
	{step: "excluded", reason: "These actions maintain existing objects after setup. Edit verification endpoints on the binding under Systems, or delete an unused template from its CA profile.", items: `
api:PUT /api/v1/consumers/{id}/bindings/{bindingId}/endpoints
api:DELETE /api/v1/ca-profiles/{id}/templates/{templateId}
`},
	{step: "excluded", reason: "The editor supplies the version it opened to detect concurrent template saves after setup.", items: `
setting:POST /api/v1/ca-profiles/{id}/templates#expectedVersionId
setting:PUT /api/v1/ca-profiles/{id}/templates/{templateId}#expectedVersionId
`},
	{step: "excluded", reason: "MCP client identity and credentials are configured separately when onboarding each client.", items: `
api:DELETE /api/v1/mcp/tokens/{id}
api:POST /api/v1/mcp/tokens/{id}/delete
api:GET /api/v1/mcp/tokens
api:POST /api/v1/mcp/tokens
api:POST /api/v1/mcp/tokens/reauth
api:PUT /api/v1/mcp/tokens/{id}/scopes
api:POST /api/v1/mcp/tokens/{id}/scopes/reauth
`},
	{step: "excluded", reason: "Starting, cancelling or recovering maintenance requires the checks in the platform update or restore runbook.", items: `
api:POST /api/v1/restore/acknowledge
api:POST /api/v1/updates/cancel
api:POST /api/v1/updates/check
api:POST /api/v1/updates/install
api:POST /api/v1/updates/install/reauth
api:POST /api/v1/updates/prepare
`},
	{step: "excluded", reason: "These endpoints store guide progress, with no underlying settings to configure.", items: `
api:GET /api/v1/setup-guide
api:POST /api/v1/setup-guide/finish
api:PUT /api/v1/setup-guide
`},
	{step: "excluded", reason: "Correcting, retiring or removing profiles is maintenance after setup. Use Settings → DNS providers or Certificate authorities.", items: `
api:PUT /api/v1/dns-profiles/{id}/zones
api:DELETE /api/v1/dns-profiles/{id}
api:DELETE /api/v1/ca-profiles/{id}
api:GET /api/v1/issuing-cas/{id}/draft
api:GET /api/v1/issuing-cas/{id}/policy
api:POST /api/v1/issuing-cas/{id}/policy/review
api:PUT /api/v1/issuing-cas/{id}/policy
setting:POST /api/v1/issuing-cas/{id}/policy/review#policy
setting:POST /api/v1/issuing-cas/{id}/policy/review#reviewed
setting:POST /api/v1/issuing-cas/{id}/policy/review#revision
setting:PUT /api/v1/issuing-cas/{id}/policy#policy
setting:PUT /api/v1/issuing-cas/{id}/policy#reviewed
setting:PUT /api/v1/issuing-cas/{id}/policy#revision
api:DELETE /api/v1/issuing-cas/{id}/draft
api:GET /api/v1/dns-profiles/{id}/retirement
api:GET /api/v1/ca-profiles/{id}/retirement
api:POST /api/v1/dns-profiles/{id}/retire
api:POST /api/v1/dns-profiles/{id}/replacement
api:POST /api/v1/ca-profiles/{id}/retire
`},
	{step: "excluded", reason: "Resolver preferences and grant reminders tune an existing installation. Use DNS and issuance settings under DNS providers or Certificate authorities after setup.", items: `
api:GET /api/v1/settings/issuance
api:PUT /api/v1/settings/issuance
setting:PUT /api/v1/settings/issuance#revision
setting:PUT /api/v1/settings/issuance#recursive
setting:PUT /api/v1/settings/issuance#validation
setting:PUT /api/v1/settings/issuance#zoneServers
setting:PUT /api/v1/settings/issuance#grantWarningDays
host-config:acme_grant_warning_days
`},
	{step: "sources", mode: "linked", evidence: "['Console access under Server settings', '#settings/server/console']", items: `
api:GET /api/v1/server-settings
api:PUT /api/v1/server-settings
api:POST /api/v1/server-settings/confirm
api:POST /api/v1/server-settings/revert
api:POST /api/v1/server-settings/review
setting:POST /api/v1/server-settings/confirm#revision
setting:POST /api/v1/server-settings/revert#revision
setting:POST /api/v1/server-settings/review#revision
setting:POST /api/v1/server-settings/review#values
setting:PUT /api/v1/server-settings#revision
setting:PUT /api/v1/server-settings#values
host-config:allow_public_listen
host-config:allowed_hosts
host-config:listen
host-config:public_url
`},
	{step: "sources", mode: "linked", evidence: "['Private CAs and test directories', '#settings/server/cas']", items: `
host-config:issuing_ca_trust_anchors
host-config:private_acme_directories
host-config:staging_directories
`},
	{step: "dns", mode: "linked", evidence: "['Answer without DNS', '#settings/server/listeners']", items: `
host-config:http_validation_listen
host-config:tls_validation_listen
`},
	{step: "dns", mode: "linked", evidence: "['DNS servers and staging zones', '#settings/server/dns']", items: `
host-config:acme_validation_resolvers
host-config:dns_resolvers
host-config:dns_zone_servers
host-config:staging_zones
`},
	{step: "targets", mode: "linked", evidence: "['Address for agents', '#settings/server/listeners?setting=worker_listen']", items: `
host-config:worker_listen
`},
	{step: "targets", mode: "linked", evidence: "['Computers that may join', '#settings/server/agents']", items: `
host-config:disable_unassigned_worker_adoption
host-config:disable_worker_adoption
`},
	{step: "targets", mode: "linked", evidence: "['Networks of lab, staging and production', '#settings/server/devices']", items: `
host-config:device_allow_cidrs
host-config:lab_networks
host-config:staging_device_networks
`},
	{step: "sources", mode: "linked", evidence: "['EST listener', '#settings/server/listeners?setting=est_listen']", items: `
host-config:est_listen
`},
	{step: "policies", mode: "linked", evidence: "['Request rules, scan networks and update source', '#settings/server']", items: `
host-config:request_policy
host-config:scan_allow_cidrs
host-config:update_repository
`},
	{step: "excluded", reason: "The installer sets this for a server that is converted to tenants before the first sign-in. It ends with the first administrator.", items: `
host-config:preparing_tenants
`},
	{step: "excluded", reason: "The check interval suits a new installation. It can be changed later under Settings → Server settings.", items: `
host-config:tick_seconds
`},
	{step: "excluded", reason: "The server needs these values before it can read its settings, or they belong to the installed version. Server settings shows them with the reason.", items: `
host-config:bootstrap_token_file
host-config:brand_dir
host-config:database
host-config:kek_file
host-config:kek_source_file
host-config:kek_version
host-config:service_user
host-config:static_dir
host-config:tls_cert
host-config:tls_key
`},
}

// CoverageProblems compares the actual public settings surface to the guide's
// decisions. Every entry must refer to a real setting and have one disposition.
func CoverageProblems(actual map[string]bool, views map[string]string) []string {
	listed := make(map[string]bool)
	var problems []string
	for _, group := range coverage {
		switch {
		case group.step == "excluded" && strings.TrimSpace(group.reason) != "" && group.mode == "":
		case slices.Contains(order[:], group.step) && (group.mode == "embedded" || group.mode == "linked"):
			if group.evidence == "" || !strings.Contains(views[group.step], group.evidence) {
				problems = append(problems, fmt.Sprintf("setup guide %s does not render %s evidence %q for %s",
					group.step, group.mode, group.evidence, strings.TrimSpace(group.items)))
			}
		default:
			problems = append(problems, fmt.Sprintf("invalid setup guide disposition %q for %s", group.step, strings.TrimSpace(group.items)))
		}
		for _, item := range strings.Split(strings.TrimSpace(group.items), "\n") {
			item = strings.TrimSpace(item)
			if listed[item] {
				problems = append(problems, "duplicate setup guide mapping: "+item)
			}
			listed[item] = true
			if !actual[item] {
				problems = append(problems, "obsolete setup guide mapping: "+item)
			}
		}
	}
	for item := range actual {
		if !listed[item] {
			problems = append(problems, "missing setup guide mapping: "+item)
		}
	}
	slices.Sort(problems)
	return problems
}
