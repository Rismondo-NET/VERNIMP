package httpapi

import (
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
)

// routeScope names the owner of the object a route addresses, never who may
// call it: route.public (no console session) is a separate fact. A route that
// addresses an installation object (a user, the sign-in settings, an update,
// the internal CA, the console's own address) is platform; a route that
// addresses a customer's object is tenant. When the handler also reads or
// writes data of the other side, the route keeps its owner's scope and the
// other side is entered in crossings. The zero value is invalid; the inventory
// test refuses it. The classification is internal and appears in no response,
// log or contract.
type routeScope string

const (
	// scopePublic reads and writes no stored data: static files, the API's
	// not-found answer, the redirect of the plain listener. It never crosses.
	scopePublic routeScope = "public"
	// scopePlatform addresses an installation object: sign-in, sessions,
	// users as identities, updates, the internal CA, the console's own
	// certificate and address, agent packages, the installation-wide backup.
	// Tenant data it also touches is entered in crossings.
	scopePlatform routeScope = "platform"
	// scopeTenant addresses one customer's object: certificates, hosts,
	// consumers, profiles, approvals, alerts, discovery, notifications, MCP
	// tokens and the customer's settings. Platform data it also touches is
	// entered in crossings.
	scopeTenant routeScope = "tenant"
)

// routeSource says how a tenant would be selected for the request, not how it
// is authenticated. Public and platform routes select no tenant (viaNone); a
// tenant route always names what the server verified to select it. The zero
// value is invalid.
type routeSource string

const (
	viaNone              routeSource = "none"
	viaSession           routeSource = "session"            // console or API session
	viaAgentCertificate  routeSource = "agent-certificate"  // worker listener, client certificate
	viaEnrollmentCode    routeSource = "enrollment-code"    // single or bulk code; adoption without a code has none
	viaEnrollmentReceipt routeSource = "enrollment-receipt" // collecting the agent certificate
	viaAgentRoot         routeSource = "agent-root"         // setup without an identity: the public SHA-256 of the root in the path
	viaDeviceCode        routeSource = "device-code"        // requests from the tray, without a session
	viaMCPToken          routeSource = "mcp-token"
	viaACMEProfile       routeSource = "acme-profile" // /acme/{profile}/
	viaSCEPProfile       routeSource = "scep-profile" // /scep/{profile}
	viaESTProfile        routeSource = "est-profile"  // /.well-known/est/{profile}/ on the EST listener
	viaIssuingCA         routeSource = "issuing-ca"   // CA ID in the plain /pki/ file name
)

// crossing records that a route, classified by the owner of the object it
// addresses, also reads or writes data of the other side. other is that side:
// platform for a tenant route, tenant for a platform route.
type crossing struct {
	other routeScope
	why   string // the other side's data, with the evidence
}

// Shared reasons, one per call path that several routes take.
const (
	profileLookup = "reads tenant_routes and active tenants for the ACME profile (serveEnrollment, public_entry.go)"
	scepLookup    = "reads tenant_routes and active tenants for the SCEP profile (SCEPFor, public_entry.go)"
	scepIndex     = "adds or removes the tenant_routes entry of the SCEP profile (enableCellSCEP, app/scep.go)"
	issuerLookup  = "reads tenant_routes and active tenants for the publishing CA (plainPKI, app/issuingca.go)"
	// reauthFlow: a tenant re-authentication route starts a directory
	// confirmation, which is stored in the platform's sign-in flows.
	reauthFlow = "starts a directory confirmation in sign_in_flows (Federation.StartConfirmation, authn/federation.go:647)"
	// confirmationUse: a tenant route that acts on a confirmation reads the
	// confirming session and user and consumes the directory flow.
	confirmationUse = "consumes a confirmation from sessions, users and sign_in_flows (actionConfirmation, verifyConfirmation, signin.go; authn/federation.go:734-742)"
	// ldapConfirmation: a platform route confirmed by an LDAP user's password
	// can end that user's access, which revokes the user's MCP tokens.
	ldapConfirmation = "an LDAP user's confirmation can revoke the user's MCP tokens (verifyConfirmation signin.go:875-876, confirmLDAPPassword ldap_signin.go:159, authn/ldap_signin.go:493-512,430)"
	// installBlocker: the update view and the install check read delivery
	// and agent work in progress and open alerts.
	installBlocker = "reads worker_operations, deployments, jobs and open alerts for the update view and install blocker (lifecycle/updates.go:19-29,57,159-171,212-220)"
	// agentAuthentication: every request of the agent listener verifies the
	// client certificate against the internal CA.
	agentAuthentication = "verifies the agent certificate against internal_ca (WorkerRequest worker.go:513, lifecycle/worker.go:355-368, Channel.Authenticate workerchan/identity.go:631-636)"
	// internalCALoad: issuing an agent identity loads the internal CA's key.
	internalCALoad = "loads internal_ca to sign the agent identity (internalca/internalca.go:197-198)"
	// consoleNames: the console's own names include the managed certificates
	// a customer selected for it.
	consoleNames = "reports managed certificates from console_selections and versions (app/consolehost.go:170-187)"
	// directoryRevocation: changing or ending directory sign-in revokes the
	// MCP tokens of directory users.
	directoryRevocation = "revokes directory users' MCP tokens (store.RevokeDirectoryMCPTokens, RevokeRestrictedMCPTokens; authn/federation.go:155,159,325,347,523)"
	// ldapRevocation: changing or ending LDAP sign-in revokes the MCP tokens
	// of LDAP users.
	tenantLDAPChange = "writes the change to the journal of the session's own tenant and withdraws the copies of the directory's accounts (Federation.changeLDAP, authn/tenant_ldap.go)"
	ldapRevocation   = "ends LDAP access and revokes LDAP users' MCP tokens (endLDAPAccess, store.RevokeLDAPMCPTokens; authn/ldap_signin.go:158,221,237)"
)

// crossings lists the routes for which a crossing was shown from the handler,
// keyed "METHOD path". It is a lower bound, not a proof that every other route
// stays on its side. The inventory refuses a stale key, a crossing into the
// route's own scope and a public route that crosses; a route is entered only
// with handler evidence.
//
// Not read: the independent review of round 1 read the handlers of the
// platform routes, the worker, MCP and confirmation paths and sampled the
// rest; about 210 tenant session CRUD handlers were checked only by grep
// across internal/ for these platform-only tables: sessions, users and
// sign_in_flows (the confirmation helpers), sign_in_settings, ldap_sign_in,
// internal_ca, agent_console_address and platform_updates. A crossing that
// reaches another platform table through those handlers is not excluded.
var crossings = map[string]crossing{
	"GET /api/v1/tenants":                            {scopeTenant, "counts the waiting work of a tenant while it is being suspended (tenantWork, app/tenant_state.go)"},
	"GET /api/v1/tenants/{id}/contents":              {scopeTenant, "counts what a tenant holds in its own database (tenantContents, app/tenant_overview.go)"},
	"POST /api/v1/tenants/state":                     {scopeTenant, "closes a tenant for new work and ends its requests and jobs (app/tenant_state.go)"},
	"POST /api/v1/tenants/restore":                   {scopeTenant, "the platform administrator fences and restores one linked cell (app/tenant_restore.go)"},
	"GET /acme/{profile}/directory":                  {scopePlatform, profileLookup},
	"GET /acme/{profile}/new-nonce":                  {scopePlatform, profileLookup},
	"HEAD /acme/{profile}/new-nonce":                 {scopePlatform, profileLookup},
	"POST /acme/{profile}/account/{id}":              {scopePlatform, profileLookup},
	"POST /acme/{profile}/authz/{id}":                {scopePlatform, profileLookup},
	"POST /acme/{profile}/certificate/{id}":          {scopePlatform, profileLookup},
	"POST /acme/{profile}/challenge/{id}":            {scopePlatform, profileLookup},
	"POST /acme/{profile}/finalize/{id}":             {scopePlatform, profileLookup},
	"POST /acme/{profile}/key-change":                {scopePlatform, profileLookup},
	"POST /acme/{profile}/new-account":               {scopePlatform, profileLookup},
	"POST /acme/{profile}/new-order":                 {scopePlatform, profileLookup},
	"POST /acme/{profile}/order/{id}":                {scopePlatform, profileLookup},
	"POST /acme/{profile}/orders/{id}":               {scopePlatform, profileLookup},
	"POST /acme/{profile}/revoke-cert":               {scopePlatform, profileLookup},
	"GET /scep/{profile}":                            {scopePlatform, scepLookup},
	"POST /scep/{profile}":                           {scopePlatform, scepLookup},
	"GET /.well-known/est/{profile}/cacerts":         {scopePlatform, scepLookup},
	"GET /.well-known/est/{profile}/csrattrs":        {scopePlatform, scepLookup},
	"POST /.well-known/est/{profile}/simpleenroll":   {scopePlatform, scepLookup},
	"POST /.well-known/est/{profile}/simplereenroll": {scopePlatform, scepLookup},
	"POST /api/v1/scep-profiles":                     {scopePlatform, scepIndex},
	"GET /api/v1/scep-profiles":                      {scopePlatform, "reads unmatched listener attempts for platform administrators (scepProfiles, handlers_scep.go)"},
	"DELETE /api/v1/scep-profiles/{id}":              {scopePlatform, scepIndex},
	"GET /pki/ca_{id}-g{generation}.crl":             {scopePlatform, issuerLookup},
	"GET /pki/ca_{id}-g{generation}.crt":             {scopePlatform, issuerLookup},
	"HEAD /pki/ca_{id}-g{generation}.crl":            {scopePlatform, issuerLookup},
	"HEAD /pki/ca_{id}-g{generation}.crt":            {scopePlatform, issuerLookup},
	// Identities live in the platform file; changing one acts in the cell.
	"POST /api/v1/session/recover":                   {scopeTenant, "revokes the user's MCP tokens (authn/recover.go)"},
	"POST /api/v1/session/password":                  {scopeTenant, "revokes the user's MCP tokens (authn/accounts.go:134 via accounts.go:54)"},
	"POST /api/v1/users":                             {scopeTenant, ldapConfirmation},
	"POST /api/v1/users/{id}/reset-password":         {scopeTenant, "revokes the user's MCP tokens (authn/accounts.go:134 via accounts.go:54)"},
	"POST /api/v1/users/{id}/role":                   {scopeTenant, "revokes MCP tokens and approvals, reconciles approver alerts (authn/accounts.go:134-141, approval/approver.go:69)"},
	"POST /api/v1/users/{id}/retire":                 {scopeTenant, "revokes MCP tokens and approvals, reconciles approver alerts (authn/accounts.go:134-141, approval/approver.go:69)"},
	"POST /api/v1/users/{id}/delete":                 {scopeTenant, "deletes MCP tokens and team memberships and reconciles approver alerts (store.DeleteUser, authn/accounts.go, approval/approver.go:69)"},
	"POST /api/v1/users/{id}/disable":                {scopeTenant, "revokes MCP tokens and the approvals the user gave (authn/authn.go:485, signin.go:691)"},
	"POST /api/v1/users/{id}/enable":                 {scopeTenant, "revokes the user's MCP tokens and reconciles approver alerts (authn/authn.go:481-487, signin.go:691, approval/approver.go:89)"},
	"POST /api/v1/session":                           {scopeTenant, "LDAP sign-in records verified team groups and on lost access revokes MCP tokens (authn/ldap_signin.go:380,430,474)"},
	"POST /api/v1/auth/reauth":                       {scopeTenant, "validates access.configure (access_policy) and approve_certificate_request (certificate_requests) besides installation actions (refused, signin.go:596-611); split in PR 2/8"},
	http.MethodPost + " " + authn.SignInCallbackPath: {scopeTenant, "records verified team groups, or revokes MCP tokens of an unassigned user (authn/federation.go:1015,1107)"},
	// Sign-in settings are the installation's; changing them revokes tokens.
	http.MethodPut + " " + authn.SignInRoot + "/config":               {scopeTenant, directoryRevocation},
	http.MethodPost + " " + authn.SignInRoot + "/credential/prepare":  {scopeTenant, ldapConfirmation},
	http.MethodPost + " " + authn.SignInRoot + "/credential/activate": {scopeTenant, directoryRevocation},
	http.MethodPost + " " + authn.SignInRoot + "/deactivate":          {scopeTenant, directoryRevocation},
	http.MethodPut + " " + ldapSignInRoot + "/config":                 {scopeTenant, ldapRevocation},
	http.MethodPost + " " + ldapSignInRoot + "/activate":              {scopeTenant, ldapConfirmation},
	http.MethodPost + " " + ldapSignInRoot + "/deactivate":            {scopeTenant, ldapRevocation},
	http.MethodPost + " " + ldapSignInRoot + "/remove":                {scopeTenant, ldapRevocation},
	http.MethodPut + " " + tenantLDAPRoot + "/config":                 {scopeTenant, tenantLDAPChange},
	http.MethodPost + " " + tenantLDAPRoot + "/activate":              {scopeTenant, tenantLDAPChange},
	http.MethodPost + " " + tenantLDAPRoot + "/deactivate":            {scopeTenant, tenantLDAPChange},
	http.MethodPost + " " + tenantLDAPRoot + "/remove":                {scopeTenant, tenantLDAPChange},
	// The installation's own state, read from customer data.
	"GET /api/v1/health":                   {scopeTenant, "reads CA profiles for the clock offset, the managed console certificates and the install blocker (handlers.go:81,91,355; lifecycle/updates.go:137-146)"},
	"GET /api/v1/console/names":            {scopeTenant, consoleNames},
	"GET /api/v1/settings/console-address": {scopeTenant, consoleNames + " for the agent console options (lifecycle/console_address.go:54-66)"},
	"PUT /api/v1/settings/console-address": {scopeTenant, consoleNames + " for the agent console options (lifecycle/console_address.go:74-101)"},
	"POST /api/v1/backups":                 {scopeTenant, "archives the whole database file, tenant tables included (lifecycle/console_backup.go:186)"},
	"GET /api/v1/updates":                  {scopeTenant, installBlocker},
	"PUT /api/v1/updates/policy":           {scopeTenant, installBlocker},
	"POST /api/v1/updates/check":           {scopeTenant, installBlocker},
	"POST /api/v1/updates/install":         {scopeTenant, installBlocker + " via CheckUpdateRequest (updates/service.go:556-597, app/updates.go:69)"},
	"POST /api/v1/updates/cancel":          {scopeTenant, installBlocker + " in the answer (updates.go:100-106)"},
	"POST /api/v1/updates/install/reauth":  {scopeTenant, installBlocker + " via CheckUpdateRequest (signin.go:936)"},
	// Customer routes that read installation data.
	"GET /api/v1/backup-status":           {scopePlatform, "reads the platform update hold and update status (ConsoleBackupStatus, backupBlock, lifecycle/console_backup.go:97-100)"},
	"GET /api/v1/setup-guide":             {scopePlatform, "reads the platform event bootstrap.used of the actor (setupguide/progress.go:52-60)"},
	"PUT /api/v1/setup-guide":             {scopePlatform, "reads the platform event bootstrap.used of the actor (setupguide/progress.go:58,85)"},
	"POST /api/v1/setup-guide/finish":     {scopePlatform, "reads the platform event bootstrap.used of the actor (setupguide/progress.go:58,85)"},
	"GET " + confirmAgainPath:             {scopePlatform, "reads the installation's value (confirm_again.go)"},
	"PUT " + confirmAgainPath:             {scopePlatform, confirmationUse},
	"PUT /api/v1/settings/access-policy":  {scopePlatform, "checks the account's session and user in the same transaction (accounts.go:93, authn/accounts.go:67-71)"},
	"GET /api/v1/updates/expiry-warnings": {scopePlatform, "reads the platform update hold (lifecycle/held_expiry.go:60)"},
	"GET /api/v1/users/{id}/approvals":    {scopePlatform, "reads the user from the platform's users (signin.go:727)"},
	"POST /mcp":                           {scopePlatform, "checks sign-in policy and in split reads tenant_routes and current membership (mcpHandler, authn.RestrictMCPRead)"},
	"GET /metrics":                        {scopeTenant, "combined only: reads certificate inventory including IDs and optional names (metrics.Service.collect, reports.Inventory)"},
	// The agent channel is trusted through the installation's internal CA.
	"POST /worker/v1/poll":                 {scopePlatform, agentAuthentication + "; reads agent_console_address (worker.go:656, lifecycle/console_address.go:158-163)"},
	"POST /worker/v1/certificate-requests": {scopePlatform, agentAuthentication},
	"POST /worker/v1/artifact":             {scopePlatform, agentAuthentication},
	"POST /worker/v1/report":               {scopePlatform, agentAuthentication},
	"POST /worker/v1/renew":                {scopePlatform, agentAuthentication + "; " + internalCALoad + " (workerchan/identity.go:709-725)"},
	"GET /worker/v1/agent/{version}":       {scopePlatform, agentAuthentication},
	"GET /worker/v1/agent-proof/{version}": {scopePlatform, agentAuthentication},
	"POST /api/v1/hosts/{id}/confirm":      {scopePlatform, internalCALoad + " (worker.go:346-348, workerchan/identity.go:451-452,497)"},
	"POST /api/v1/hosts/enrolments":        {scopePlatform, internalCALoad + " (lifecycle/worker.go:91, workerchan/identity.go:284-288)"},
	"POST /api/v1/hosts/enrollment-codes":  {scopePlatform, internalCALoad + " (lifecycle/worker_enrollment.go:45, workerchan/enrollment.go:96-100)"},
	// Confirmations are stored with the installation's sessions and flows.
	"POST /api/v1/approvals":                                                 {scopePlatform, confirmationUse},
	"POST /api/v1/approvals/{id}/confirm":                                    {scopePlatform, confirmationUse},
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization":        {scopePlatform, confirmationUse},
	"POST /api/v1/certificates/{id}/deletion":                                {scopePlatform, confirmationUse},
	"POST /api/v1/certificates/{id}/change":                                  {scopePlatform, confirmationUse},
	"PUT /api/v1/certificates/{id}/name":                                     {scopePlatform, confirmationUse},
	"PUT /api/v1/settings/device-addresses":                                  {scopePlatform, confirmationUse},
	"PUT /api/v1/settings/mcp":                                               {scopePlatform, confirmationUse},
	"PUT /api/v1/secret-stores/{id}":                                         {scopePlatform, confirmationUse},
	"PUT /api/v1/cleanup":                                                    {scopePlatform, confirmationUse},
	"POST /api/v1/mcp/tokens":                                                {scopePlatform, confirmationUse},
	"PUT /api/v1/mcp/tokens/{id}/scopes":                                     {scopePlatform, confirmationUse},
	"POST /api/v1/certificates/{id}/versions/{versionId}/bundle":             {scopePlatform, confirmationUse},
	"POST /api/v1/requests/{id}/approve":                                     {scopePlatform, confirmationUse},
	"POST /api/v1/approvals/reauth":                                          {scopePlatform, reauthFlow},
	"POST /api/v1/approvals/{id}/confirm/reauth":                             {scopePlatform, reauthFlow},
	"POST /api/v1/certificates/{id}/deletion/reauth":                         {scopePlatform, reauthFlow},
	"POST /api/v1/certificates/{id}/change/reauth":                           {scopePlatform, reauthFlow},
	"POST /api/v1/certificates/{id}/name/reauth":                             {scopePlatform, reauthFlow},
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/reauth": {scopePlatform, reauthFlow},
	"POST /api/v1/settings/device-addresses/reauth":                          {scopePlatform, reauthFlow},
	"POST /api/v1/settings/mcp/reauth":                                       {scopePlatform, reauthFlow},
	"POST /api/v1/secret-stores/{id}/reauth":                                 {scopePlatform, reauthFlow},
	"POST /api/v1/cleanup/reauth":                                            {scopePlatform, reauthFlow},
	"POST /api/v1/mcp/tokens/reauth":                                         {scopePlatform, reauthFlow},
	"POST /api/v1/mcp/tokens/{id}/scopes/reauth":                             {scopePlatform, reauthFlow},
	"POST /api/v1/certificates/{id}/versions/{versionId}/bundle/reauth":      {scopePlatform, reauthFlow},
}

// tenantHandled opens a crossing tenant route in tenant mode and names how it
// reaches the other side there. A crossing without an entry stays closed, so a
// new route fails closed until its owner has read the handler with both
// databases in mind. An entry never replaces the crossing.
var tenantHandled = map[string]string{
	"POST /api/v1/approvals":                                                 tenantProof,
	"POST /api/v1/approvals/{id}/confirm":                                    tenantProof,
	"POST /api/v1/requests/{id}/approve":                                     tenantProof,
	"POST /api/v1/approvals/reauth":                                          tenantReauth,
	"POST /api/v1/approvals/{id}/confirm/reauth":                             tenantReauth,
	"PUT /api/v1/settings/access-policy":                                     tenantProof,
	"GET " + confirmAgainPath:                                                "the installation's value is read on the platform; it limits the tenant's",
	"PUT " + confirmAgainPath:                                                tenantProof,
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization":        tenantProof,
	"POST /api/v1/certificates/{id}/deletion":                                tenantProof,
	"POST /api/v1/certificates/{id}/change":                                  tenantProof,
	"PUT /api/v1/certificates/{id}/name":                                     tenantProof,
	"PUT /api/v1/settings/device-addresses":                                  tenantProof,
	"PUT /api/v1/settings/mcp":                                               tenantProof,
	"PUT /api/v1/secret-stores/{id}":                                         tenantProof,
	"PUT /api/v1/cleanup":                                                    tenantProof,
	"POST /api/v1/mcp/tokens":                                                tenantProof,
	"PUT /api/v1/mcp/tokens/{id}/scopes":                                     tenantProof,
	"POST /api/v1/certificates/{id}/versions/{versionId}/bundle":             tenantProof,
	"POST /api/v1/certificates/{id}/deletion/reauth":                         tenantReauth,
	"POST /api/v1/certificates/{id}/change/reauth":                           tenantReauth,
	"POST /api/v1/certificates/{id}/name/reauth":                             tenantReauth,
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/reauth": tenantReauth,
	"POST /api/v1/settings/device-addresses/reauth":                          tenantReauth,
	"POST /api/v1/settings/mcp/reauth":                                       tenantReauth,
	"POST /api/v1/secret-stores/{id}/reauth":                                 tenantReauth,
	"POST /api/v1/cleanup/reauth":                                            tenantReauth,
	"POST /api/v1/mcp/tokens/reauth":                                         tenantReauth,
	"POST /api/v1/mcp/tokens/{id}/scopes/reauth":                             tenantReauth,
	"POST /api/v1/certificates/{id}/versions/{versionId}/bundle/reauth":      tenantReauth,
	"POST /api/v1/scep-profiles":                                             tenantIndex,
	"GET /api/v1/scep-profiles":                                              "only a platform administrator session reads the edge's in-memory attempts without a profile",
	"DELETE /api/v1/scep-profiles/{id}":                                      tenantIndex,
	"GET /api/v1/setup-guide":                                                tenantGuide,
	"PUT /api/v1/setup-guide":                                                tenantGuide,
	"POST /api/v1/setup-guide/finish":                                        tenantGuide,
	"GET /api/v1/backup-status":                                              "in a tenant it leaves out the button and the update state (backupStatus)",
	"GET /api/v1/users/{id}/approvals":                                       "only for an account with a role in this tenant, read on the platform (accountHere)",
}

const (
	tenantProof  = "the platform spends the proof first; the tenant transaction admits the TenantProof once (spendConfirmation, authn/tenant_actions.go)"
	tenantGuide  = "one guide per tenant in the tenant's database. The first administrator's event is in the platform's journal, which is not read: the guide of an added tenant never opens by itself"
	tenantIndex  = "only the index entry of the tenant's own profile is written on the platform; it selects the tenant for a device"
	tenantReauth = "the edge's federation stores the flow on the platform, bound to session, tenant and generation (startConfirmation, authn/tenant_actions.go)"
)

// nonAPIRoutes inventories what is served outside the API contract: the API's
// not-found answer and the console files (Server.muxes), and the plain HTTP
// listener of internal/app (consolelistener.go, issuingca.go plainPKI), which
// answers /pki/ files and the /scep/ profiles that allow it (both listeners share
// the entries), and redirects everything else to HTTPS. The method "*"
// is a pattern without a method. GET patterns also answer HEAD.
func nonAPIRoutes() []Route {
	return []Route{
		{"*", "/api/", scopePublic, viaNone},
		{http.MethodGet, "/brand/", scopePublic, viaNone},
		{http.MethodGet, "/cause-labels.js", scopePublic, viaNone},
		{http.MethodGet, "/legal/", scopePublic, viaNone},
		{http.MethodGet, "/", scopePublic, viaNone},
		{http.MethodGet, "/pki/ca_{id}-g{generation}.crl", scopeTenant, viaIssuingCA},
		{http.MethodHead, "/pki/ca_{id}-g{generation}.crl", scopeTenant, viaIssuingCA},
		{http.MethodGet, "/pki/ca_{id}-g{generation}.crt", scopeTenant, viaIssuingCA},
		{http.MethodHead, "/pki/ca_{id}-g{generation}.crt", scopeTenant, viaIssuingCA},
		{"*", "/.well-known/acme-challenge/", scopePublic, viaNone}, // HTTP-01 listener of internal/app (internal/challenge): answers held in memory, one 404 for the rest
		{"*", "/pki/", scopePublic, viaNone},                        // both listeners: any other /pki/ path, 404 without a lookup
		{"*", "/", scopePublic, viaNone},                            // plain listener: everything else, redirect to HTTPS
	}
}
