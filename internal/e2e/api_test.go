package e2e_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const userPassword = "CANARY-user-password-91c2"

// confirmed adds the password of the bootstrap administrator, which changes of
// accounts and of the sign-in take.
func confirmed(body map[string]any) map[string]any {
	if body == nil {
		body = map[string]any{}
	}
	body["ownPassword"] = adminPassword
	return body
}

func (w *world) user(role string) *client {
	w.t.Helper()
	name := role + "-user"
	status, out := w.admin().do("POST", "/api/v1/users", confirmed(map[string]any{"username": name, "password": userPassword, "role": role}), nil)
	if status != 201 && status != 409 {
		w.t.Fatalf("create %s: %d %v", role, status, out)
	}
	c := w.newClient()
	c.signIn(name, userPassword)
	return c
}

// minimum role per endpoint, written out here independently of the route table.
var minimumRole = map[string]string{
	"POST /api/v1/session/password":                                  "requester",
	"POST /api/v1/session/switch":                                    "requester",
	"POST /api/v1/users/{id}/role":                                   "admin",
	"POST /api/v1/users/{id}/retire":                                 "admin",
	"POST /api/v1/users/{id}/delete":                                 "admin",
	"POST /api/v1/users/{id}/reset-password":                         "admin",
	"GET /api/v1/settings/confirm-again":                             "admin",
	"PUT /api/v1/settings/confirm-again":                             "admin",
	"GET /api/v1/installation/confirm-again":                         "platform-admin",
	"PUT /api/v1/installation/confirm-again":                         "platform-admin",
	"GET /api/v1/settings/access-policy":                             "admin",
	"PUT /api/v1/settings/access-policy":                             "admin",
	"DELETE /api/v1/consumers/{id}":                                  "admin",
	"POST /api/v1/consumers/{id}/archive":                            "admin",
	"GET /api/v1/device-requests":                                    "admin",
	"POST /api/v1/device-requests/{id}/decision":                     "admin",
	"GET /api/v1/acme-profiles":                                      "viewer",
	"POST /api/v1/acme-profiles":                                     "admin",
	"POST /api/v1/acme-profiles/{id}/cert-manager":                   "admin",
	"POST /api/v1/acme-profiles/{id}/activate":                       "admin",
	"GET /api/v1/acme-profiles/{id}/eab":                             "admin",
	"POST /api/v1/acme-profiles/{id}/eab":                            "admin",
	"DELETE /api/v1/acme-profiles/{id}/eab/{key}":                    "admin",
	"GET /api/v1/acme-profiles/{id}/accounts":                        "viewer",
	"POST /api/v1/acme-profiles/{id}/accounts/{account}/deactivate":  "admin",
	"POST /api/v1/acme-profiles/{id}/accounts/{account}/renew-grant": "admin",
	"GET /api/v1/acme-profiles/{id}/orders":                          "viewer",
	"GET /api/v1/scep-profiles":                                      "viewer",
	"POST /api/v1/scep-profiles":                                     "admin",
	"GET /api/v1/scep-profiles/{id}":                                 "viewer",
	"PUT /api/v1/scep-profiles/{id}":                                 "admin",
	"DELETE /api/v1/scep-profiles/{id}":                              "admin",
	"POST /api/v1/scep-profiles/{id}/grant":                          "admin",
	"DELETE /api/v1/scep-profiles/{id}/grant":                        "admin",
	"POST /api/v1/scep-profiles/{id}/resume":                         "admin",
	"PUT /api/v1/scep-profiles/{id}/without-label":                   "admin",
	"POST /api/v1/scep-profiles/{id}/challenge":                      "admin",
	"POST /api/v1/scep-profiles/{id}/intune-certificate":             "admin",
	"POST /api/v1/scep-profiles/{id}/intune-check":                   "admin",
	"POST /api/v1/scep-profiles/{id}/intune-profiles":                "admin",
	"POST /api/v1/scep-profiles/{id}/intune-mark":                    "admin",
	"POST /api/v1/scep-profiles/{id}/intune-assignments":             "admin",
	"GET /api/v1/scep-profiles/{id}/intune-script":                   "admin",
	"PUT /api/v1/scep-profiles/{id}/intune-connection":               "admin",
	"GET /api/v1/scep-profiles/{id}/challenges":                      "admin",
	"POST /api/v1/scep-profiles/{id}/challenges":                     "admin",
	"DELETE /api/v1/scep-profiles/{id}/challenges/{challenge}":       "admin",
	"GET /api/v1/scep-profiles/{id}/requests":                        "viewer",
	"POST /api/v1/scep-profiles/{id}/requests/{request}/approve":     "admin",
	"POST /api/v1/scep-profiles/{id}/requests/{request}/deny":        "admin",
	"POST /api/v1/scep-profiles/{id}/requests/{request}/revoked":     "admin",
	"GET /api/v1/ca-profiles/{id}/registration-certificates":         "admin",
	"GET /api/v1/ca-profiles/{id}/adcs/revocation-list":              "admin",
	"PUT /api/v1/ca-profiles/{id}/adcs/revocation-list":              "admin",
	"POST /api/v1/ca-profiles/{id}/adcs/revocation-list/file":        "admin",
	"POST /api/v1/csr-requests":                                      "admin",
	"GET /api/v1/csr-requests/{id}":                                  "viewer",
	"POST /api/v1/csr-requests/{id}/sign":                            "admin",
	"GET /api/v1/csr-requests/{id}/certificate/{format}":             "viewer",

	"GET /api/v1/installation/alerts":                           "platform-admin",
	"POST /api/v1/installation/alerts/clear":                    "platform-admin",
	"GET /api/v1/installation/backup":                           "platform-admin",
	"PUT /api/v1/installation/backup":                           "platform-admin",
	"POST /api/v1/installation/backups":                         "platform-admin",
	"POST /api/v1/installation/restore/acknowledge":             "platform-admin",
	"GET /api/v1/installation/shared-names":                     "platform-admin",
	"PUT /api/v1/installation/shared-names":                     "platform-admin",
	"PUT /api/v1/installation/console-places/{bindingId}":       "platform-admin",
	"GET /api/v1/installation/notification-channel-kinds":       "platform-admin",
	"GET /api/v1/installation/notification-channels":            "platform-admin",
	"POST /api/v1/installation/notification-channels":           "platform-admin",
	"PUT /api/v1/installation/notification-channels/{id}":       "platform-admin",
	"DELETE /api/v1/installation/notification-channels/{id}":    "platform-admin",
	"POST /api/v1/installation/notification-channels/{id}/test": "platform-admin",
	"GET /api/v1/installation/notification-outbox":              "platform-admin",

	"GET /api/v1/server-settings":                     "admin",
	"PUT /api/v1/server-settings":                     "admin",
	"POST /api/v1/server-settings/review":             "admin",
	"POST /api/v1/server-settings/confirm":            "admin",
	"POST /api/v1/server-settings/revert":             "admin",
	"GET /api/v1/settings/mcp":                        "viewer",
	"GET /api/v1/settings/console-address":            "admin",
	"GET /api/v1/settings/device-addresses":           "admin",
	"PUT /api/v1/settings/device-addresses":           "admin",
	"POST /api/v1/settings/device-addresses/check":    "admin",
	"POST /api/v1/settings/device-addresses/review":   "admin",
	"POST /api/v1/settings/device-addresses/reauth":   "admin",
	"PUT /api/v1/settings/console-address":            "admin",
	"PUT /api/v1/settings/mcp":                        "admin",
	"POST /api/v1/settings/mcp/reauth":                "admin",
	"GET /api/v1/mcp/tokens":                          "viewer",
	"POST /api/v1/mcp/tokens":                         "viewer",
	"POST /api/v1/mcp/tokens/reauth":                  "viewer",
	"DELETE /api/v1/mcp/tokens/{id}":                  "viewer",
	"PUT /api/v1/mcp/tokens/{id}/scopes":              "admin",
	"POST /api/v1/mcp/tokens/{id}/scopes/reauth":      "admin",
	"POST /api/v1/mcp/tokens/{id}/delete":             "viewer",
	"GET /api/v1/users":                               "admin",
	"POST /api/v1/users":                              "admin",
	"GET /api/v1/teams":                               "admin",
	"GET /api/v1/tenant-conversion":                   "admin",
	"POST /api/v1/tenant-conversion":                  "admin",
	"POST /api/v1/tenant-conversion/sign-out-others":  "admin",
	"GET /api/v1/tenants":                             "platform-admin",
	"GET /api/v1/tenants/saml":                        "platform-admin",
	"POST /api/v1/tenants/saml":                       "platform-admin",
	"POST /api/v1/tenants/create":                     "platform-admin",
	"POST /api/v1/tenants/rename":                     "platform-admin",
	"POST /api/v1/tenants/retention":                  "platform-admin",
	"POST /api/v1/tenants/restore":                    "platform-admin",
	"POST /api/v1/tenants/state":                      "platform-admin",
	"POST /api/v1/tenants/networks":                   "platform-admin",
	"POST /api/v1/tenants/delete":                     "platform-admin",
	"POST /api/v1/tenants/deletion-wait":              "platform-admin",
	"GET /api/v1/tenants/{id}/contents":               "platform-admin",
	"POST /api/v1/tenants/networks/review":            "platform-admin",
	"POST /api/v1/teams":                              "admin",
	"PUT /api/v1/teams/{id}":                          "admin",
	"PUT /api/v1/certificates/{id}/owner-team":        "admin",
	"PUT /api/v1/consumers/{id}/owner-team":           "admin",
	"PUT /api/v1/consumers/{id}/name":                 "admin",
	"GET /api/v1/consumers/{id}/delivery-window":      "admin",
	"PUT /api/v1/consumers/{id}/delivery-window":      "admin",
	"GET /api/v1/secret-stores":                       "admin",
	"POST /api/v1/secret-stores":                      "admin",
	"PUT /api/v1/secret-stores/{id}":                  "admin",
	"DELETE /api/v1/secret-stores/{id}":               "admin",
	"POST /api/v1/secret-stores/{id}/test":            "admin",
	"POST /api/v1/secret-stores/{id}/reauth":          "admin",
	"GET /api/v1/blackouts":                           "viewer",
	"POST /api/v1/blackouts":                          "admin",
	"POST /api/v1/blackouts/preview":                  "admin",
	"PUT /api/v1/blackouts/{id}":                      "admin",
	"DELETE /api/v1/blackouts/{id}":                   "admin",
	"GET /api/v1/setup-guide":                         "admin",
	"PUT /api/v1/setup-guide":                         "admin",
	"POST /api/v1/setup-guide/finish":                 "admin",
	"GET /api/v1/ca-profiles":                         "viewer",
	"POST /api/v1/ca-profiles":                        "admin",
	"POST /api/v1/ca-profiles/adcs":                   "admin",
	"PUT /api/v1/ca-profiles/{id}/adcs":               "admin",
	"POST /api/v1/ca-profiles/{id}/reset":             "admin",
	"PUT /api/v1/ca-profiles/{id}/eab":                "admin",
	"GET /api/v1/ca-catalogue":                        "viewer",
	"POST /api/v1/issuing-cas":                        "admin",
	"POST /api/v1/issuing-cas/subordinate":            "admin",
	"GET /api/v1/issuing-cas/{id}":                    "viewer",
	"GET /api/v1/issuing-cas/{id}/csr":                "viewer",
	"PUT /api/v1/issuing-cas/{id}/signed-certificate": "admin",
	"POST /api/v1/issuing-cas/{id}/activate":          "admin",
	"POST /api/v1/issuing-cas/{id}/renewal":           "admin",
	"GET /api/v1/issuing-cas/{id}/change-plan":        "viewer",
	"GET /api/v1/issuing-cas/{id}/revocations":        "viewer",
	"POST /api/v1/issuing-cas/{id}/revocations":       "admin",
	"GET /api/v1/dns-profiles":                        "viewer",
	"POST /api/v1/dns-profiles":                       "admin",
	"PUT /api/v1/dns-profiles/{id}/zones":             "admin",
	"DELETE /api/v1/dns-profiles/{id}":                "admin",
	"POST /api/v1/dns-profiles/{id}/retire":           "admin",
	"POST /api/v1/dns-profiles/{id}/replacement":      "admin",
	"POST /api/v1/ca-profiles/{id}/retire":            "admin",
	"GET /api/v1/dns-profiles/{id}/retirement":        "admin",
	"GET /api/v1/ca-profiles/{id}/retirement":         "admin",
	"PUT /api/v1/ca-profiles/{id}":                    "admin",
	"POST /api/v1/ca-profiles/{id}/test":              "admin",
	"DELETE /api/v1/ca-profiles/{id}":                 "admin",
	"GET /api/v1/settings/issuance":                   "admin",
	"PUT /api/v1/settings/issuance":                   "admin",
	"PUT /api/v1/dns-profiles/{id}/credential":        "admin",

	"POST /api/v1/connection-profiles/inspect-certificate": "admin",

	"GET /api/v1/connection-profiles":                   "viewer",
	"POST /api/v1/connection-profiles":                  "admin",
	"PATCH /api/v1/connection-profiles/{id}":            "admin",
	"DELETE /api/v1/connection-profiles/{id}":           "admin",
	"PUT /api/v1/connection-profiles/{id}/credential":   "admin",
	"GET /api/v1/connection-profiles/{id}/pins":         "viewer",
	"GET /api/v1/certificates/{id}/dns-plan":            "viewer",
	"POST /api/v1/certificates/{id}/dns-plan/caa":       "operator",
	"POST /api/v1/dns-plan":                             "operator",
	"POST /api/v1/dns-profiles/{id}/test":               "admin",
	"POST /api/v1/dns-profiles/{id}/test-cleanup":       "admin",
	"GET /api/v1/dns-providers":                         "viewer",
	"PUT /api/v1/connection-profiles/{id}/pins":         "admin",
	"GET /api/v1/adapters":                              "viewer",
	"GET /api/v1/certificates":                          "viewer",
	"POST /api/v1/certificates":                         "admin",
	"GET /api/v1/certificates/{id}":                     "viewer",
	"POST /api/v1/certificates/{id}/issue":              "admin",
	"POST /api/v1/certificates/{id}/force-renew":        "admin",
	"PUT /api/v1/certificates/{id}/paused":              "admin",
	"PUT /api/v1/certificates/{id}/name":                "admin",
	"POST /api/v1/certificates/{id}/name/reauth":        "admin",
	"PUT /api/v1/certificates/{id}/renewal-timing":      "admin",
	"PUT /api/v1/certificates/{id}/archived":            "admin",
	"GET /api/v1/certificates/{id}/deletion":            "admin",
	"POST /api/v1/certificates/{id}/deletion":           "admin",
	"POST /api/v1/certificates/{id}/deletion/reauth":    "admin",
	"GET /api/v1/consumers":                             "viewer",
	"POST /api/v1/consumers":                            "admin",
	"GET /api/v1/consumers/{id}":                        "viewer",
	"POST /api/v1/consumers/{id}/bindings":              "admin",
	"POST /api/v1/consumers/{id}/preview":               "operator",
	"POST /api/v1/consumers/{id}/import":                "admin",
	"POST /api/v1/consumers/{id}/rollback":              "admin",
	"GET /api/v1/policy":                                "viewer",
	"PUT /api/v1/policy":                                "admin",
	"GET /api/v1/retention":                             "admin",
	"PUT /api/v1/retention":                             "admin",
	"GET /api/v1/cleanup":                               "admin",
	"PUT /api/v1/cleanup":                               "admin",
	"POST /api/v1/cleanup/review":                       "admin",
	"POST /api/v1/cleanup/reauth":                       "admin",
	"POST /api/v1/certificates/{id}/expired-keys/erase": "admin",
	"POST /api/v1/consumers/{id}/deploy":                "operator",
	"POST /api/v1/consumers/{id}/redeploy":              "operator",
	"PUT /api/v1/consumers/{id}/paused":                 "admin",
	"GET /api/v1/deployments":                           "viewer",
	"GET /api/v1/deployments/{id}":                      "viewer",
	"POST /api/v1/deployments/{id}/retry":               "operator",
	"POST /api/v1/deployments/{id}/rollback":            "admin",
	"POST /api/v1/deployments/{id}/retire":              "admin",
	"POST /api/v1/deployments/{id}/stop":                "admin",
	"POST /api/v1/deployments/{id}/upload-resolution":   "admin",
	"GET /api/v1/jobs":                                  "viewer",
	"GET /api/v1/jobs/{id}":                             "viewer",
	"POST /api/v1/jobs/{id}/retry":                      "operator",
	"POST /api/v1/jobs/{id}/run-now":                    "operator",
	"POST /api/v1/repairs":                              "operator",
	"POST /api/v1/jobs/{id}/close":                      "admin",
	"POST /api/v1/jobs/{id}/close/review":               "admin",
	"POST /api/v1/jobs/{id}/adcs-recovery":              "admin",
	"GET /api/v1/approvals":                             "viewer",
	"POST /api/v1/approvals":                            "admin",
	"POST /api/v1/approvals/preview":                    "viewer",
	"POST /api/v1/approvals/{id}/revoke":                "admin",
	"POST /api/v1/approvals/{id}/confirm":               "admin",
	"POST /api/v1/approvals/{id}/confirm/reauth":        "admin",
	"GET /api/v1/notification-channel-kinds":            "viewer",
	"GET /api/v1/notification-channels":                 "viewer",
	"POST /api/v1/notification-channels":                "admin",
	"GET /api/v1/notification-channels/{id}":            "viewer",
	"PUT /api/v1/notification-channels/{id}":            "admin",
	"DELETE /api/v1/notification-channels/{id}":         "admin",
	"POST /api/v1/notification-channels/{id}/test":      "admin",
	"GET /api/v1/notification-rules":                    "viewer",
	"POST /api/v1/notification-rules":                   "admin",
	"GET /api/v1/notification-rules/{id}":               "viewer",
	"PUT /api/v1/notification-rules/{id}":               "admin",
	"DELETE /api/v1/notification-rules/{id}":            "admin",
	"GET /api/v1/notification-outbox":                   "viewer",
	"GET /api/v1/alerts":                                "viewer",
	"GET /api/v1/overview-mail":                         "viewer",
	"POST /api/v1/overview-mail/send":                   "admin",
	"GET /api/v1/incidents":                             "viewer",
	"GET /api/v1/repairs":                               "viewer",
	"GET /api/v1/systems":                               "viewer",
	"GET /api/v1/systems/{id}":                          "viewer",
	"POST /api/v1/alerts/clear":                         "viewer",
	"POST /api/v1/alerts/{id}/resume-enrollment":        "admin",
	"GET /api/v1/agent-packages/{platform}":             "admin",
	"GET /api/v1/hosts":                                 "viewer",
	"GET /api/v1/hosts/{id}":                            "viewer",
	"GET /api/v1/hosts/{id}/inventory":                  "viewer",
	"POST /api/v1/hosts/{id}/inspect":                   "operator",
	"GET /api/v1/hosts/{id}/adcs-directory":             "admin",
	"POST /api/v1/hosts/{id}/adcs-directory":            "admin",
	"PUT /api/v1/hosts/{id}/display-name":               "admin",
	"GET /api/v1/hosts/{id}/certificates-elsewhere":     "viewer",
	"GET /api/v1/certificates-elsewhere":                "viewer",
	"PUT /api/v1/certificates-elsewhere":                "admin",
	"POST /api/v1/hosts/{id}/windows-roles":             "admin",
	"POST /api/v1/hosts/{id}/mode":                      "operator",
	"POST /api/v1/hosts/{id}/agent-update-policy":       "admin",
	"POST /api/v1/hosts/{id}/agent-update":              "admin",
	"POST /api/v1/hosts/{id}/pkcs12-passwords":          "admin",
	"POST /api/v1/hosts/automatic-agent-updates":        "admin",
	"POST /api/v1/hosts/enrolments":                     "admin",
	"GET /api/v1/hosts/enrollment-codes":                "admin",
	"POST /api/v1/hosts/enrollment-codes":               "admin",
	"DELETE /api/v1/hosts/enrollment-codes/{id}":        "admin",
	"DELETE /api/v1/hosts/enrollment-codes/{id}/record": "admin",
	"POST /api/v1/hosts/{id}/confirm":                   "admin",
	"POST /api/v1/hosts/{id}/reject":                    "admin",
	"POST /api/v1/hosts/{id}/revoke":                    "admin",
	"POST /api/v1/hosts/{id}/delete":                    "admin",
	"POST /api/v1/hosts/{id}/reinstate":                 "admin",
	"GET /api/v1/audit":                                 "viewer",
	"GET /api/v1/console/names":                         "viewer",
	"GET /api/v1/audit/verify":                          "admin",
	"GET /api/v1/reports/certificates":                  "viewer",
	"GET /api/v1/reports/expiry.ics":                    "viewer",
	"GET /api/v1/reports/audit":                         "viewer",
	"GET /api/v1/system-setups":                         "viewer",
	"POST /api/v1/system-setups":                        "admin",
	"POST /api/v1/system-setups/check":                  "admin",
	"GET /api/v1/system-setups/{id}":                    "viewer",
	"PUT /api/v1/system-setups/{id}":                    "admin",
	"DELETE /api/v1/system-setups/{id}":                 "admin",
	"POST /api/v1/system-setups/{id}/continue":          "admin",
	"GET /api/v1/customer-reports":                      "viewer",
	"POST /api/v1/customer-reports":                     "admin",
	"PUT /api/v1/customer-reports/provider":             "admin",
	"PUT /api/v1/customer-reports/{id}":                 "admin",
	"DELETE /api/v1/customer-reports/{id}":              "admin",
	"GET /api/v1/customer-reports/{id}/document":        "viewer",
	"GET /api/v1/customer-reports/{id}/report":          "viewer",
	"POST /api/v1/customer-reports/{id}/note":           "admin",
	"POST /api/v1/customer-reports/{id}/send":           "admin",
	"PUT /api/v1/customer-reports/retention":            "admin",
	"GET /api/v1/backup-status":                         "viewer",
	"POST /api/v1/backups":                              "admin",
	"GET /api/v1/updates":                               "viewer",
	"GET /api/v1/updates/expiry-warnings":               "viewer",
	"PUT /api/v1/updates/policy":                        "admin",
	"POST /api/v1/updates/check":                        "admin",
	"POST /api/v1/updates/prepare":                      "admin",
	"POST /api/v1/updates/install":                      "admin",
	"POST /api/v1/updates/cancel":                       "admin",
	"POST /api/v1/restore/acknowledge":                  "admin",

	"PUT /api/v1/connection-profiles/{id}/trusted-roots":         "admin",
	"POST /api/v1/connection-profiles/{id}/trusted-roots/review": "admin",

	"GET /api/v1/settings/production-agent-updates":               "viewer",
	"POST /api/v1/settings/production-agent-updates":              "admin",
	"POST /api/v1/settings/production-agent-updates/clear-halt":   "admin",
	"POST /api/v1/settings/production-agent-updates/release-slot": "admin",
	"GET /api/v1/settings/monitoring":                             "viewer",
	"PUT /api/v1/settings/heartbeat":                              "admin",
	"PUT /api/v1/settings/metrics":                                "admin",
	"POST /api/v1/settings/metrics-token":                         "admin",
	"DELETE /api/v1/settings/metrics-token":                       "admin",

	"GET /api/v1/connection-profiles/{id}/credential-certificate":             "admin",
	"POST /api/v1/connection-profiles/{id}/credential-certificate/prepare":    "admin",
	"GET /api/v1/connection-profiles/{id}/credential-certificate/prepared":    "admin",
	"DELETE /api/v1/connection-profiles/{id}/credential-certificate/prepared": "admin",
	"POST /api/v1/connection-profiles/{id}/credential-certificate/activate":   "admin",
	"POST /api/v1/connection-profiles/{id}/test-connection":                   "admin",
	"POST /api/v1/connection-profiles/{id}/inventory":                         "admin",

	"GET /api/v1/auth/flows/{id}":                   "viewer",
	"GET /api/v1/auth/ldap/config":                  "admin",
	"PUT /api/v1/auth/ldap/config":                  "admin",
	"POST /api/v1/auth/ldap/test":                   "admin",
	"POST /api/v1/auth/ldap/activate":               "admin",
	"POST /api/v1/auth/ldap/deactivate":             "admin",
	"POST /api/v1/auth/ldap/remove":                 "admin",
	"GET /api/v1/auth/ldap/tenant/config":           "tenant-mode",
	"PUT /api/v1/auth/ldap/tenant/config":           "tenant-mode",
	"POST /api/v1/auth/ldap/tenant/test":            "tenant-mode",
	"POST /api/v1/auth/ldap/tenant/activate":        "tenant-mode",
	"POST /api/v1/auth/ldap/tenant/deactivate":      "tenant-mode",
	"POST /api/v1/auth/ldap/tenant/remove":          "tenant-mode",
	"GET /api/v1/auth/entra/config":                 "admin",
	"PUT /api/v1/auth/entra/config":                 "admin",
	"GET /api/v1/auth/entra/credential":             "admin",
	"POST /api/v1/auth/entra/credential/prepare":    "admin",
	"GET /api/v1/auth/entra/credential/prepared":    "admin",
	"DELETE /api/v1/auth/entra/credential/prepared": "admin",
	"POST /api/v1/auth/entra/credential/test":       "admin",
	"POST /api/v1/auth/entra/credential/activate":   "admin",
	"POST /api/v1/auth/entra/deactivate":            "admin",
	"POST /api/v1/approvals/reauth":                 "admin",
	"POST /api/v1/updates/install/reauth":           "admin",
	"POST /api/v1/auth/reauth":                      "admin",
	"GET /api/v1/users/{id}/approvals":              "admin",
	"POST /api/v1/users/{id}/disable":               "admin",
	"POST /api/v1/users/{id}/enable":                "admin",

	// Where a binding is verified.
	"PUT /api/v1/consumers/{id}/bindings/{bindingId}/endpoints":       "admin",
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/switch-preview": "admin",
	"PUT /api/v1/consumers/{id}/bindings/{bindingId}/certificate":     "admin",
	"DELETE /api/v1/consumers/{id}/bindings/{bindingId}":              "admin",
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/probe":          "operator",
	// The first setup of a binding: administrators only; reading a preflight
	// is a read.
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/preflights":             "admin",
	"GET /api/v1/consumers/{id}/bindings/{bindingId}/preflights/{jobId}":      "viewer",
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/preview": "admin",
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization":         "admin",
	"POST /api/v1/consumers/{id}/bindings/{bindingId}/initialization/reauth":  "admin",

	"PUT /api/v1/discovery/networks":                    "admin",
	"GET /api/v1/discovery/sources":                     "viewer",
	"GET /api/v1/discovery/ssh-hosts":                   "viewer",
	"POST /api/v1/discovery/ssh-hosts":                  "admin",
	"PUT /api/v1/discovery/ssh-hosts/{id}":              "admin",
	"DELETE /api/v1/discovery/ssh-hosts/{id}":           "admin",
	"POST /api/v1/discovery/ssh-hosts/{id}/replace-key": "admin",
	"POST /api/v1/discovery/ssh-hosts/{id}/run":         "operator",
	"GET /api/v1/discovery/scan-jobs":                   "viewer",
	"POST /api/v1/discovery/scan-jobs":                  "admin",
	"PUT /api/v1/discovery/scan-jobs/{id}":              "admin",
	"DELETE /api/v1/discovery/scan-jobs/{id}":           "admin",
	"POST /api/v1/discovery/scan-jobs/{id}/run":         "operator",
	"GET /api/v1/discovery/scan-runs/{id}":              "viewer",
	"GET /api/v1/discovery/summary":                     "viewer",
	"GET /api/v1/discovery/sightings":                   "viewer",
	"GET /api/v1/discovery/sightings/{id}":              "viewer",
	"GET /api/v1/discovery/managed":                     "viewer",
	"GET /api/v1/discovery/policy":                      "viewer",
	"PUT /api/v1/discovery/policy":                      "admin",

	"POST /api/v1/discovery/sightings/{id}/claim":         "admin",
	"DELETE /api/v1/discovery/sightings/{id}/claim/draft": "admin",
	"POST /api/v1/discovery/sightings/{id}/import-key":    "admin",

	"GET /api/v1/discovery/monitored-endpoints":                         "viewer",
	"POST /api/v1/discovery/monitored-endpoints":                        "admin",
	"GET /api/v1/discovery/monitored-endpoints/{id}":                    "viewer",
	"PUT /api/v1/discovery/monitored-endpoints/{id}":                    "admin",
	"DELETE /api/v1/discovery/monitored-endpoints/{id}":                 "admin",
	"POST /api/v1/discovery/monitored-endpoints/{id}/probe":             "operator",
	"POST /api/v1/discovery/sightings/{id}/monitor":                     "admin",
	"GET /api/v1/discovery/monitor-policy":                              "viewer",
	"PUT /api/v1/discovery/monitor-policy":                              "admin",
	"POST /api/v1/certificates/manual":                                  "admin",
	"GET /api/v1/certificates/{id}/manual":                              "viewer",
	"POST /api/v1/certificates/{id}/manual/requests":                    "admin",
	"GET /api/v1/certificates/{id}/manual/requests/{requestId}":         "admin",
	"POST /api/v1/certificates/{id}/manual/requests/{requestId}":        "admin",
	"DELETE /api/v1/certificates/{id}/manual/requests/{requestId}":      "admin",
	"POST /api/v1/certificates/{id}/versions/{versionId}/bundle/reauth": "admin",
	"POST /api/v1/certificates/{id}/versions/{versionId}/bundle":        "admin",
	"POST /api/v1/certificates/{id}/versions/{versionId}/leaked-key":    "admin",
	"DELETE /api/v1/certificates/{id}/leaked-key":                       "admin",

	acmeRevokeRoute: "admin",

	"POST /api/v1/discovery/ct-sources":           "admin",
	"PUT /api/v1/discovery/ct-sources/{id}":       "admin",
	"GET /api/v1/discovery/ct-watches":            "viewer",
	"POST /api/v1/discovery/ct-watches":           "admin",
	"PUT /api/v1/discovery/ct-watches/{id}":       "admin",
	"DELETE /api/v1/discovery/ct-watches/{id}":    "admin",
	"POST /api/v1/discovery/ct-watches/{id}/poll": "operator",

	"GET /api/v1/discovery/ct-watches/{id}/issuances":                                 "viewer",
	"PUT /api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement":    "admin",
	"DELETE /api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement": "admin",

	"GET /api/v1/issuing-cas/{id}/draft":               "admin",
	"GET /api/v1/issuing-cas/{id}/policy":              "viewer",
	"POST /api/v1/issuing-cas/{id}/policy/review":      "admin",
	"PUT /api/v1/issuing-cas/{id}/policy":              "admin",
	"DELETE /api/v1/issuing-cas/{id}/draft":            "admin",
	"GET /api/v1/issuing-cas/{id}/publications/{file}": "viewer",
	"POST /api/v1/issuing-cas/{id}/prepare-activation": "admin",
	"POST /api/v1/issuing-cas/{id}/retry-crl":          "admin",
	"POST /api/v1/issuing-cas/{id}/test-addresses":     "admin",

	"GET /api/v1/ca-profiles/{id}/templates":                 "viewer",
	"POST /api/v1/ca-profiles/{id}/templates":                "admin",
	"GET /api/v1/ca-profiles/{id}/templates/{templateId}":    "viewer",
	"PUT /api/v1/ca-profiles/{id}/templates/{templateId}":    "admin",
	"DELETE /api/v1/ca-profiles/{id}/templates/{templateId}": "admin",
	"POST /api/v1/ca-profiles/{id}/template-assignments":     "admin",
	"POST /api/v1/issuing-cas/{id}/template-logon":           "admin",
	"PUT /api/v1/connection-profiles/{id}/available-teams":   "admin",

	"GET /api/v1/ca-profiles/{id}/reissue":         "admin",
	"POST /api/v1/ca-profiles/{id}/reissue":        "admin",
	"POST /api/v1/ca-profiles/{id}/reissue/review": "admin",
	"POST /api/v1/ca-profiles/{id}/reissue/reauth": "admin",
	"GET /api/v1/ca-profiles/{id}/trust":           "viewer",
	"POST /api/v1/ca-profiles/{id}/trust":          "admin",
	"GET /api/v1/ca-reissues":                      "viewer",
	"POST /api/v1/ca-reissues":                     "admin",
	"POST /api/v1/ca-reissues/review":              "admin",
	"POST /api/v1/ca-reissues/reauth":              "admin",
	"GET /api/v1/ca-reissues/{id}":                 "viewer",
	"POST /api/v1/ca-reissues/{id}/state":          "admin",
	"GET /api/v1/policy/renewal-default":           "admin",
	"PUT /api/v1/policy/renewal-default":           "admin",

	"GET /api/v1/requests/options":                "requester",
	"GET /api/v1/requests":                        "requester",
	"POST /api/v1/requests":                       "requester",
	"GET /api/v1/requests/{id}":                   "requester",
	"POST /api/v1/requests/{id}/approve":          "requester",
	"POST /api/v1/requests/{id}/reject":           "requester",
	"GET /api/v1/requests/{id}/certificate-chain": "requester",
}

// anyone are the endpoints without a console role requirement. MCP and metrics
// bearer authentication are covered by dedicated tests.
var anyone = []string{
	"POST /api/v1/device-requests/options", "POST /api/v1/device-requests",
	"GET /mcp", "POST /mcp", "GET /metrics",
	"GET /api/v1/health", "GET /api/v1/internal-ca", "POST /api/v1/bootstrap", "POST /api/v1/session", "POST /api/v1/session/recover", "GET /api/v1/session", "DELETE /api/v1/session",
	"GET /api/v1/auth/options", "GET /api/v1/auth/entra/start", "POST /api/v1/auth/entra/callback",
	"GET /api/v1/team-access",
	"GET /api/v1/search",
	// ACME authenticates signed protocol requests without console sessions.
	"GET /acme/{profile}/directory", "GET /acme/{profile}/new-nonce", "HEAD /acme/{profile}/new-nonce",
	"POST /acme/{profile}/new-account", "POST /acme/{profile}/account/{id}", "POST /acme/{profile}/orders/{id}",
	"POST /acme/{profile}/new-order", "POST /acme/{profile}/order/{id}", "POST /acme/{profile}/authz/{id}",
	"POST /acme/{profile}/challenge/{id}", "POST /acme/{profile}/finalize/{id}", "POST /acme/{profile}/certificate/{id}",
	"POST /acme/{profile}/revoke-cert", "POST /acme/{profile}/key-change",
	// So does SCEP, and EST on a listener of its own.
	"GET /scep/{profile}", "POST /scep/{profile}",
	"GET /.well-known/est/{profile}/cacerts", "GET /.well-known/est/{profile}/csrattrs",
	"POST /.well-known/est/{profile}/simpleenroll", "POST /.well-known/est/{profile}/simplereenroll",
}

func TestAuthorizationMatrix(t *testing.T) {
	w := newWorld(t)
	enableWorkers(w)
	w.app.API.Enrollment = w.app.Service.EnableEnrollment(w.srv.URL, nil, 0)
	enableSCEP(w)
	// Sign-out requires a managed service before it validates the request.
	// Expose that capability without asking the installer to convert anything.
	w.app.API.TenantConversion = func(context.Context, store.User, string, string, string, vault.Secret) httpapi.ConversionCheck {
		return httpapi.ConversionCheck{Blockers: []httpapi.ConversionBlocker{{Code: "other_sessions"}}}.Done()
	}
	// This test checks roles for every route from one source. The anonymous
	// limiter has its own tests and must leave this matrix a full pass.
	w.app.API.Limits.AnonymousBurst = len(minimumRole) + len(anyone)
	var listed []string
	for _, r := range httpapi.Routes() {
		if strings.HasPrefix(r.Path, "/worker/") {
			continue
		} // tested on real worker TLS in TestWorkerIdentity
		key := r.Method + " " + r.Path
		listed = append(listed, key)
		if _, ok := minimumRole[key]; !ok && !slices.Contains(anyone, key) {
			t.Errorf("%s has no expected role in this test", key)
		}
	}
	if len(listed) != len(minimumRole)+len(anyone) {
		t.Errorf("%d routes, %d expected", len(listed), len(minimumRole)+len(anyone))
	}
	rank := map[string]int{"requester": 0, "viewer": 1, "operator": 2, "admin": 3}
	clients := map[string]*client{"viewer": w.user("viewer"), "operator": w.user("operator"), "admin": w.admin()}
	anonymous := w.newClient()
	for key, needs := range minimumRole {
		method, template, _ := strings.Cut(key, " ")
		path := strings.ReplaceAll(strings.ReplaceAll(template, "{id}", "none"), "{bindingId}", "none")
		path = strings.ReplaceAll(strings.ReplaceAll(path, "{requestId}", "none"), "{versionId}", "none")
		path = strings.ReplaceAll(path, "{platform}", "windows-amd64")
		path = strings.ReplaceAll(path, "{file}", "1.crl")
		path = strings.NewReplacer("{key}", "none", "{account}", "none", "{challenge}", "none", "{request}", "none", "{format}", "pem", "{templateId}", "none", "{jobId}", "none").Replace(path)
		var body any
		if method != "GET" && !strings.HasSuffix(path, "/issue") && !strings.HasSuffix(path, "/force-renew") &&
			!strings.HasSuffix(path, "/reset") && !strings.HasSuffix(path, "/retry") {
			body = map[string]any{}
		}
		if key == "PUT /api/v1/customer-reports/retention" {
			body = map[string]any{"days": nil} // without limit is said, not left out
		}
		if needs == "platform-admin" || needs == "tenant-mode" {
			// This matrix runs in combined mode. No local role mounts the
			// split registry; exerciseTenantRegistry checks the separate grant
			// and TestTenantDirectories the roles for a tenant's directory.
			anonymous.must(404, method, path, body)
			for _, c := range clients {
				c.must(404, method, path, body)
			}
			continue
		}
		if status, _ := anonymous.do(method, path, body, nil); status != 401 {
			t.Errorf("anonymous %s: %d, want 401", key, status)
		}
		for role, c := range clients {
			status, out := c.do(method, path, body, nil)
			if rank[role] < rank[needs] {
				if status != 403 || out["error"] != "your role does not allow this" {
					t.Errorf("%s %s: %d %v, want a role refusal", role, key, status, out)
				}
			} else if status == 401 || status == 403 || status >= 500 {
				t.Errorf("%s %s: %d %v, want it allowed", role, key, status, out)
			}
			if method != "GET" {
				for _, token := range []string{"", "wrong"} {
					if status, _ := c.do(method, path, body, map[string]string{"X-CSRF-Token": token}); status != 403 {
						t.Errorf("%s %s with CSRF token %q: %d, want 403", role, key, token, status)
					}
				}
			}
		}
	}
	// Refusals are recorded in aggregate: a row for the first of a window and
	// a count for the rest. The rows together account for every refusal.
	if _, counted := w.refusalRows(); counted < 50 {
		t.Errorf("denied requests in the audit log: %d", counted)
	}
}

func TestBootstrapAndSessions(t *testing.T) {
	w := newWorld(t)
	c := w.newClient()
	boot := func(token string) int {
		status, _ := c.do("POST", "/api/v1/bootstrap", map[string]any{"token": token, "username": "admin", "password": adminPassword}, nil)
		return status
	}
	if got := boot("not-the-token-not-the-token-not-the"); got != 403 {
		t.Fatalf("wrong token: %d", got)
	}
	if got := boot(bootstrapToken); got != 201 {
		t.Fatalf("bootstrap: %d", got)
	}
	if got := boot(bootstrapToken); got != 403 {
		t.Fatalf("the token worked twice: %d", got)
	}
	c.must(401, "POST", "/api/v1/session", map[string]any{"username": "admin", "password": "wrong-password-here"})
	c.must(401, "POST", "/api/v1/session", map[string]any{"username": "nobody", "password": "wrong-password-here"})

	resp, err := c.http.Post(w.srv.URL+"/api/v1/session", "application/json",
		strings.NewReader(`{"username":"admin","password":"`+adminPassword+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != httpapi.CookieName || !cookies[0].Secure || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Path != "/" || cookies[0].Domain != "" {
		t.Errorf("session cookie: %+v", cookies)
	}
	for header, want := range map[string]string{
		"Strict-Transport-Security": "max-age=",
		"Content-Security-Policy":   "frame-ancestors 'none'",
		"X-Content-Type-Options":    "nosniff",
		"Cache-Control":             "no-store",
	} {
		if !strings.Contains(resp.Header.Get(header), want) {
			t.Errorf("%s = %q", header, resp.Header.Get(header))
		}
	}

	c.signIn("admin", adminPassword)
	c.must(200, "GET", "/api/v1/session", nil)
	w.clk.Advance(29 * time.Minute)
	c.must(200, "GET", "/api/v1/session", nil)
	w.clk.Advance(31 * time.Minute)
	c.must(401, "GET", "/api/v1/session", nil) // idle

	c.signIn("admin", adminPassword)
	for range 25 {
		w.clk.Advance(29 * time.Minute)
		if status, _ := c.do("GET", "/api/v1/session", nil, nil); status != 200 {
			break
		}
	}
	c.must(401, "GET", "/api/v1/session", nil) // 12 hours, however busy

	c.signIn("admin", adminPassword)
	c.must(204, "DELETE", "/api/v1/session", nil)
	c.must(401, "GET", "/api/v1/session", nil)

	// A name the server does not answer to (DNS rebinding).
	req, err := http.NewRequestWithContext(w.ctx, "GET", w.srv.URL+"/api/v1/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "attacker.example"
	resp, err = c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("foreign Host: %d", resp.StatusCode)
	}
	if status, _ := c.do("POST", "/api/v1/session", map[string]any{"username": "admin", "password": adminPassword},
		map[string]string{"Sec-Fetch-Site": "cross-site"}); status != 403 {
		t.Errorf("cross-site sign-in: %d", status)
	}
	if status, _ := c.do("POST", "/api/v1/session", map[string]any{"username": "admin", "password": adminPassword},
		map[string]string{"Content-Type": "text/plain"}); status != 415 {
		t.Errorf("text/plain sign-in: %d", status)
	}
}

func TestExpiredBootstrapTokenIsRefused(t *testing.T) {
	w := newWorld(t)
	w.clk.Advance(61 * time.Minute)
	w.newClient().must(403, "POST", "/api/v1/bootstrap", map[string]any{"token": bootstrapToken, "username": "admin", "password": adminPassword})
	// A restart does not give the same token a new lifetime.
	w.restart()
	w.newClient().must(403, "POST", "/api/v1/bootstrap", map[string]any{"token": bootstrapToken, "username": "admin", "password": adminPassword})
}

func TestRepeatedSignInFailuresAreSlowedNotLockedOut(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	bad := map[string]any{"username": "admin", "password": "wrong-password-here"}
	for range 5 {
		c.must(401, "POST", "/api/v1/session", bad)
	}
	done := make(chan int, 1)
	go func() {
		resp, err := c.http.Post(w.srv.URL+"/api/v1/session", "application/json",
			strings.NewReader(`{"username":"admin","password":"`+adminPassword+`"}`))
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	for i := 0; w.clk.Waiters() == 0; i++ {
		if i > 1000 {
			t.Fatal("the sixth attempt was not slowed")
		}
		_ = clock.Real().Sleep(w.ctx, 5*time.Millisecond)
	}
	select {
	case status := <-done:
		t.Fatalf("answered %d before the delay passed", status)
	default:
	}
	w.clk.Advance(time.Minute)
	if status := <-done; status != 200 {
		t.Errorf("the right password after the delay: %d", status)
	}
}

// TestSecretsNeverLeave scans everything the server produced or stored for the
// secrets it was given and the key it generated.
func TestSecretsNeverLeave(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.DropAfterServing})
	w.dev.SetFaults(fortiosdouble.Faults{DropAfterApply: true})
	w.issue()
	w.drive()
	w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()
	c = w.user("operator")
	c.must(401, "POST", "/api/v1/session", map[string]any{"username": "admin", "password": "CANARY-wrong-password-55aa"})
	// A body that does not decode must not be echoed back.
	c.must(400, "POST", "/api/v1/session", map[string]any{"username": "admin", "password": "CANARY-echo-password-1d1d", "extra": 1})
	c = w.admin()
	session := ""
	for _, cookie := range c.http.Jar.Cookies(mustURL(t, w.srv.URL)) {
		session = cookie.Value
	}
	if session == "" {
		t.Fatal("no session cookie")
	}
	for _, p := range []string{"session", "users", "ca-profiles", "dns-profiles", "connection-profiles", "adapters", "certificates",
		"certificates/" + w.certID, "consumers", "consumers/" + w.consumerID, "deployments", "jobs", "alerts", "audit"} {
		c.must(200, "GET", "/api/v1/"+p, nil)
	}
	for _, j := range objects(c.must(200, "GET", "/api/v1/jobs", nil)["jobs"]) {
		c.must(200, "GET", "/api/v1/jobs/"+j["id"].(string), nil)
	}

	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := w.app.Keys.Get(w.ctx, w.app.DB.SQL(), v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(key.Reveal())), "\n")
	if len(lines) < 3 {
		t.Fatal("unexpected key encoding")
	}
	canaries := map[string]string{
		"device token":            w.dev.Token,
		"administrator password":  adminPassword,
		"user password":           userPassword,
		"wrong password":          "CANARY-wrong-password-55aa",
		"undecodable password":    "CANARY-echo-password-1d1d",
		"bootstrap token":         bootstrapToken,
		"session token":           session,
		"private key header":      "PRIVATE KEY",
		"private key body":        lines[1],
		"private key, re-encoded": base64.StdEncoding.EncodeToString(key.Reveal())[:64],
		"DNS credential":          `"management_url"`,
	}

	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	auditJSON, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	places := map[string]string{"logs": w.logs.String(), "API answers": w.answers.String(), "audit rows": string(auditJSON)}
	if len(rows) == 0 || len(places["logs"]) == 0 {
		t.Fatal("nothing to scan")
	}
	w.close()
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(w.cfg.Database + suffix)
		if err != nil && suffix == "" {
			t.Fatal(err)
		}
		places["database file"+suffix] = string(data)
	}
	// The scan has to be able to find something that is there.
	if !bytes.Contains([]byte(places["database file"]), []byte(v.Fingerprint)) {
		t.Fatal("the database scan cannot see stored values")
	}
	for place, text := range places {
		for what, canary := range canaries {
			if strings.Contains(text, canary) {
				t.Errorf("%s found in %s", what, place)
			}
		}
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
